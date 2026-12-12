package com.aurorix.ebpfdexdumper

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** Events emitted by the bundled Rust runner, one JSON object per frame. */
data class RunnerEvent(
    val runId: String?,
    val event: String,
    val message: String?,
    val stage: String?,
    val path: String?,
    val kind: String?,
    val bytes: Long?,
    val sha256: String?,
    val validation: String?,
    val success: Boolean?,
    /** Files written so far, as reported by the core. */
    val files: Long?,
)

/** Callbacks for one run. All methods are invoked on the reader thread. */
interface RunnerListener {
    fun onEvent(event: RunnerEvent)
    fun onDiagnostic(line: String)
    fun onExit(code: Int)
}

/**
 * Supervises the privileged runner.
 *
 * The runner binary ships as an APK asset, is copied to app-private storage and
 * hash-checked before it is started. It runs under `su` because attaching eBPF
 * probes and reading another process's memory both require root capabilities
 * that a normal app process cannot hold.
 *
 * Events arrive as length-prefixed JSON frames on the runner's stdout; stderr
 * carries human-readable diagnostics. fd 1 is the descriptor `su -c` forwards
 * reliably, so the runner is told `--events-fd 1`.
 */
class RunnerSession(
    private val context: Context,
    private val binary: File,
    private val eventFile: File = File(context.filesDir, "runner/events.bin"),
) {
    private var process: Process? = null
    private var reader: Thread? = null
    @Volatile private var stopSent = false

    val isRunning: Boolean get() = process?.isAlive == true

    fun start(
        packageName: String,
        uid: Int,
        outputDir: String,
        probeMode: String,
        trace: Boolean,
        autoFix: Boolean,
        nativeElf: Boolean,
        coldStart: Boolean = true,
        listener: RunnerListener,
    ) {
        val command = buildList {
            add(binary.absolutePath)
            add("dump")
            // A cloned app shares the package name with its owner but has its own
            // UID, so the UID is what actually selects the instance. Pass it when
            // known and keep the name only as a human-readable hint.
            // A clone shares the package name with its owner but has its own UID,
            // so the UID selects the instance. The name is passed as well: the
            // report needs it to say which app a DEX belongs to, and the core uses
            // `--uid` for targeting regardless of `-n`.
            add("-n"); add(packageName)
            if (uid > 0) {
                add("--uid"); add(uid.toString())
            }
            add("-o"); add(outputDir)
            add("--probe-mode"); add(probeMode)
            // Events go to a file the host tails. Android's `su` does not forward
            // extra descriptors, and sharing stdout with the shell lets its own
            // output corrupt the frame stream.
            add("--events-file"); add(eventFile.absolutePath)
            // End by itself once the target exits; the UI mirrors that reason.
            add("--auto-stop")
            // Wait for the target process to exist before attaching: probes are
            // pid-scoped now, so they cannot help a process that is not there yet.
            add("--wait-for-target")
            if (trace) add("--trace")
            if (!autoFix) add("--no-auto-fix")
            if (nativeElf) add("--native-elf-scan")
        }

        // `su -c` runs one command line; every argv element is quoted so a package
        // name cannot inject arguments. The runner writes the event file as root,
        // which is fine because it lives under the app's own data directory.
        val shellLine = command.joinToString(" ") { ShellQuote.of(it) }
        Log.i(TAG, "starting runner: $shellLine")

        eventFile.parentFile?.mkdirs()
        runCatching { eventFile.delete() }
        val builder = ProcessBuilder("su", "-c", "exec $shellLine")
            .redirectErrorStream(false)
        val proc = builder.start()
        process = proc
        stopSent = false

        // Close our end of the child's stdin immediately: the runner never reads
        // it, and leaving it open would keep the process alive after exit.
        runCatching { proc.outputStream.close() }

        pump(proc.errorStream, listener)
        pump(proc.inputStream, listener)
        tailEvents(listener)

        reader = Thread {
            val code = try {
                proc.waitFor()
            } catch (_: InterruptedException) {
                proc.destroy()
                -1
            }
            listener.onExit(code)
        }.apply { isDaemon = true }
        reader?.start()
    }

    /**
     * Forwards one diagnostic stream line by line.
     *
     * Both stdout and stderr are diagnostics now: the runner's events go to the
     * event file, so nothing on these streams is a frame.
     */
    private fun pump(stream: InputStream, listener: RunnerListener) {
        Thread {
            BufferedReader(InputStreamReader(stream)).useLines { lines ->
                lines.forEach { line -> if (line.isNotBlank()) listener.onDiagnostic(line) }
            }
        }.apply { isDaemon = true }.start()
    }

    /**
     * Tails the event file while the run is live.
     *
     * The runner appends length-prefixed frames and flushes each one, so reading
     * incrementally avoids buffering a whole run in memory. A zero-length frame
     * ends the stream.
     */
    private fun tailEvents(listener: RunnerListener) {
        Thread {
            var offset = 0L
            val header = ByteArray(4)
            val buffer = ByteArray(64 * 1024)
            var pending = ByteArray(0)
            while (true) {
                val alive = process?.isAlive == true
                val channel = runCatching { RandomAccessFile(eventFile, "r") }.getOrNull()
                if (channel != null) {
                    channel.use { file ->
                        val length = file.length()
                        if (length > offset) {
                            file.seek(offset)
                            val wanted = (length - offset).coerceAtMost(buffer.size.toLong()).toInt()
                            val read = file.read(buffer, 0, wanted)
                            if (read > 0) {
                                offset += read
                                pending += buffer.copyOf(read)
                                pending = drainFrames(pending, listener)
                            }
                        }
                    }
                }
                if (!alive) {
                    // One final read catches frames flushed right before exit.
                    val last = runCatching { RandomAccessFile(eventFile, "r") }.getOrNull()
                    if (last != null) {
                        last.use { file ->
                            val length = file.length()
                            if (length > offset) {
                                file.seek(offset)
                                val wanted = (length - offset).coerceAtMost(buffer.size.toLong()).toInt()
                                val read = file.read(buffer, 0, wanted)
                                if (read > 0) {
                                    offset += read
                                    pending += buffer.copyOf(read)
                                    pending = drainFrames(pending, listener)
                                }
                            }
                        }
                    }
                    // The process is gone, so no further bytes can arrive; stop.
                    if (pending.isNotEmpty()) {
                        listener.onDiagnostic("事件流末尾有 ${pending.size} 字节不完整的帧，已忽略")
                    }
                    break
                }
                Thread.sleep(120)
            }
        }.apply { isDaemon = true }.start()
    }

    /** Decodes every complete frame in [data] and returns the unconsumed tail. */
    private fun drainFrames(data: ByteArray, listener: RunnerListener): ByteArray {
        var index = 0
        while (index + 4 <= data.size) {
            val length = (data[index].toInt() and 0xFF) or
                ((data[index + 1].toInt() and 0xFF) shl 8) or
                ((data[index + 2].toInt() and 0xFF) shl 16) or
                ((data[index + 3].toInt() and 0xFF) shl 24)
            if (length == 0) return ByteArray(0)
            if (length < 0 || length > MAX_FRAME_BYTES) {
                listener.onDiagnostic("事件流出现异常长度 $length，已停止解析")
                return ByteArray(0)
            }
            if (index + 4 + length > data.size) break
            val text = String(data, index + 4, length, Charsets.UTF_8)
            val event = RunnerEventParser.parse(text)
            if (event != null) listener.onEvent(event) else listener.onDiagnostic(text)
            index += 4 + length
        }
        return data.copyOfRange(index, data.size)
    }

    /** Sends SIGTERM, which the core turns into its own detach-and-drain shutdown. */
    fun stop() {
        if (stopSent) return
        stopSent = true
        val proc = process ?: return
        val pid = runCatching { PidOf.process(proc) }.getOrNull()
        if (pid != null && pid > 0) {
            runCatching {
                ProcessBuilder("su", "-c", "kill -TERM $pid").start().waitFor(3, TimeUnit.SECONDS)
            }
        } else {
            proc.destroy()
        }
    }

    fun awaitExit(timeoutMs: Long): Boolean {
        val proc = process ?: return true
        return runCatching { proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
    }

    fun destroy() {
        stop()
        process?.let { proc ->
            if (!awaitExit(3_000)) proc.destroyForcibly()
        }
        process = null
    }

    companion object {
        private const val TAG = "AurorixRunner"
        private const val MAX_FRAME_BYTES = 8 * 1024 * 1024
        const val ASSET_BINARY = "eBPFDexDumper"
        const val ASSET_CHECKSUM = "eBPFDexDumper.sha256"

        /**
         * Copies the bundled runner into app-private storage and verifies its
         * SHA-256 against the packaged manifest before any run starts.
         */
        fun materialize(context: Context): File {
            val dir = File(context.filesDir, "runner").apply { mkdirs() }
            val target = File(dir, ASSET_BINARY)
            val expected = context.assets.open(ASSET_CHECKSUM)
                .bufferedReader().use { it.readText().trim().split(Regex("\\s+")).first() }

            if (target.isFile && sha256(target).equals(expected, ignoreCase = true)) {
                target.setExecutable(true, false)
                return target
            }

            val staging = File(dir, "$ASSET_BINARY.tmp")
            context.assets.open(ASSET_BINARY).use { input ->
                staging.outputStream().use { output -> input.copyTo(output) }
            }
            val actual = sha256(staging)
            if (!actual.equals(expected, ignoreCase = true)) {
                staging.delete()
                error("随包采集程序校验失败：期望 $expected，实际 $actual")
            }
            if (!staging.renameTo(target)) {
                target.delete()
                staging.renameTo(target)
            }
            target.setExecutable(true, false)
            return target
        }

        private fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }
    }
}

/** Quotes one argv element for a POSIX shell. */
object ShellQuote {
    fun of(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}

object PidOf {
    /** Reads the child pid from /proc where available. */
    fun process(proc: Process): Long? {
        val field = proc.javaClass.getDeclaredField("pid")
        field.isAccessible = true
        return (field.get(proc) as? Number)?.toLong()
    }
}

object RunnerEventParser {
    fun parse(text: String): RunnerEvent? {
        return runCatching {
            val json = org.json.JSONObject(text)
            if (json.optInt("schema_version", 0) != 1) return null
            RunnerEvent(
                runId = json.optString("run_id").takeIf { it.isNotEmpty() },
                event = json.optString("event").ifEmpty { return null },
                message = json.optString("message").takeIf { it.isNotEmpty() },
                stage = json.optString("stage").ifEmpty {
                    json.optString("name").takeIf { it.isNotEmpty() }
                },
                path = json.optString("path").takeIf { it.isNotEmpty() },
                kind = json.optString("kind").takeIf { it.isNotEmpty() },
                bytes = if (json.has("bytes")) json.optLong("bytes") else null,
                sha256 = json.optString("sha256").takeIf { it.isNotEmpty() },
                validation = json.optString("validation").takeIf { it.isNotEmpty() },
                success = if (json.has("success")) json.optBoolean("success") else null,
                files = if (json.has("files")) json.optLong("files") else null,
            )
        }.getOrNull()
    }
}

/** User-facing label for a protocol event name. */
fun eventLabel(event: String): String = when (event) {
    "run_started" -> "开始"
    "run_finished" -> "结束"
    "phase" -> "阶段"
    "progress" -> "进度"
    "artifact" -> "产物"
    "warning" -> "提醒"
    "error" -> "错误"
    "log" -> "日志"
    else -> event
}