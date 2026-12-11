package com.aurorix.ebpfdexdu

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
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
) {
    private var process: Process? = null
    private var reader: Thread? = null
    @Volatile private var stopSent = false

    val isRunning: Boolean get() = process?.isAlive == true

    fun start(
        packageName: String,
        outputDir: String,
        probeMode: String,
        trace: Boolean,
        autoFix: Boolean,
        nativeElf: Boolean,
        listener: RunnerListener,
    ) {
        val command = buildList {
            add(binary.absolutePath)
            add("dump")
            add("-n"); add(packageName)
            add("-o"); add(outputDir)
            add("--probe-mode"); add(probeMode)
            // Events travel on stdout as length-prefixed frames; stderr keeps the
            // human-readable diagnostics. fd 1 is what `su -c` reliably forwards.
            add("--events-fd"); add("1")
            if (trace) add("--trace")
            if (!autoFix) add("--no-auto-fix")
            if (nativeElf) add("--native-elf-scan")
        }

        // `su -c` runs one command line; the binary path is already absolute and
        // shell-quoted below so package names cannot inject arguments.
        val shellLine = command.joinToString(" ") { ShellQuote.of(it) }
        Log.i(TAG, "starting runner: $shellLine")

        val builder = ProcessBuilder("su", "-c", "exec $shellLine")
            .redirectErrorStream(false)
        val proc = builder.start()
        process = proc
        stopSent = false

        // Close our end of the child's stdin immediately: the runner never reads
        // it, and leaving it open would keep the process alive after exit.
        runCatching { proc.outputStream.close() }

        pump(proc.errorStream, listener, diagnostic = true)
        pump(proc.inputStream, listener, diagnostic = false)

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
     * Reads one stream to completion.
     *
     * Frames come on stdout and diagnostics on stderr. Anything that is not a
     * well-formed frame is surfaced as a diagnostic instead of being dropped, so
     * a protocol mistake stays visible during development.
     */
    private fun pump(stream: InputStream, listener: RunnerListener, diagnostic: Boolean) {
        Thread {
            if (diagnostic) {
                BufferedReader(InputStreamReader(stream)).useLines { lines ->
                    lines.forEach { line -> if (line.isNotBlank()) listener.onDiagnostic(line) }
                }
            } else {
                FrameReader(stream).use { frames ->
                    while (true) {
                        val frame = frames.nextFrame() ?: break
                        val text = String(frame, Charsets.UTF_8)
                        val event = RunnerEventParser.parse(text)
                        if (event != null) listener.onEvent(event) else listener.onDiagnostic(text)
                    }
                }
            }
        }.apply { isDaemon = true }.start()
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

/** Minimal length-prefixed frame reader matching the core's wire format. */
class FrameReader(private val input: InputStream) : AutoCloseable {
    fun nextFrame(): ByteArray? {
        val header = ByteArray(4)
        if (!readFully(header)) return null
        val length = (header[0].toInt() and 0xFF) or
            ((header[1].toInt() and 0xFF) shl 8) or
            ((header[2].toInt() and 0xFF) shl 16) or
            ((header[3].toInt() and 0xFF) shl 24)
        if (length == 0) return null
        if (length < 0 || length > MAX_FRAME) {
            error("事件帧长度异常：$length")
        }
        val payload = ByteArray(length)
        if (!readFully(payload)) error("事件帧被截断")
        return payload
    }

    private fun readFully(buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read < 0) return offset == 0 && buffer.size != 4
            offset += read
        }
        return true
    }

    override fun close() {
        runCatching { input.close() }
    }

    private companion object {
        const val MAX_FRAME = 8 * 1024 * 1024
    }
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