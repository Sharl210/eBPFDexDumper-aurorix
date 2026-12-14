package com.aurorix.ebpfdexdumper

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.Locale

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
    val pid: Long?,
    val status: String?,
    val launchReady: Boolean?,
    val probeMode: String?,
    val attachedArt: Long?,
    val reason: String?,
    val rounds: Long?,
    val pending: Long?,
    /** DEX addresses seen in the target during the last completed scan round. */
    val discovered: Long?,
    val rejected: Long?,
    /** DEX files completely saved and validated so far. */
    val saved: Long?,
    val repair: RepairWork?,
    val records: Long?,
    val count: Long?,
    /** Per-file work after the scan stopped: code records, partial files. */
    val fileWork: FileWork? = null,
    /** Which ring or map the delivery failures came from, when reported. */
    val lossBySource: Map<String, Long> = emptyMap(),
)

fun RunnerEvent.warningText(): String = when (kind) {
    "method_records_without_dex_body" ->
        "${records ?: "未知数量的"} 条方法记录对应的 DEX 没读到，未写入代码文件"
    "producer_loss" -> {
        // Name the ring that ran out. "just increase the buffer" is wrong when a
        // diagnostic ring is the one that filled; the fix depends on which one.
        val where = lossBySource.entries
            .filter { it.key != "total" }
            .sortedByDescending { it.value }
            .take(2)
            .joinToString("、") { lossSlotLabel(it.key) }
        val detail = if (where.isEmpty()) "" else "（主要是 $where）"
        // "缓冲已满 / 运行时事件" told the reader nothing about what actually
        // happened and read like a fault. What happened is that the target
        // produced data faster than it could be read, and it is worth saying so
        // plainly, together with how much and what it did not cost. The count
        // stays: a magnitude is what tells a large miss from a rounding error.
        val amount = count?.let { "有 $it 处" } ?: ""
        "程序读得没目标产生得快，这一小段${amount}没跟上$detail；已保存的文件不受影响"
    }
    "dex-partial" -> "只读到一部分，已保留：${path ?: message ?: kind}"
    else -> listOfNotNull(kind, message, reason, path).filter { it.isNotBlank() }
        .distinct().joinToString(" · ").ifBlank { "未提供详细原因" }
}

/**
 * Names of the producer loss slots, matching `enum loss_slot` in bpf.c.
 *
 * These appear inside the warning sentence, so they name the thing a person
 * was waiting for rather than the kernel structure it travelled through. "DEX
 * 分块" or "读取失败通知" described the mechanism and left the reader no better
 * off than the bare count did.
 */
fun lossSlotLabel(slot: String): String = when (slot) {
    "dex_header_ring" -> "文件开头信息"
    "method_ring" -> "方法调用记录"
    "dex_chunk_ring" -> "文件内容"
    "read_failure_ring" -> "补读请求"
    "layout_debug_ring" -> "调试诊断（可关）"
    "native_buffer_ring" -> "内存里的候选文件"
    "map_update" -> "跟踪表写入"
    else -> slot
}

/** Events and exit are ordered on one reader; diagnostic pumps may call concurrently. */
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
 * Length-prefixed JSON events are tailed from a unique per-run file. Both
 * stdout and stderr are diagnostic streams; neither is used as a control channel.
 */
class RunnerSession(
    private val context: Context,
    private val binary: File,
    private val eventFile: File = File(context.filesDir, "runner/events.bin"),
) {
    private var process: Process? = null
    private var reader: Thread? = null
    private val controlFile = File(eventFile.parentFile, "${eventFile.name}.control")
    @Volatile private var runnerPid: Long? = null
    @Volatile private var stopSent = false
    @Volatile private var protocolHealthy = true

    val isRunning: Boolean get() = process?.isAlive == true

    fun start(
        packageName: String,
        uid: Int,
        outputDir: String,
        probeMode: String,
        trace: Boolean,
        autoFix: Boolean,
        nativeElf: Boolean,
        nativeBuffer: Boolean,
        listener: RunnerListener,
    ) {
        val command = buildList {
            add(binary.absolutePath)
            add("dump")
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
            add("--control-file"); add(controlFile.absolutePath)
            add("--exact-output")
            // The app stops when the core confirms unpacking is complete: every
            // DEX it saw is fully saved and the set stopped growing. Elapsed time,
            // unchanged file counts and the target staying alive decide nothing.
            add("--auto-stop")
            // Wait for the target process to exist before attaching: probes are
            // pid-scoped now, so they cannot help a process that is not there yet.
            add("--wait-for-target")
            if (trace) add("--trace")
            if (!autoFix) add("--no-auto-fix")
            if (nativeElf) add("--native-elf-scan")
            // Independent of ELF capture: scanning libc buffers for a DEX is
            // speculative work that most candidates fail, so it is opt-in.
            if (nativeBuffer) add("--native-buffer-scan")
        }

        // `su -c` runs one command line; every argv element is quoted so a package
        // name cannot inject arguments. The runner writes the event file as root,
        // which is fine because it lives under the app's own data directory.
        val shellLine = command.joinToString(" ") { ShellQuote.of(it) }
        Log.i(TAG, "starting runner: $shellLine")

        eventFile.parentFile?.mkdirs()
        check(!eventFile.exists() || eventFile.delete()) { "无法清理旧事件文件" }
        check(!controlFile.exists() || controlFile.delete()) { "无法清理旧停止请求" }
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
        reader = Thread {
            // Event delivery and exit are serialized on this thread. Drain every
            // byte after process exit before publishing terminal state.
            try {
                tailEvents(proc, listener)
            } catch (error: Exception) {
                protocolHealthy = false
                listener.onDiagnostic("事件读取失败：${error.message}")
                runCatching { stop() }
            }
            val code = proc.waitFor()
            // Delete only this run's transport files after the last frame was delivered.
            eventFile.delete()
            controlFile.delete()
            listener.onExit(if (protocolHealthy) code else -1)
        }.apply { isDaemon = true; start() }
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
    private fun tailEvents(proc: Process, listener: RunnerListener) {
        var offset = 0L
        val buffer = ByteArray(64 * 1024)
        val identity = RunIdentityGate()
        var firstEvent = true
        val decoder = RunnerFrameDecoder { frame ->
            val text = String(frame, Charsets.UTF_8)
            val event = RunnerEventParser.parse(text)
            if (event == null) {
                protocolHealthy = false
                listener.onDiagnostic("无法解析事件：$text")
            } else if (!identity.accept(event.runId)) {
                protocolHealthy = false
                listener.onDiagnostic("已拒绝不属于当前会话的事件")
            } else if (firstEvent && (event.event != "run_started" || (event.pid ?: 0L) <= 0L)) {
                protocolHealthy = false
                listener.onDiagnostic("事件流缺少有效的 run_started/runner pid")
            } else {
                firstEvent = false
                if (event.event == "run_started") runnerPid = event.pid
                listener.onEvent(event)
            }
        }
        while (true) {
            val alive = proc.isAlive
            val file = runCatching { RandomAccessFile(eventFile, "r") }.getOrNull()
            if (file != null) file.use {
                it.seek(offset)
                while (true) {
                    val read = it.read(buffer)
                    if (read < 0) break
                    offset += read
                    decoder.feed(buffer, read)
                }
            }
            if (!alive) {
                decoder.finish()
                return
            }
            Thread.sleep(120)
        }
    }

    /** Persistent request is safe even before run_started arrives. Never signal the su shell. */
    @Synchronized fun stop() {
        if (stopSent) return
        val temporary = File(controlFile.parentFile, "${controlFile.name}.tmp")
        temporary.writeText("stop\n")
        check(temporary.renameTo(controlFile)) { "无法提交停止请求" }
        stopSent = true
    }

    fun awaitExit(timeoutMs: Long): Boolean {
        val supervisor = reader ?: return true
        supervisor.join(timeoutMs)
        return !supervisor.isAlive
    }

    fun destroy() { if (isRunning) stop() }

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

object RunnerEventParser {
    fun parse(text: String): RunnerEvent? {
        return runCatching {
            val json = org.json.JSONObject(text)
            if (json.optInt("schema_version", 0) != 1) return null
            fun number(key: String) = json.optLong(key, -1L).takeIf { it >= 0 }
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
                files = json.optLong("files", -1L).takeIf { it >= 0L },
                pid = if (json.has("runner_pid")) json.optLong("runner_pid") else if (json.has("pid")) json.optLong("pid") else null,
                status = json.optString("status").takeIf { it.isNotEmpty() },
                launchReady = if (json.has("launch_ready")) json.optBoolean("launch_ready") else null,
                probeMode = json.optString("probe_mode").takeIf { it.isNotEmpty() && it != "null" },
                reason = json.optString("reason").takeIf { it.isNotBlank() && it != "null" },
                rounds = number("rounds"),
                pending = number("pending"),
                discovered = number("discovered"),
                rejected = number("rejected"),
                saved = number("saved"),
                records = number("records"),
                count = number("count"),
                repair = if (json.optString("stage") == "repair_work") RepairWork.checked(
                    number("total"), number("written"), number("failed"), number("skipped"),
                ) else null,
                lossBySource = json.optJSONObject("by_source")?.let { src ->
                    src.keys().asSequence().associateWith { key -> src.optLong(key, 0L) }
                        .filterValues { it > 0 }
                } ?: emptyMap(),
                fileWork = FileWork.checked(
                    json.optString("stage").takeIf { it == "flush_work" || it == "partial_work" },
                    number("total"), number("done"), number("missing"),
                ),
                attachedArt = if (json.has("attached_art") && !json.isNull("attached_art")) {
                    json.optLong("attached_art")
                } else {
                    null
                },
            )
        }.getOrNull()
    }
}

/**
 * Terminal summary shown for a run. Kept free of Android and org.json types so
 * it can be unit tested on the JVM without extra dependencies.
 */
fun runFinishedSummary(probeMode: String?, attachedArt: Long?): String? {
    if (probeMode == null) return null
    val probes = attachedArt?.let { " · ART 探针 $it" } ?: ""
    return "模式 $probeMode$probes"
}

/** User-facing label for a protocol event name. */
fun eventLabel(event: String): String = when (event) {
    "run_started" -> "开始"
    "run_finished" -> "采集程序报告结果"
    "phase" -> "阶段"
    "progress" -> "进度"
    "artifact" -> "产物"
    "warning" -> "提醒"
    "error" -> "错误"
    "log" -> "日志"
    else -> event
}

/**
 * Timestamp prefix for one log line, in seconds.
 *
 * Milliseconds were unreadable at the lengths a real run reaches: a 424-second
 * capture printed `[+424240ms]`, where the unit had to be divided by 1000 by
 * hand to compare two lines. One decimal keeps sub-second ordering visible
 * without spilling into numbers nobody reads.
 */
fun elapsedStamp(elapsedMs: Long): String {
    val clamped = elapsedMs.coerceAtLeast(0)
    return String.format(Locale.ROOT, "[+%.1fs]", clamped / 1000.0)
}
