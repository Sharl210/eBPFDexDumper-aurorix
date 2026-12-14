package com.aurorix.ebpfdexdumper

import java.util.Locale

/** Process-local UI projection; the foreground service owns the actual session. */
data class CaptureRequest(
    val packageName: String, val label: String, val uid: Int, val userId: Int,
    val outputDir: String, val probeMode: String, val trace: Boolean,
    val autoFix: Boolean, val nativeElf: Boolean, val nativeBuffer: Boolean = false,
    val versionName: String? = null, val isClone: Boolean = false,
)

/** Count only confirmed write events. Diagnostics describe losses, not more usable files. */
data class OutputStats(
    val bytes: Long = 0,
    val partialNotices: Long = 0,
    val missingRecords: Long = 0,
    val lostEvents: Long = 0,
) {
    fun observe(event: RunnerEvent): OutputStats = when {
        event.event != "warning" && event.event != "artifact" -> this
        event.kind == "dex-partial" -> copy(partialNotices = partialNotices + 1)
        event.kind == "method_records_without_dex_body" -> copy(missingRecords = missingRecords + (event.records ?: 0))
        event.kind == "producer_loss" -> copy(lostEvents = lostEvents + (event.count ?: 0))
        event.event == "artifact" && event.success == true && event.bytes != null && event.bytes > 0 ->
            copy(bytes = bytes + event.bytes)
        else -> this
    }

    val size: String get() = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1048576 -> String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0)
        else -> String.format(Locale.ROOT, "%.2f MiB", bytes / 1048576.0)
    }
    /**
     * What is missing, in words a person can act on.
     *
     * These used to read "不完整提示 N 次 · 缺少主体的记录 N 条 · 丢失事件 N 条",
     * which a reader took for a malfunction of the app. None of them is a fault:
     * each names a limit that was hit and what it cost. The wording says that
     * limit and that cost, and never uses a bare "丢失".
     */
    val issues: String get() = listOfNotNull(
        "$partialNotices 个文件只保存了一部分，已放进 partial 目录".takeIf { partialNotices > 0 },
        "$missingRecords 条方法记录没等到对应的 DEX，未写入代码文件".takeIf { missingRecords > 0 },
        "目标产生的数据有一小段没跟上读取，$lostEvents 处没能记下来".takeIf { lostEvents > 0 },
    ).joinToString("\n")
}

data class CaptureState(
    val running: Boolean = false,
    val stopping: Boolean = false,
    val request: CaptureRequest? = null,
    val status: String = "就绪",
    val files: Long = 0,
    val outputs: OutputStats = OutputStats(),
    val runId: String? = null,
    val runnerPid: Long? = null,
    val completion: String? = null,
    val completionSuccess: Boolean? = null,
    val progress: CaptureProgress? = null,
    val logRevision: Long = 0,
    val capturePageVisible: Boolean = false,
    val conflictingReports: Boolean = false,
) {
    val stopReason: String? get() = progress?.takeIf { it.stopping }?.reason
    val description: String get() = listOfNotNull(
        status, stopLabel(stopReason),
        progress?.takeIf { running || it.stage == "exit" }?.label?.takeIf { it.isNotEmpty() },
    ).joinToString(" · ")
    val details: String get() = buildList {
        add(description)
        if (!running && (completion == "completed" || stopReason != null || conflictingReports)) {
            add("是否采集完整：未确认")
        }
        if (request == null) return@buildList
        add("原始累计写入 $files 个 · ${outputs.size}")
        val current = progress
        if (current != null && current.repair != null) {
            val work = current.repair
            if (!running || current.activeWork == null) add(work.summary)
            else add("写入 ${work.written} · 失败 ${work.failed} · 跳过重复 ${work.skipped}")
        }
        outputs.issues.takeIf { it.isNotEmpty() }?.let { add(it) }
    }.joinToString("\n")

    /** Replaying a result is harmless. A conflicting report invalidates success for this session. */
    fun withResultReport(reportedStatus: String?, success: Boolean?): CaptureState {
        val reported = reportedStatus ?: "failed"
        if (completion == null) return copy(completion = reported, completionSuccess = success)
        if (conflictingReports || (completion == reported && completionSuccess == success)) return this
        return copy(conflictingReports = true)
    }

    /** A clean process exit cannot override missing checkpoints or reported failures. */
    fun resultAtExit(code: Int, launchFailed: Boolean, confirmed: CaptureProgress?): String = when {
        conflictingReports || launchFailed || code != 0 || runnerPid == null || runnerPid <= 0 -> "failed"
        completion == "partial" -> "partial"
        completion == "no_data" -> "no_data"
        completion != "completed" || completionSuccess != true -> "failed"
        confirmed?.stage != "exit" -> "failed"
        else -> "completed"
    }
}

object CaptureStateStore {
    // Both services and the activity share the main looper. A tap must reach the
    // owner synchronously, before Android decides whether to show the activity.
    internal var onPanelStop: (() -> Unit)? = null

    fun setCapturePageVisible(visible: Boolean) {
        if (visible != state.capturePageVisible) publish(state.copy(capturePageVisible = visible))
    }
    var state = CaptureState()
        private set
    private val log = SessionLog()
    private val observers = LinkedHashSet<(CaptureState) -> Unit>()

    fun begin(next: CaptureState, header: String) {
        log.clear()
        appendLog(header, next)
    }

    fun appendLog(line: String, next: CaptureState = state) {
        log.append(line)
        publish(next.copy(logRevision = state.logRevision + 1))
    }

    fun logPreview() = log.preview()
    fun logSnapshot() = log.snapshot()
    // Accessed exclusively on Android's main thread.
    fun publish(next: CaptureState) {
        state = next
        observers.toList().forEach { it(next) }
    }
    fun observe(observer: (CaptureState) -> Unit) { observers.add(observer); observer(state) }
    fun remove(observer: (CaptureState) -> Unit) { observers.remove(observer) }
}
