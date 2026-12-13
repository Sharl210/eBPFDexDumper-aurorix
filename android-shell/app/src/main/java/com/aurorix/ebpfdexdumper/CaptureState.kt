package com.aurorix.ebpfdexdumper

/** Process-local UI projection; the foreground service owns the actual session. */
data class CaptureRequest(
    val packageName: String, val label: String, val uid: Int, val userId: Int,
    val outputDir: String, val probeMode: String, val trace: Boolean,
    val autoFix: Boolean, val nativeElf: Boolean,
    val versionName: String? = null, val isClone: Boolean = false,
)

data class CaptureState(
    val running: Boolean = false,
    val stopping: Boolean = false,
    val request: CaptureRequest? = null,
    val status: String = "就绪",
    val files: Long = 0,
    val runId: String? = null,
    val runnerPid: Long? = null,
    val completion: String? = null,
    val completionSuccess: Boolean? = null,
    val progress: CaptureProgress? = null,
    val logRevision: Long = 0,
    val capturePageVisible: Boolean = false,
) {
    val description: String get() = progress?.let { "$status · ${it.label}" } ?: status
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
