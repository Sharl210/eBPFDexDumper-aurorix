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
    val logs: List<String> = emptyList(),
)

object CaptureStateStore {
    var state = CaptureState()
        private set
    private val observers = LinkedHashSet<(CaptureState) -> Unit>()
    // Accessed exclusively on Android's main thread.
    fun publish(next: CaptureState) {
        state = next
        observers.toList().forEach { it(next) }
    }
    fun observe(observer: (CaptureState) -> Unit) { observers.add(observer); observer(state) }
    fun remove(observer: (CaptureState) -> Unit) { observers.remove(observer) }
}
