package com.aurorix.ebpfdexdumper

/** Counts confirmations, never elapsed time, bytes, files or presumed app coverage. */
data class CaptureProgress(
    val stopping: Boolean,
    val completed: Int,
    val total: Int,
    val stage: String,
    val startedAt: Long,
    val reason: String? = null,
) {
    init { require(total > 0 && completed in 0..total) }
    val percent: Int get() = (completed * 100L / total).toInt()
    val phase: String get() = if (stopping) "收尾" else "稳定检查"
    val label: String get() = "$phase $percent%（$completed/$total）"
}

/** Runner checkpoints are ordered. The final checkpoint is the actual process exit. */
class CaptureProgressTracker(private val startedAt: Long, autoFix: Boolean) {
    private val checkpoints = buildList {
        add("draining") // Stop acknowledged; no more collection loop iterations.
        add("flush")    // Remaining events handled.
        if (autoFix) add("repair") // Writes finished.
        add("report")   // Optional repair finished.
        add("done")     // Report attempted; result still provisional.
        add("exit")     // Confirmed only by the process supervisor.
    }
    private var collecting = CaptureProgress(false, 0, 2, "starting", startedAt)
    private var finalizing: CaptureProgress? = null
    val current: CaptureProgress get() = finalizing ?: collecting

    fun requestStop(now: Long) {
        if (finalizing == null) finalizing = CaptureProgress(true, 0, checkpoints.size, "request", now)
    }

    fun stopFailed() {
        if (finalizing?.stage == "request") finalizing = null
    }

    fun event(stage: String?, now: Long, completed: Int? = null, total: Int? = null, reason: String? = null) {
        if (stage == null || stage == "exit") return
        val index = checkpoints.indexOf(stage)
        if (index >= 0 || stage == "run_finished") {
            val previous = finalizing
            if (previous?.stage == "run_finished") return
            val count = previous?.completed ?: 0
            // A failure may go straight to run_finished. Never credit skipped work.
            if (index >= 0 && index != count) return
            finalizing = CaptureProgress(true, if (index == count) count + 1 else count,
                checkpoints.size, stage, previous?.startedAt ?: now, reason ?: previous?.reason)
            return
        }
        if (finalizing != null && finalizing?.stage != "request") return
        when (stage) {
            "armed" -> if (collecting.stage == "starting") collecting = collecting.copy(stage = stage)
            "attached", "target_observed", "capturing" -> collecting = collecting.copy(
                completed = 0, stage = stage, reason = null)
            "stability" -> if (total != null && total > 0 && completed != null && completed in 0..total) {
                collecting = CaptureProgress(false, completed, total, stage, startedAt, reason)
            }
        }
    }

    fun confirmedExit(): CaptureProgress? = finalizing?.takeIf {
        it.stage == "run_finished" && it.completed == it.total - 1
    }?.copy(completed = checkpoints.size, stage = "exit")
}
