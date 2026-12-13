package com.aurorix.ebpfdexdumper

const val SESSION_LIMIT_SECONDS = 120L

/** Only the post-deduplication work list has a known file denominator. */
data class RepairWork private constructor(
    val total: Long, val written: Long, val failed: Long, val skipped: Long,
) {
    val processed: Long get() = written + failed
    val percent: Int get() = (processed * 100 / total).toInt()
    val summary: String get() = "修复已处理 $processed/$total · 写入 $written · 失败 $failed · 跳过重复 $skipped"

    fun follows(old: RepairWork?): Boolean = old == null ||
        (old.total == total && old.skipped == skipped && written >= old.written && failed >= old.failed)

    companion object {
        fun checked(total: Long?, written: Long?, failed: Long?, skipped: Long?): RepairWork? {
            if (total == null || total !in 1L..Int.MAX_VALUE.toLong() ||
                written == null || written !in 0L..total || failed == null || failed !in 0L..(total - written) ||
                skipped == null || skipped < 0) return null
            return RepairWork(total, written, failed, skipped)
        }
    }
}

fun stopLabel(reason: String?): String? = when (reason) {
    "requested" -> "收到停止请求"
    "target_exited" -> "目标已退出"
    "observation_quiet" -> "稳定检查通过"
    "time_limit" -> "已到 ${SESSION_LIMIT_SECONDS} 秒上限，未确认稳定"
    "error" -> "运行出错"
    else -> null
}

/** Live counters are independent. An output, a pending item and a round are not interchangeable. */
data class CaptureProgress(
    val stopping: Boolean,
    val completed: Int,
    val total: Int,
    val stage: String,
    val startedAt: Long,
    val reason: String? = null,
    val rounds: Long? = null,
    val pending: Long? = null,
    val repair: RepairWork? = null,
) {
    init { require(total >= 0 && completed in 0..total && stopping == (total > 0)) }
    val activeWork: RepairWork? get() = repair?.takeIf { stage == "repair" }
    // Never display a bare 100% when only the work list has ended.
    val percent: Int? get() = when {
        stage == "exit" -> 100
        else -> activeWork?.takeIf { it.processed < it.total }?.percent
    }
    val label: String get() {
        val work = activeWork
        return when {
            !stopping -> listOfNotNull(rounds?.let { "完整检查 $it 轮" }, pending?.let { "待处理 $it 项" })
                .joinToString(" · ")
            stage == "exit" -> "收尾完成 100%"
            work != null -> "已处理 ${work.processed}/${work.total}" + (percent?.let { "（$it%）" } ?: "")
            completed > 0 -> "收尾 $completed/$total"
            else -> ""
        }
    }
}

/** Runner checkpoints are ordered. The final checkpoint is the actual process exit. */
class CaptureProgressTracker(val startedAt: Long, autoFix: Boolean) {
    private val checkpoints = buildList {
        add("draining") // Stop acknowledged; no more collection loop iterations.
        add("flush")    // Remaining events handled.
        if (autoFix) add("repair") // Writes finished.
        add("report")   // Optional repair finished.
        add("done")     // Report attempted; result still provisional.
        add("exit")     // Confirmed only by the process supervisor.
    }
    val deadlineElapsedMs = startedAt + SESSION_LIMIT_SECONDS * 1_000L
    private var collecting = CaptureProgress(false, 0, 0, "starting", startedAt)
    private var finalizing: CaptureProgress? = null
    val current: CaptureProgress get() = finalizing ?: collecting

    fun requestStop(now: Long) {
        if (finalizing == null) finalizing = CaptureProgress(true, 0, checkpoints.size, "request", now)
    }

    fun stopFailed() {
        if (finalizing?.stage == "request") finalizing = null
    }

    fun event(stage: String?, now: Long, reason: String? = null, rounds: Long? = null,
        pending: Long? = null, repair: RepairWork? = null) {
        if (stage == null || stage == "exit") return
        if (stage == "repair_work") {
            val previous = finalizing ?: return
            if (previous.stage == "repair" && repair != null && repair.follows(previous.repair)) {
                finalizing = previous.copy(repair = repair)
            }
            return
        }
        val index = checkpoints.indexOf(stage)
        if (index >= 0 || stage == "run_finished") {
            val previous = finalizing
            if (previous?.stage == "run_finished") return
            val count = previous?.completed ?: 0
            // A failure may go straight to run_finished. Never credit skipped work.
            if (index >= 0 && index != count) return
            finalizing = CaptureProgress(true, if (index == count) count + 1 else count,
                checkpoints.size, stage, previous?.startedAt ?: now, previous?.reason ?: reason,
                repair = previous?.repair)
            return
        }
        if (finalizing != null && finalizing?.stage != "request") return
        when (stage) {
            "armed" -> if (collecting.stage == "starting") collecting = collecting.copy(stage = stage)
            // Output events do not invalidate the last known reason. The runner deduplicates it.
            "attached", "target_observed", "capturing" -> if (collecting.stage != "stability") {
                collecting = collecting.copy(stage = stage)
            }
            "stability" -> if (reason != null) {
                collecting = collecting.copy(stage = stage, reason = reason,
                    rounds = rounds ?: collecting.rounds, pending = pending ?: collecting.pending)
            }
        }
    }

    fun confirmedExit(): CaptureProgress? = finalizing?.takeIf {
        it.stage == "run_finished" && it.completed == it.total - 1 && it.reason != "time_limit" &&
            it.reason != "error" && it.repair?.let { work -> work.failed == 0L && work.processed == work.total } != false
    }?.copy(completed = checkpoints.size, stage = "exit")
}
