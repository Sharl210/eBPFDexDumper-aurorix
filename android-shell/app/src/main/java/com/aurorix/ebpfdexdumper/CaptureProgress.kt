package com.aurorix.ebpfdexdumper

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
    "dex_settled" -> "已确认脱壳完成：目标已注册的 DEX 全部完整落盘并停止增长"
    "absent" -> "未再观察到目标进程，不能当作脱壳完成"
    "error" -> "运行出错"
    else -> null
}

/**
 * A file-by-file step after the scan has stopped.
 *
 * Writing the per-DEX code files and moving half-read files into `partial/` both
 * cross the same slow output volume, so both report a count instead of leaving
 * the screen frozen. `done` advances on every entry, including the ones that
 * were skipped or failed, so the denominator always finishes.
 */
data class FileWork(
    val stage: String,
    val total: Long,
    val done: Long,
    val written: Long,
    val failed: Long,
) {
    val pending: Long get() = (total - done).coerceAtLeast(0)
    val percent: Int get() = if (total <= 0) 0 else (done * 100 / total).toInt().coerceIn(0, 100)

    val label: String get() {
        val what = when (stage) {
            "flush_work" -> "写入代码记录"
            "partial_work" -> "保留不完整文件"
            else -> "处理文件"
        }
        if (total <= 0) return "$what · 没有需要处理的文件"
        val tail = if (failed > 0) " · 失败 $failed 个" else ""
        if (pending == 0L) return "$what · 已完成 $total 个$tail"
        return "$what $done/$total · 还剩 $pending 个$tail"
    }

    companion object {
        fun checked(stage: String?, total: Long?, done: Long?, failed: Long?): FileWork? {
            if (stage == null || total == null || done == null) return null
            if (total !in 0L..5_000_000L) return null
            if (done !in 0L..total) return null
            val bad = (failed ?: 0).coerceIn(0L, done)
            return FileWork(stage, total, done, written = done - bad, failed = bad)
        }
    }
}

// Startup and event-stream failures use -1, not an exit code from the process.
fun runnerExitLabel(code: Int): String = if (code < 0) {
    "无法确认采集程序的退出码"
} else {
    "采集程序退出，退出码 $code"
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
    // Real unpacking progress: DEX addresses seen in the target vs fully saved.
    // `rejected` counts addresses proven not to be the target's code, so the
    // panel can explain why saved is below discovered instead of looking stuck.
    val discovered: Long? = null,
    val saved: Long? = null,
    val rejected: Long? = null,
    val repair: RepairWork? = null,
    /** Post-scan file work: code records being written, partial files being kept. */
    val fileWork: FileWork? = null,
    // Unlike startedAt (current collection/finalization phase), this is the log's time origin.
    val sessionStartedAt: Long = startedAt,
) {
    init { require(total >= 0 && completed in 0..total && stopping == (total > 0)) }
    val activeWork: RepairWork? get() = repair?.takeIf { stage == "repair" }
    // Never display a bare 100% when only the work list has ended.
    val percent: Int? get() = when {
        stage == "exit" -> 100
        else -> activeWork?.takeIf { it.processed < it.total }?.percent
            ?: fileWork?.takeIf { it.pending > 0 }?.percent
    }
    val label: String get() {
        val work = activeWork
        return when {
            !stopping -> unpackLabel()
                .joinToString(" · ")
            stage == "exit" -> "收尾完成 100%"
            work != null -> "已处理 ${work.processed}/${work.total}" + (percent?.let { "（$it%）" } ?: "")
            fileWork != null -> fileWork.label + (percent?.let { "（$it%）" } ?: "")
            completed > 0 -> "收尾 $completed/$total"
            else -> ""
        }
    }

    /**
     * The denominator is the DEX set actually seen in the target, never elapsed
     * time and never a guess about how much is left.
     */
    private fun unpackLabel(): List<String> = listOfNotNull(
        discovered?.takeIf { it > 0 }?.let { total ->
            "已发现 $total 个 DEX" +
                (saved?.let { " · 已完整落盘 ${minOf(it, total)} 个 DEX" } ?: "") +
                (rejected?.takeIf { it > 0 }?.let { " · 非目标 $it 个" } ?: "")
        },
        pending?.takeIf { it > 0 }?.let { "待拼装 $it 项" },
        rounds?.takeIf { it > 0 }?.let { "已扫描 $it 轮" },
    )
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
    private var collecting = CaptureProgress(false, 0, 0, "starting", startedAt)
    private var finalizing: CaptureProgress? = null
    val current: CaptureProgress get() = finalizing ?: collecting

    fun requestStop(now: Long) {
        if (finalizing == null) finalizing = CaptureProgress(true, 0, checkpoints.size, "request", now,
            sessionStartedAt = startedAt)
    }

    fun stopFailed() {
        if (finalizing?.stage == "request") finalizing = null
    }

    fun event(stage: String?, now: Long, reason: String? = null, rounds: Long? = null,
        pending: Long? = null, repair: RepairWork? = null,
        discovered: Long? = null, saved: Long? = null, rejected: Long? = null,
        fileWork: FileWork? = null) {
        if (stage == null || stage == "exit") return
        if (stage == "repair_work") {
            val previous = finalizing ?: return
            if (previous.stage == "repair" && repair != null && repair.follows(previous.repair)) {
                finalizing = previous.copy(repair = repair, fileWork = null)
            }
            return
        }
        if (stage == "flush_work" || stage == "partial_work") {
            val previous = finalizing ?: return
            if (fileWork == null) return
            // The last count of a step must stay visible: dropping it would blank
            // the label at exactly the moment the step ended.
            finalizing = previous.copy(fileWork = fileWork)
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
                // The repair count survives a checkpoint change on purpose: the
                // finished repair is what the result page reports, and clearing it
                // here dropped that result. The per-file step does not survive: it
                // belongs to the stage that just ended.
                repair = previous?.repair,
                sessionStartedAt = startedAt)
            return
        }
        if (finalizing != null && finalizing?.stage != "request") return
        when (stage) {
            "armed" -> if (collecting.stage == "starting") collecting = collecting.copy(stage = stage)
            // Output events do not invalidate the last known reason. The runner deduplicates it.
            "attached", "target_observed", "capturing" -> if (collecting.stage != "unpack") {
                collecting = collecting.copy(stage = stage)
            }
            // The reason names what unpacking is waiting for; the counters are the
            // real progress and stay put when only the reason changes.
            "unpack" -> if (reason != null) {
                collecting = collecting.copy(stage = stage, reason = reason,
                    rounds = rounds ?: collecting.rounds, pending = pending ?: collecting.pending,
                    discovered = discovered ?: collecting.discovered,
                    rejected = rejected ?: collecting.rejected,
                    saved = saved ?: collecting.saved)
            }
        }
    }

    fun confirmedExit(): CaptureProgress? = finalizing?.takeIf {
        it.stage == "run_finished" && it.completed == it.total - 1 &&
            it.reason != "error" && it.repair?.let { work -> work.failed == 0L && work.processed == work.total } != false
    }?.copy(completed = checkpoints.size, stage = "exit")
}
