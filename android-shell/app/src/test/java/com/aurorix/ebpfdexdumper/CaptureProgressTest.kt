package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptureProgressTest {
    @Test fun repeatedOutputCannotClearPendingOrInventCoverage() {
        val tracker = CaptureProgressTracker(100, true)
        tracker.event("armed", 200)
        tracker.event("attached", 500)
        assertNull(tracker.current.percent)
        assertEquals("", tracker.current.label)
        tracker.event("unpack", 1_000, "pending", rounds = 12, pending = 5, discovered = 9, saved = 7)
        repeat(84) { tracker.event("capturing", 1_100L + it) }
        tracker.event("attached", 5_000)
        // The denominator is the DEX set seen in the target, and the counters stay
        // put when only unrelated events arrive.
        assertEquals("已发现 9 个 DEX · 已完整落盘 7 个 DEX · 待拼装 5 项 · 已扫描 12 轮", tracker.current.label)
        assertEquals("pending", tracker.current.reason)
        tracker.event("unpack", 10_000, "changed", rounds = 13, pending = 0, discovered = 13, saved = 13)
        assertEquals("已发现 13 个 DEX · 已完整落盘 13 个 DEX · 已扫描 13 轮", tracker.current.label)
        tracker.event("unpack", 119_000, "dex_settled", rounds = 29, pending = 0, discovered = 13, saved = 13)
        assertNull(tracker.current.percent)
        assertFalse(tracker.current.stopping)
        assertNull(tracker.confirmedExit())
    }

    @Test fun rejectedAddressesExplainWhySavedIsBelowDiscovered() {
        // A real run saved 5 files out of 84 addresses because framework jars are
        // mapped into the target. The panel must say so, not look stuck.
        val tracker = CaptureProgressTracker(1, true)
        tracker.event("unpack", 1_000, "waiting", rounds = 6, pending = 0,
            discovered = 84, saved = 5, rejected = 79)
        assertEquals("已发现 84 个 DEX · 已完整落盘 5 个 DEX · 非目标 79 个 · 已扫描 6 轮",
            tracker.current.label)
        // A zero count is not worth a clause.
        tracker.event("unpack", 2_000, "waiting", rounds = 7, pending = 0,
            discovered = 6, saved = 6, rejected = 0)
        assertEquals("已发现 6 个 DEX · 已完整落盘 6 个 DEX · 已扫描 7 轮", tracker.current.label)
    }

    @Test fun requestIsImmediateAndIdempotentAndFailureRestoresLatestObservation() {
        val tracker = CaptureProgressTracker(1, true)
        tracker.requestStop(10)
        tracker.requestStop(20)
        tracker.event("unpack", 30, "checking", rounds = 3, pending = 0)
        assertTrue(tracker.current.stopping)
        assertNull(tracker.current.percent)
        assertEquals(10L, tracker.current.startedAt)
        tracker.stopFailed()
        assertFalse(tracker.current.stopping)
        assertEquals(1L, tracker.current.startedAt)
        assertEquals("checking", tracker.current.reason)
        tracker.requestStop(40)
        tracker.event("draining", 50, reason = "requested")
        tracker.stopFailed()
        tracker.event("capturing", 60)
        assertEquals("draining", tracker.current.stage)
        assertEquals(1, tracker.current.completed)
        assertEquals(40L, tracker.current.startedAt)
    }

    @Test fun elapsedTimeKeepsTheLogOriginAcrossStopRetryAndFinalization() {
        for (manual in listOf(false, true)) {
            val tracker = CaptureProgressTracker(5_000, false)
            tracker.event("armed", 5_100)
            assertEquals(tracker.startedAt, tracker.current.sessionStartedAt)
            if (manual) {
                tracker.requestStop(140_000)
                assertEquals(5_000L, tracker.current.sessionStartedAt)
                tracker.stopFailed()
                assertEquals(5_000L, tracker.current.sessionStartedAt)
                tracker.requestStop(150_000)
            }
            tracker.event("draining", 151_000, if (manual) "requested" else "dex_settled")
            assertEquals(if (manual) 150_000L else 151_000L, tracker.current.startedAt)
            assertEquals(5_000L, tracker.current.sessionStartedAt)
            listOf("flush", "report", "done", "run_finished").forEachIndexed { index, stage ->
                tracker.event(stage, 152_000L + index)
                assertEquals(5_000L, tracker.current.sessionStartedAt)
            }
            assertEquals(5_000L, checkNotNull(tracker.confirmedExit()).sessionStartedAt)
        }
    }

    @Test fun repairChangesTheDenominatorAndOnlyRealExitCanFinish() {
        for (fix in listOf(false, true)) {
            val stages = if (fix) listOf("draining", "flush", "repair", "report", "done")
                else listOf("draining", "flush", "report", "done")
            val tracker = CaptureProgressTracker(1, fix)
            for ((index, stage) in stages.withIndex()) {
                tracker.event(stage, 20L + index)
                tracker.event(stage, 50L + index)
                assertEquals(index + 1, tracker.current.completed)
                assertEquals(stages.size + 1, tracker.current.total)
                assertEquals(20L, tracker.current.startedAt)
                assertNull(tracker.confirmedExit())
            }
            tracker.event("run_finished", 60)
            tracker.event("exit", 70)
            assertNull(tracker.current.percent)
            assertEquals(100, tracker.confirmedExit()?.percent)
        }
    }

    @Test fun missingOrOutOfOrderEventsNeverReceiveCredit() {
        val tracker = CaptureProgressTracker(1, true)
        tracker.requestStop(2)
        tracker.event("flush", 3)
        assertEquals("request", tracker.current.stage)
        tracker.event("draining", 4)
        tracker.event("report", 5)
        assertEquals("draining", tracker.current.stage)
        tracker.event("run_finished", 6)
        tracker.event("flush", 7)
        assertEquals(1, tracker.current.completed)
        assertNull(tracker.confirmedExit())
    }

    @Test fun repairCountsAttemptedFilesSeparatelyFromSuccessfulWrites() {
        val tracker = CaptureProgressTracker(100, true)
        fun work(written: Long, failed: Long, total: Long = 97) =
            tracker.event("repair_work", 300, repair = RepairWork.checked(total, written, failed, 11))
        tracker.event("draining", 200, "requested")
        tracker.event("flush", 250)
        work(10, 1)
        assertNull(tracker.current.repair)
        tracker.event("repair", 280)
        work(0, 0)
        work(42, 1)
        assertEquals(44, tracker.current.percent)
        assertEquals("已处理 43/97（44%）", tracker.current.label)
        work(42, 0)
        work(43, 1, total = 200)
        work(97, 1)
        assertEquals(43L, tracker.current.repair?.processed)
        work(95, 2)
        assertNull(tracker.current.percent)
        tracker.event("report", 400)
        work(96, 1)
        tracker.event("done", 500)
        tracker.event("run_finished", 600)
        assertEquals("修复已处理 97/97 · 写入 95 · 失败 2 · 跳过重复 11", tracker.current.repair?.summary)
        assertEquals("requested", tracker.current.reason)
        assertNull(tracker.confirmedExit())
        val state = CaptureState(status = "部分完成", completion = "partial", completionSuccess = false,
            files = 179, runnerPid = 42, progress = tracker.current)
        assertEquals("partial", state.resultAtExit(0, false, tracker.confirmedExit()))
        assertFalse(state.description.contains("100%"))
        assertFalse(state.description.contains("5/6"))
    }

    @Test fun elapsedTimeAndRoundsNeverStandInForACompletionEvent() {
        val tracker = CaptureProgressTracker(0, false)
        tracker.event("armed", 50)
        tracker.event("attached", 200)
        // Ten minutes of polls while the DEX set is still growing: neither the
        // elapsed time nor the round count is a completion event, so collection
        // stays open however quiet the output looks.
        (0 until 600).forEach { second ->
            val now = 1_000L + second * 1_000L
            tracker.event("capturing", now)
            tracker.event("unpack", now, "unfinished", rounds = second.toLong(), pending = 0,
                discovered = 40L + second, saved = 40L + second)
        }
        assertFalse(tracker.current.stopping)
        assertEquals(0, tracker.current.completed)
        assertNull(tracker.current.percent)
        assertNull(tracker.confirmedExit())
        assertEquals("已发现 639 个 DEX · 已完整落盘 639 个 DEX · 已扫描 599 轮", tracker.current.label)
        val state = CaptureState(progress = tracker.current, runnerPid = 42)
        assertEquals("failed", state.resultAtExit(0, false, tracker.confirmedExit()))
        assertEquals("failed", state.resultAtExit(1, false, null))
        assertEquals("failed", state.resultAtExit(0, true, null))
        assertEquals("partial", state.copy(completion = "partial").resultAtExit(0, false, null))
        assertEquals("no_data", state.copy(completion = "no_data").resultAtExit(0, false, null))
        assertEquals("failed", state.copy(completion = "completed", completionSuccess = true)
            .resultAtExit(0, false, null))
    }

    @Test fun onlyObservedStopReasonsAreNamed() {
        assertNull(stopLabel(null))
        assertNull(stopLabel("time_limit"))
        assertNull(stopLabel("waiting"))
        assertNull(stopLabel("target_exited"))
        assertEquals("收到停止请求", stopLabel("requested"))
        assertEquals("运行出错", stopLabel("error"))
        // Only a confirmed finished copy claims completion.
        assertTrue(stopLabel("dex_settled")!!.contains("脱壳完成"))
        assertFalse(stopLabel("dex_settled")!!.contains("未确认"))
        // Losing sight of the target is not completion either.
        assertTrue(stopLabel("absent")!!.contains("不能当作脱壳完成"))
    }

    @Test fun runnerReportAndExitCodeAreNotTargetExitEvents() {
        assertEquals("采集程序报告结果", eventLabel("run_finished"))
        assertEquals("采集程序退出，退出码 0", runnerExitLabel(0))
        assertEquals("采集程序退出，退出码 1", runnerExitLabel(1))
        assertEquals("无法确认采集程序的退出码", runnerExitLabel(-1))
    }

    @Test fun finalizationDoesNotClaimCoverageEvenWhenStopReasonIsMissing() {
        for (reason in listOf("dex_settled", "absent", "requested", null)) {
            val tracker = CaptureProgressTracker(0, false)
            tracker.event("draining", 10, reason)
            listOf("flush", "report", "done", "run_finished").forEach { tracker.event(it, 20) }
            val result = CaptureState(running = false, completion = "completed", completionSuccess = true,
                progress = tracker.confirmedExit(), files = 1, runnerPid = 99)
            assertTrue(result.details.contains("收尾完成 100%"))
            // Even a settled copy is only "what this run saw", never full coverage.
            assertTrue(result.details.contains("是否采集完整：未确认"))
            // Only the settled reason may claim a confirmed finished copy.
            assertEquals(reason == "dex_settled", result.details.contains("已确认脱壳完成"))
        }
    }

    @Test fun conflictingResultReportsCannotTurnIntoConfirmedSuccess() {
        val tracker = CaptureProgressTracker(1, false)
        listOf("draining", "flush", "report", "done", "run_finished").forEach { tracker.event(it, 20) }
        val confirmed = checkNotNull(tracker.confirmedExit())
        val initial = CaptureState(progress = tracker.current, runnerPid = 99, files = 1)
        val success = initial.withResultReport("completed", true)
        assertEquals(success, success.withResultReport("completed", true))
        assertEquals("completed", success.resultAtExit(0, false, confirmed))
        val alternatives = listOf<Pair<String?, Boolean?>>(
            "partial" to false, "no_data" to false, "failed" to false,
            "completed" to false, "completed" to null, null to null,
        )
        for ((status, flag) in alternatives) {
            val other = initial.withResultReport(status, flag)
            assertEquals(other, other.withResultReport(status, flag))
            for (conflict in listOf(success.withResultReport(status, flag), other.withResultReport("completed", true))) {
                val replayed = conflict.withResultReport("completed", true)
                assertTrue(replayed.conflictingReports)
                assertEquals("failed", replayed.resultAtExit(0, false, confirmed))
                assertFalse(replayed.description.contains("100%"))
            }
        }
    }

    @Test fun normalExitRequiresBothOrderedWorkAndExplicitSuccess() {
        val tracker = CaptureProgressTracker(0, false)
        tracker.event("draining", 100, "requested")
        listOf("flush", "report", "done", "run_finished").forEach { tracker.event(it, 200) }
        val state = CaptureState(progress = tracker.current, runnerPid = 99, completion = "completed",
            completionSuccess = true, files = 1)
        val confirmed = tracker.confirmedExit()
        assertEquals("completed", state.resultAtExit(0, false, confirmed))
        assertEquals("failed", state.resultAtExit(0, false, null))
        assertEquals("failed", state.resultAtExit(-1, false, confirmed))
        assertEquals("failed", state.copy(completionSuccess = false).resultAtExit(0, false, confirmed))
        assertEquals("failed", state.copy(runnerPid = null).resultAtExit(0, false, confirmed))
    }

    @Test fun countsWithNoDenominatorOrInvalidPartsAreIgnored() {
        assertNull(RepairWork.checked(0, 0, 0, 0))
        assertNull(RepairWork.checked(3, null, 1, 0))
        assertNull(RepairWork.checked(3, -1, 1, 0))
        assertNull(RepairWork.checked(3, 2, 2, 0))
        assertNull(RepairWork.checked(3, 2, 0, -1))
        assertNull(RepairWork.checked(Long.MAX_VALUE, 1, 0, 0))
    }

    @Test fun diagnosticsNeverCountAsWrittenBytesAndWarningsHaveContext() {
        val output = RunnerEvent(runId = null, event = "artifact", kind = "file", bytes = 1_048_576,
            success = true, message = null, stage = null, path = null, sha256 = null, validation = null,
            files = null, pid = null, status = null, launchReady = null, probeMode = null, attachedArt = null,
            reason = null, rounds = null, pending = null, discovered = null, saved = null,
            rejected = null,
            repair = null, records = null, count = null)
        val warning = output.copy(event = "warning", kind = "method_records_without_dex_body", records = 7)
        val stats = OutputStats().observe(output).observe(output.copy(success = false))
            .observe(output.copy(kind = "dex-partial")).observe(warning)
            .observe(warning.copy(kind = "producer_loss", count = 3))
        assertEquals("1.00 MiB", stats.size)
        assertEquals(1L, stats.partialNotices)
        assertEquals(7L, stats.missingRecords)
        assertEquals(3L, stats.lostEvents)
        assertTrue(warning.warningText().contains("7 条"))
        assertTrue(warning.copy(kind = null, reason = "detail").warningText().contains("detail"))
        assertTrue(warning.copy(kind = null).warningText().isNotBlank())
    }

    // "丢失 / 缺少主体 / 不完整" read as a malfunction of the app rather than a
    // stated limit. The summary still has to say what happened and what it cost.
    @Test fun missingDataIsDescribedAsAReachedLimitNotAFault() {
        val stats = OutputStats(bytes = 0, partialNotices = 3, missingRecords = 15_151, lostEvents = 6_406_552)
        val text = stats.issues
        assertFalse(text.contains("丢失"))
        assertFalse(text.contains("缺少主体"))
        assertTrue(text.contains("3 个文件只保存了一部分"))
        assertTrue(text.contains("15151 条方法记录"))
        assertTrue(text.contains("6406552 处"))
        // A reader has no way to act on "缓冲" or "运行时事件"; both described
        // the mechanism instead of the thing that happened.
        assertFalse(text.contains("缓冲"))
        assertFalse(text.contains("运行时事件"))
    }

    @Test fun a_full_bufferLossSaysItDidNotAffectSavedFiles() {
        val event = RunnerEvent(runId = null, event = "warning", message = null, stage = null,
            path = null, kind = "producer_loss", bytes = null, sha256 = null, validation = null,
            success = null, files = null, pid = null, status = null, launchReady = null,
            probeMode = null, attachedArt = null, reason = null, rounds = null, pending = null,
            discovered = null, saved = null, rejected = null, repair = null,
            records = null, count = 4_096)
        val text = event.warningText()
        assertFalse(text.startsWith("丢失"))
        assertFalse(text.contains("缓冲"))
        assertFalse(text.contains("运行时事件"))
        assertTrue(text.contains("没跟上"))
        assertTrue(text.contains("已保存的文件不受影响"))
        // The magnitude has to survive the rewording: without it a reader cannot
        // tell a rounding miss from one that cost whole files.
        assertTrue(text.contains("4096"))
    }

    @Test fun perFileWorkShowsWhatIsLeftRatherThanAFrozenScreen() {
        val work = FileWork.checked("flush_work", 120, 30, 2)!!
        assertEquals(90L, work.pending)
        assertEquals(25, work.percent)
        assertTrue(work.label.contains("写入代码记录"))
        assertTrue(work.label.contains("剩 90"))
    }

    @Test fun perFileWorkNeverReportsAStalledRatio() {
        // Every entry advances `done`, including skipped ones, so a finished step
        // reads as finished instead of stopping short of its own denominator.
        val done = FileWork.checked("partial_work", 3, 3, 1)!!
        assertEquals(0L, done.pending)
        assertEquals(100, done.percent)
        assertTrue(done.label.contains("已完成 3 个"))
        assertTrue(done.label.contains("失败 1 个"))
    }

    // The slowest stretch of a real run had no status at all: the panel went from
    // "开始收尾" to "flush" after 22 seconds of nothing. Both file steps must be
    // able to say what they are doing and how much is left.
    @Test fun theFinishStepsReportProgressInsteadOfFreezing() {
        val tracker = CaptureProgressTracker(startedAt = 0, autoFix = true)
        tracker.event("draining", 100, "requested")
        tracker.event("partial_work", 200, fileWork = FileWork.checked("partial_work", 3, 1, 0))
        assertEquals("保留不完整文件 1/3 · 还剩 2 个（33%）", tracker.current.label)
        tracker.event("flush", 300)
        tracker.event("flush_work", 400, fileWork = FileWork.checked("flush_work", 120, 30, 0))
        assertEquals("写入代码记录 30/120 · 还剩 90 个（25%）", tracker.current.label)
        tracker.event("flush_work", 500, fileWork = FileWork.checked("flush_work", 120, 120, 0))
        // Finished work stays readable: the count does not vanish when it ends.
        assertEquals("写入代码记录 · 已完成 120 个", tracker.current.label)
    }

    // "just make the buffer bigger" is the wrong answer when the ring that filled
    // is a diagnostic one. The warning has to say which source ran out.
    @Test fun aFullRingSaysWhichSourceRanOut() {
        val event = RunnerEvent(runId = null, event = "warning", message = null, stage = null,
            path = null, kind = "producer_loss", bytes = null, sha256 = null, validation = null,
            success = null, files = null, pid = null, status = null, launchReady = null,
            probeMode = null, attachedArt = null, reason = null, rounds = null, pending = null,
            discovered = null, saved = null, rejected = null, repair = null,
            records = null, count = 5_009_011,
            lossBySource = mapOf("total" to 5_009_011L, "method_ring" to 5_000_000L,
                "layout_debug_ring" to 9_011L))
        val text = event.warningText()
        assertTrue(text.contains("5009011"))
        assertTrue(text.contains("方法调用记录"))
        assertTrue(text.contains("调试诊断"))
        assertFalse(text.contains("缓冲"))
        assertFalse(text.contains("运行时事件"))
    }

    @Test fun everyLossSlotHasAReadableName() {
        for (slot in listOf("dex_header_ring", "method_ring", "dex_chunk_ring",
            "read_failure_ring", "layout_debug_ring", "native_buffer_ring", "map_update")) {
            assertFalse("unmapped slot: $slot", lossSlotLabel(slot) == slot)
        }
    }

    @Test fun impossiblePerFileCountsAreRejected() {
        assertNull(FileWork.checked("flush_work", 10, 11, 0))
        assertNull(FileWork.checked("flush_work", -1, 0, 0))
        assertNull(FileWork.checked(null, 10, 1, 0))
        assertNull(FileWork.checked("flush_work", 10, null, 0))
    }
}
