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
        tracker.event("stability", 1_000, "pending", rounds = 12, pending = 5)
        repeat(84) { tracker.event("capturing", 1_100L + it) }
        tracker.event("attached", 5_000)
        assertEquals("完整检查 12 轮 · 待处理 5 项", tracker.current.label)
        assertEquals("pending", tracker.current.reason)
        tracker.event("stability", 10_000, "changed", rounds = 13, pending = 0)
        assertEquals("完整检查 13 轮 · 待处理 0 项", tracker.current.label)
        tracker.event("stability", 119_000, "ready", rounds = 29, pending = 0)
        assertNull(tracker.current.percent)
        assertFalse(tracker.current.stopping)
        assertNull(tracker.confirmedExit())
    }

    @Test fun requestIsImmediateAndIdempotentAndFailureRestoresLatestObservation() {
        val tracker = CaptureProgressTracker(1, true)
        tracker.requestStop(10)
        tracker.requestStop(20)
        tracker.event("stability", 30, "checking", rounds = 3, pending = 0)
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

    @Test fun longQuietObservationKeepsRunningUntilARealStopEvent() {
        val tracker = CaptureProgressTracker(0, false)
        tracker.event("armed", 50)
        tracker.event("attached", 200)
        // Ten minutes of polls with a passed stability check: neither the elapsed
        // time nor the quiet rounds are a stop event, so collection stays open.
        (0 until 600).forEach { second ->
            val now = 1_000L + second * 1_000L
            tracker.event("capturing", now)
            tracker.event("stability", now, "ready", rounds = second.toLong(), pending = 0)
        }
        assertFalse(tracker.current.stopping)
        assertEquals(0, tracker.current.completed)
        assertNull(tracker.current.percent)
        assertNull(tracker.confirmedExit())
        assertEquals("完整检查 599 轮 · 待处理 0 项", tracker.current.label)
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
        assertNull(stopLabel("ready"))
        assertEquals("收到停止请求", stopLabel("requested"))
        assertEquals("运行出错", stopLabel("error"))
        assertTrue(stopLabel("target_exited")!!.contains("退出"))
        assertTrue(stopLabel("observation_quiet")!!.contains("未确认"))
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
            reason = null, rounds = null, pending = null, repair = null, records = null, count = null)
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
}
