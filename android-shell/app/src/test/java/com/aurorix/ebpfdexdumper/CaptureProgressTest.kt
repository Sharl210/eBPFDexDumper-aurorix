package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptureProgressTest {
    @Test fun onlyMeasuredChecksAdvanceAndNewEvidenceCanResetThem() {
        val tracker = CaptureProgressTracker(100, true)
        tracker.event("armed", 200)
        tracker.event("attached", 500)
        tracker.event("capturing", 900_000)
        assertEquals(0, tracker.current.percent)
        tracker.event("stability", 900_001, 1, 2, "checking")
        assertEquals("稳定检查 50%（1/2）", tracker.current.label)
        tracker.event("stability", 900_002, 3, 2)
        tracker.event("stability", 900_003, 0, 0)
        tracker.event(null, 900_004)
        assertEquals(50, tracker.current.percent)
        tracker.event("stability", 900_005, 0, 2, "changed")
        assertEquals(0, tracker.current.percent)
        assertEquals("changed", tracker.current.reason)
        tracker.event("stability", 900_006, 2, 2, "ready")
        assertFalse(tracker.current.stopping)
        assertNull(tracker.confirmedExit())
    }

    @Test fun requestIsImmediateAndIdempotentAndFailureRestoresLatestObservation() {
        val tracker = CaptureProgressTracker(1, true)
        tracker.requestStop(10)
        tracker.requestStop(20)
        tracker.event("stability", 30, 1, 2, "checking")
        assertTrue(tracker.current.stopping)
        assertEquals("收尾 0%（0/6）", tracker.current.label)
        assertEquals(10L, tracker.current.startedAt)
        tracker.stopFailed()
        assertFalse(tracker.current.stopping)
        assertEquals(1L, tracker.current.startedAt)
        assertEquals(50, tracker.current.percent)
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
            assertEquals(if (fix) 83 else 80, tracker.current.percent)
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
}
