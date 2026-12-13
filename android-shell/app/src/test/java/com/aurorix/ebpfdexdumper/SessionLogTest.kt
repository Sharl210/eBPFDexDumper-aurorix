package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLogTest {
    @Test fun copyIsNotLimitedToTheVisibleTail() {
        val log = SessionLog()
        val lines = (1..350).map { "event $it" }
        lines.forEach(log::append)
        assertEquals(lines.takeLast(200), log.preview().lines())
        assertEquals(lines, log.snapshot().lines())
    }

    @Test fun preserveHeaderAndLatestErrorWithVisibleOmission() {
        val log = SessionLog(100)
        log.append("session start")
        repeat(60) { log.append("diagnostic $it") }
        log.append("failure at exit")
        val text = log.snapshot()
        assertTrue(text.startsWith("session start\n"))
        assertTrue(text.contains("已省略"))
        assertTrue(text.endsWith("failure at exit"))
        log.clear()
        assertEquals("", log.snapshot())
        log.append("next run")
        assertEquals("next run", log.preview())
    }

    @Test fun oversizedDiagnosticIsBoundedAndDoesNotBlockLaterMessages() {
        val log = SessionLog(100)
        log.append("header")
        log.append("x".repeat(10_000))
        assertTrue(log.snapshot().length < 130)
        log.append("end")
        assertTrue(log.snapshot().endsWith("end"))
        assertFalse(log.snapshot().contains("xxxx"))
    }
}
