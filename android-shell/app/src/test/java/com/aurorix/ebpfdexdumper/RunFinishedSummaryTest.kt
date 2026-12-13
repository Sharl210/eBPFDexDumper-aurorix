package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RunFinishedSummaryTest {
    @Test fun bpfModeReportsItsProbeCount() {
        assertEquals("模式 full · ART 探针 3", runFinishedSummary("full", 3))
        assertEquals("模式 lifecycle · ART 探针 0", runFinishedSummary("lifecycle", 0))
    }

    @Test fun mapsOnlyReportsZeroProbeCount() {
        assertEquals("模式 maps-only · ART 探针 0", runFinishedSummary("maps-only", 0))
    }

    @Test fun missingProbeCountKeepsTheModeOnly() {
        assertEquals("模式 maps-only", runFinishedSummary("maps-only", null))
    }

    @Test fun olderRunnersWithoutTheFieldFallBackToMessage() {
        assertNull(runFinishedSummary(null, null))
    }
}