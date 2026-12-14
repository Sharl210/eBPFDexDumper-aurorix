package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Test

class ElapsedStampTest {
    @Test fun printsSecondsWithOneDecimal() {
        // A real run lasted 424240 ms; the panel showed that raw and the unit had
        // to be divided by hand before two lines could be compared.
        assertEquals("[+0.0s]", elapsedStamp(0))
        assertEquals("[+0.2s]", elapsedStamp(156))
        assertEquals("[+1.2s]", elapsedStamp(1241))
        assertEquals("[+17.8s]", elapsedStamp(17785))
        assertEquals("[+424.2s]", elapsedStamp(424240))
    }

    @Test fun roundsRatherThanTruncating() {
        assertEquals("[+1.0s]", elapsedStamp(999))
        assertEquals("[+0.5s]", elapsedStamp(450))
        assertEquals("[+0.5s]", elapsedStamp(549))
    }

    @Test fun keepsLongRunsReadable() {
        assertEquals("[+600.0s]", elapsedStamp(600_000))
        assertEquals("[+3600.0s]", elapsedStamp(3_600_000))
    }

    @Test fun aNegativeClockReadsAsZeroNotAsNegativeTime() {
        // Elapsed comes from subtracting two clock reads; a negative value would
        // mean the clocks moved, and rendering it as "-0.1s" would look like a bug
        // in the capture rather than in the clock.
        assertEquals("[+0.0s]", elapsedStamp(-1))
        assertEquals("[+0.0s]", elapsedStamp(-12345))
    }

    @Test fun noThousandsSeparatorOrGrouping() {
        // String.format with a grouping locale would render 1234 s as "1,234.0s",
        // which is unreadable in a narrow panel column.
        assertEquals("[+1234.0s]", elapsedStamp(1_234_000))
    }
}
