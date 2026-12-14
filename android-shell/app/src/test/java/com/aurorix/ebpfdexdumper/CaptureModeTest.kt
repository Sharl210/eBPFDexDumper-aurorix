package com.aurorix.ebpfdexdumper

import org.junit.Assert.assertEquals
import org.junit.Test

class CaptureModeTest {
    @Test fun cliValuesAreStableAndUnknownValuesUseFullDefault() {
        assertEquals("full", CaptureMode.FULL.cliValue)
        assertEquals("lifecycle", CaptureMode.LIFECYCLE.cliValue)
        assertEquals("maps-only", CaptureMode.MAPS_ONLY.cliValue)
        assertEquals(CaptureMode.FULL, CaptureMode.fromValue(null))
        assertEquals(CaptureMode.FULL, CaptureMode.fromValue("unknown"))
        assertEquals(CaptureMode.LIFECYCLE, CaptureMode.fromValue("lifecycle"))
        assertEquals(CaptureMode.MAPS_ONLY, CaptureMode.fromValue("maps-only"))
    }

    @Test fun everyRadioChoiceMapsToTheRunnerCliValue() {
        assertEquals(
            "full",
            CaptureMode.fromRadioButtonId(10, 10, 11, 12, 13).cliValue,
        )
        assertEquals(
            "lifecycle",
            CaptureMode.fromRadioButtonId(11, 10, 11, 12, 13).cliValue,
        )
        assertEquals(
            "minimal",
            CaptureMode.fromRadioButtonId(13, 10, 11, 12, 13).cliValue,
        )
        assertEquals(
            "maps-only",
            CaptureMode.fromRadioButtonId(12, 10, 11, 12, 13).cliValue,
        )
        assertEquals(
            "full",
            CaptureMode.fromRadioButtonId(-1, 10, 11, 12, 13).cliValue,
        )
    }

    @Test fun persistedModeRestoresTheSameRadioChoice() {
        assertEquals(10, CaptureMode.FULL.radioButtonId(10, 11, 12, 13))
        assertEquals(11, CaptureMode.LIFECYCLE.radioButtonId(10, 11, 12, 13))
        assertEquals(13, CaptureMode.MINIMAL.radioButtonId(10, 11, 12, 13))
        assertEquals(12, CaptureMode.MAPS_ONLY.radioButtonId(10, 11, 12, 13))
    }
}
