package com.aurorix.ebpfdexdumper

import java.io.ByteArrayOutputStream
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class RunnerFrameDecoderTest {
    private fun frame(body: ByteArray): ByteArray {
        val size = body.size
        return byteArrayOf(size.toByte(), (size ushr 8).toByte(),
            (size ushr 16).toByte(), (size ushr 24).toByte()) + body
    }

    @Test fun drainsMoreThan128KiBTailWithoutDroppingLastEvent() {
        val received = mutableListOf<ByteArray>()
        val decoder = RunnerFrameDecoder { received.add(it) }
        val transport = ByteArrayOutputStream()
        repeat(12) { transport.write(frame(ByteArray(24576) { it.toByte() })) }
        transport.write(frame("run_finished".toByteArray()))
        transport.write(ByteArray(4))
        val bytes = transport.toByteArray()
        var offset = 0
        while (offset < bytes.size) {
            val end = minOf(offset + 65536, bytes.size)
            decoder.feed(bytes.copyOfRange(offset, end))
            offset = end
        }
        decoder.finish()
        assertEquals(13, received.size)
        assertEquals("run_finished", received.last().toString(Charsets.UTF_8))
    }

    @Test fun parsesProbeModeAndAttachedArtFromRunFinished() {
        val event = RunnerEventParser.parse(
            """{"schema_version":1,"run_id":"run-1","event":"run_finished","probe_mode":"maps-only","attached_art":0}""",
        )
        assertNotNull(event)
        assertEquals("maps-only", event?.probeMode)
        assertEquals(0L, event?.attachedArt)
    }

    @Test fun acceptsOneByteFragmentsAndAdjacentFrames() {
        val received = mutableListOf<String>()
        val decoder = RunnerFrameDecoder { received.add(it.toString(Charsets.UTF_8)) }
        val bytes = frame("开始".toByteArray()) + frame("末事件".toByteArray()) + ByteArray(4)
        bytes.forEach { decoder.feed(byteArrayOf(it)) }
        decoder.finish()
        assertEquals(listOf("开始", "末事件"), received)
    }

    @Test fun deliversLastEventBeforeCallerCanPublishExit() {
        val order = mutableListOf<String>()
        val decoder = RunnerFrameDecoder { order.add(it.toString(Charsets.UTF_8)) }
        decoder.feed(frame("run_finished".toByteArray()) + ByteArray(4))
        decoder.finish()
        order.add("exit")
        assertEquals(listOf("run_finished", "exit"), order)
    }

    @Test fun rejectsNegativeLengthWithoutAllocating() {
        val decoder = RunnerFrameDecoder { fail("Invalid frame delivered") }
        assertThrows(IOException::class.java) { decoder.feed(byteArrayOf(-1, -1, -1, -1)) }
    }

    @Test fun rejectsOversizedLengthWithoutAllocating() {
        val decoder = RunnerFrameDecoder(maxFrameBytes = 16) { fail("Invalid frame delivered") }
        assertThrows(IOException::class.java) { decoder.feed(byteArrayOf(17, 0, 0, 0)) }
    }

    @Test fun rejectsTruncatedHeaderAndPayloadAtExit() {
        val header = RunnerFrameDecoder { fail("Invalid frame delivered") }
        header.feed(byteArrayOf(1, 0))
        assertThrows(IOException::class.java) { header.finish() }
        val payload = RunnerFrameDecoder { fail("Invalid frame delivered") }
        payload.feed(byteArrayOf(5, 0, 0, 0, 1, 2))
        assertThrows(IOException::class.java) { payload.finish() }
    }

    @Test fun rejectsBytesAfterEndMarker() {
        val decoder = RunnerFrameDecoder { fail("Invalid frame delivered") }
        assertThrows(IOException::class.java) { decoder.feed(ByteArray(5)) }
    }

    @Test fun rejectsMissingEndMarkerEvenAfterCompleteFrame() {
        val received = mutableListOf<String>()
        val decoder = RunnerFrameDecoder { received.add(it.toString(Charsets.UTF_8)) }
        decoder.feed(frame("run_finished".toByteArray()))
        assertThrows(IOException::class.java) { decoder.finish() }
        assertEquals(listOf("run_finished"), received)
    }

    @Test fun pinsRunIdAndRejectsOtherOrMissingIdentity() {
        val gate = RunIdentityGate()
        assertFalse(gate.accept(null))
        assertFalse(gate.accept(""))
        assertTrue(gate.accept("run-A"))
        assertFalse(gate.accept("run-B"))
        assertFalse(gate.accept(null))
        assertEquals("run-A", gate.runId)
        assertTrue(gate.accept("run-A"))
    }
}
