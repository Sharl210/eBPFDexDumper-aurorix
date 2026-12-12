package com.aurorix.ebpfdexdumper

import java.io.IOException

/** Streaming transport decoder with a fixed four-byte header and one bounded payload. */
internal class RunnerFrameDecoder(
    private val maxFrameBytes: Int = 1 * 1024 * 1024,
    private val onFrame: (ByteArray) -> Unit,
) {
    private val header = ByteArray(4)
    private var headerBytes = 0
    private var payload: ByteArray? = null
    private var payloadBytes = 0
    private var ended = false

    fun feed(bytes: ByteArray, count: Int = bytes.size) {
        require(count in 0..bytes.size)
        var offset = 0
        while (offset < count) {
            if (ended) throw IOException("事件结束标记后仍有数据")
            val body = payload
            if (body == null) {
                val take = minOf(4 - headerBytes, count - offset)
                bytes.copyInto(header, headerBytes, offset, offset + take)
                headerBytes += take
                offset += take
                if (headerBytes == 4) {
                    val size = (header[0].toInt() and 255) or
                        ((header[1].toInt() and 255) shl 8) or
                        ((header[2].toInt() and 255) shl 16) or
                        ((header[3].toInt() and 255) shl 24)
                    headerBytes = 0
                    if (size == 0) ended = true
                    else {
                        if (size < 0 || size > maxFrameBytes) throw IOException("事件流出现异常长度 $size")
                        payload = ByteArray(size)
                    }
                }
            } else {
                val take = minOf(body.size - payloadBytes, count - offset)
                bytes.copyInto(body, payloadBytes, offset, offset + take)
                payloadBytes += take
                offset += take
                if (payloadBytes == body.size) {
                    payload = null
                    payloadBytes = 0
                    onFrame(body)
                }
            }
        }
    }

    fun finish() {
        if (headerBytes != 0 || payload != null) throw IOException("事件流末尾有不完整的帧")
        if (!ended) throw IOException("事件流缺少结束标记")
    }
}

/** A new run cannot consume a stale or unlabelled event from another run. */
internal class RunIdentityGate {
    var runId: String? = null
        private set

    fun accept(candidate: String?): Boolean {
        if (candidate.isNullOrEmpty()) return false
        if (runId == null) runId = candidate
        return runId == candidate
    }
}
