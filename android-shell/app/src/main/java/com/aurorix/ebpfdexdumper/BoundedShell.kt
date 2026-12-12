package com.aurorix.ebpfdexdumper

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Drains output while the process runs, so a full pipe cannot bypass the deadline. */
internal object BoundedShell {
    fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    fun root(command: String, timeoutSeconds: Long = 10): String = run(command, timeoutSeconds).first

    fun rootWithExitCode(command: String, timeoutSeconds: Long = 10): Pair<String, Int> = run(command, timeoutSeconds)

    private fun run(command: String, timeoutSeconds: Long): Pair<String, Int> {
        val process = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
        val output = ByteArrayOutputStream()
        val failure = AtomicReference<Throwable?>()
        val reader = Thread {
            try {
                process.inputStream.use { it.copyTo(output) }
            } catch (error: Throwable) {
                failure.set(error)
            }
        }.apply { isDaemon = true; start() }
        try {
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.inputStream.close()
                throw IOException("Root 命令超时（${timeoutSeconds}秒）")
            }
            reader.join(1000)
            if (reader.isAlive) throw IOException("Root 输出未结束")
            failure.get()?.let { throw IOException("读取 Root 输出失败", it) }
            val text = output.toString("UTF-8")
            return text to process.exitValue()
        } finally {
            process.destroy()
        }
    }
}
