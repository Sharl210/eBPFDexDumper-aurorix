package com.aurorix.ebpfdexdumper

import android.util.Log
import java.util.concurrent.TimeUnit

/**
 * Ends a target app's processes.
 *
 * A run needs both ends of the target's life to be ours: a process that was
 * already running keeps its own warm ART state and would be probed in whatever
 * shape it happened to be in, and a process left behind after the run keeps
 * whatever the probes touched. `am force-stop` is the one call that ends every
 * process of a package, including ones started by another profile.
 *
 * The kill runs through `su` because the app already has it and because it must
 * not depend on the target being foreground. It never starts the target: the
 * official launch path stays the only thing that does, so a killed app cannot
 * come back before the probes are ready.
 */
object TargetProcess {
    private const val TAG = "AurorixTarget"
    private const val TIMEOUT_SECONDS = 10L

    /**
     * Force-stops [packageName] and waits for the call to return.
     *
     * Returns true when `am` reported no failure. A running target is confirmed
     * gone separately by the caller: `force-stop` returning success only means
     * the command was accepted.
     */
    fun kill(packageName: String, userId: Int = 0): Boolean {
        if (packageName.isBlank()) return false
        val command = buildList {
            add("am")
            if (userId != 0) {
                add("--user"); add(userId.toString())
            }
            add("force-stop")
            add(packageName)
        }
        return try {
            val process = ProcessBuilder(listOf("su", "-c", command.joinToString(" ") { ShellQuote.of(it) }))
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                Log.w(TAG, "force-stop timed out for $packageName")
                return false
            }
            val failed = process.exitValue() != 0 ||
                output.contains("Error", ignoreCase = true) ||
                output.contains("Exception", ignoreCase = true)
            if (failed) {
                Log.w(TAG, "force-stop failed for $packageName: ${output.trim()}")
            } else {
                Log.i(TAG, "force-stop issued for $packageName (user $userId)")
            }
            !failed
        } catch (error: Exception) {
            Log.w(TAG, "force-stop could not run for $packageName: ${error.message}")
            false
        }
    }
}
