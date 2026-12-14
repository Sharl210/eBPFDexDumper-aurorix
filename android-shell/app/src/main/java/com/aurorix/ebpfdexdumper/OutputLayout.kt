package com.aurorix.ebpfdexdumper

import android.content.Context
import android.os.Environment
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Decides where a run writes its files.
 *
 * Default layout puts everything under the public Downloads folder so the user
 * can pull results with any file manager or over USB:
 *
 * ```
 * Download/Aurorix eBPF脱壳/<package>/<yyyy-MM-dd_HH-mm-ss>/
 * ```
 *
 * The root is configurable because the app already runs privileged code; a user
 * who wants results on a USB stick or an SD card should not be blocked by a
 * hard-coded path.
 */
object OutputLayout {
    const val DEFAULT_ROOT_NAME = "Aurorix eBPF脱壳"

    /** Fixed public Downloads path; access failures must not move users' output. */
    @Suppress("UNUSED_PARAMETER", "DEPRECATION")
    fun defaultRoot(context: Context): File = File(
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
        DEFAULT_ROOT_NAME,
    )

    /** Previous versions could silently select this directory. Keep it discoverable. */
    fun legacyRoots(context: Context): List<File> = listOfNotNull(
        context.getExternalFilesDir(null)?.let { File(it, DEFAULT_ROOT_NAME) }
    ).filter { it != defaultRoot(context) && it.exists() }

    /** Directory for one run: `<root>/<package>/<timestamp>/`. */
    fun runDirectory(root: File, packageName: String, now: Long = System.currentTimeMillis()): File {
        require(packageName.matches(Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+"))) { "应用包名无效" }
        val stamp = SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.US).format(Date(now))
        return File(File(root, packageName), stamp)
    }
}

/** Persists user choices shared by the capture UI. */
class OutputPreference(private val appContext: Context) {
    private val prefs = appContext.getSharedPreferences("aurorix", Context.MODE_PRIVATE)

    var root: String
        get() = prefs.getString(KEY_ROOT, null) ?: OutputLayout.defaultRoot(appContext).absolutePath
        set(value) {
            prefs.edit().putString(KEY_ROOT, value).apply()
        }

    var mode: CaptureMode
        get() = CaptureMode.fromValue(prefs.getString(KEY_MODE, null))
        set(value) {
            prefs.edit().putString(KEY_MODE, value.cliValue).apply()
        }

    fun isDefault(): Boolean =
        File(root).absolutePath == OutputLayout.defaultRoot(appContext).absolutePath

    /**
     * The four option switches, remembered exactly as the user left them.
     *
     * A switch that resets on every launch teaches the user to re-check it before
     * each run, which is worse than a wrong default: a wrong default is at least
     * visible, a reset one silently changes what the next run does. Trace and
     * native-buffer default off because they are opt-in work; auto-fix and
     * native-elf default on because leaving them out loses data the user asked
     * for.
     */
    var trace: Boolean
        get() = prefs.getBoolean(KEY_TRACE, false)
        set(value) {
            prefs.edit().putBoolean(KEY_TRACE, value).apply()
        }

    var autoFix: Boolean
        get() = prefs.getBoolean(KEY_AUTO_FIX, true)
        set(value) {
            prefs.edit().putBoolean(KEY_AUTO_FIX, value).apply()
        }

    var nativeElf: Boolean
        get() = prefs.getBoolean(KEY_NATIVE_ELF, false)
        set(value) {
            prefs.edit().putBoolean(KEY_NATIVE_ELF, value).apply()
        }

    var nativeBuffer: Boolean
        get() = prefs.getBoolean(KEY_NATIVE_BUFFER, false)
        set(value) {
            prefs.edit().putBoolean(KEY_NATIVE_BUFFER, value).apply()
        }

    /**
     * The target chosen last time, so opening the app does not start at an empty
     * picker. Stored as one opaque entry rather than six keys: a half-written
     * selection would otherwise render a target with the wrong UID or user,
     * and that decides which process gets probed.
     */
    var target: InstalledApp?
        get() = prefs.getString(KEY_TARGET, null)?.let(::decodeTarget)
        set(value) {
            prefs.edit().apply {
                if (value == null) remove(KEY_TARGET) else putString(KEY_TARGET, encodeTarget(value))
            }.apply()
        }

    private fun encodeTarget(app: InstalledApp): String = listOf(
        app.packageName,
        app.label,
        app.versionName ?: "",
        app.uid.toString(),
        app.isSystem.toString(),
        app.userId.toString(),
        app.isClone.toString(),
    ).joinToString("\u0000")

    private fun decodeTarget(stored: String): InstalledApp? {
        val parts = stored.split("\u0000")
        if (parts.size != 7) return null
        val uid = parts[3].toIntOrNull() ?: return null
        val user = parts[5].toIntOrNull() ?: return null
        if (parts[0].isBlank() || uid <= 0) return null
        return InstalledApp(
            packageName = parts[0],
            label = parts[1].ifBlank { parts[0] },
            versionName = parts[2].ifBlank { null },
            uid = uid,
            isSystem = parts[4].toBoolean(),
            userId = user,
            isClone = parts[6].toBoolean(),
        )
    }

    private companion object {
        const val KEY_ROOT = "output_root"
        const val KEY_MODE = "capture_mode"
        const val KEY_TARGET = "capture_target"
        const val KEY_TRACE = "opt_trace"
        const val KEY_AUTO_FIX = "opt_auto_fix"
        const val KEY_NATIVE_ELF = "opt_native_elf"
        const val KEY_NATIVE_BUFFER = "opt_native_buffer"
    }
}
