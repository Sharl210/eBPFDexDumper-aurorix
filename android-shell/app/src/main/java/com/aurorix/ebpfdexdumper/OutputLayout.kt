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

    /** Public Downloads directory, falling back to app-private storage. */
    fun defaultRoot(context: Context): File {
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val candidate = File(downloads, DEFAULT_ROOT_NAME)
        return if (canWrite(candidate)) candidate else File(context.getExternalFilesDir(null), DEFAULT_ROOT_NAME)
    }

    /** Directory for one run: `<root>/<package>/<timestamp>/`. */
    fun runDirectory(root: File, packageName: String, now: Long = System.currentTimeMillis()): File {
        val stamp = SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.US).format(Date(now))
        return File(File(root, packageName), stamp)
    }

    private fun canWrite(dir: File): Boolean {
        if (!dir.exists() && !dir.mkdirs()) return false
        return dir.isDirectory && dir.canWrite()
    }
}

/** Persists the user's choice of output root. */
class OutputPreference(private val appContext: Context) {
    private val prefs = appContext.getSharedPreferences("aurorix", Context.MODE_PRIVATE)

    var root: String
        get() = prefs.getString(KEY_ROOT, null) ?: OutputLayout.defaultRoot(appContext).absolutePath
        set(value) {
            prefs.edit().putString(KEY_ROOT, value).apply()
        }

    fun isDefault(): Boolean =
        File(root).absolutePath == OutputLayout.defaultRoot(appContext).absolutePath

    private companion object {
        const val KEY_ROOT = "output_root"
    }
}