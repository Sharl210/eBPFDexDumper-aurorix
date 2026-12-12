package com.aurorix.ebpfdexdumper

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/** Lets Android resolve resource tables, locale and split APK resources. No per-package su. */
object ApkLabel {
    data class Metadata(val label: String, val version: String?, val isSystem: Boolean)
    private val cache = ConcurrentHashMap<String, Metadata>()

    @Suppress("DEPRECATION")
    fun metadata(context: Context, apkPath: String, installed: android.content.pm.ApplicationInfo? = null): Metadata? {
        val file = File(apkPath)
        val key = "$apkPath:${file.lastModified()}:${file.length()}:${context.resources.configuration.locales.toLanguageTags()}"
        cache[key]?.let { return it }
        val manager = context.packageManager
        val info = manager.getPackageArchiveInfo(apkPath, 0) ?: return null
        val app = info.applicationInfo ?: return null
        app.sourceDir = apkPath
        app.publicSourceDir = apkPath
        // Archive-only ApplicationInfo has no package resource path until both
        // source fields are set. Reuse the installed profile's split resource
        // paths only when it is the very same base APK.
        val profileInfo = installed ?: runCatching { manager.getApplicationInfo(info.packageName, 0) }.getOrNull()
        if (profileInfo != null && profileInfo.sourceDir == apkPath) {
            app.splitSourceDirs = profileInfo.splitSourceDirs
            app.splitPublicSourceDirs = profileInfo.splitPublicSourceDirs
            val installedLabel = manager.getApplicationLabel(profileInfo).toString()
            if (installedLabel.isNotBlank()) return Metadata(installedLabel, info.versionName,
                profileInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0).also { cache[key] = it }
        }
        val label = manager.getApplicationLabel(app).toString().ifBlank { info.packageName }
        return Metadata(label, info.versionName,
            (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0).also { cache[key] = it }
    }
}
