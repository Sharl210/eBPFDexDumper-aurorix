package com.aurorix.ebpfdexdumper

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

/** One installed package, as shown in the target picker. */
data class InstalledApp(
    val packageName: String,
    val label: String,
    val versionName: String?,
    val uid: Int,
    val isSystem: Boolean,
) {
    /** Case-insensitive match used by the picker search field. */
    fun matches(query: String): Boolean {
        val needle = query.trim()
        if (needle.isEmpty()) return true
        return label.contains(needle, ignoreCase = true) ||
            packageName.contains(needle, ignoreCase = true)
    }

    fun subtitle(): String = buildString {
        append(packageName)
        versionName?.takeIf { it.isNotBlank() }?.let { append(" · ").append(it) }
        append(" · UID ").append(uid)
    }
}

object AppCatalog {
    /**
     * Lists installed packages. PackageManager is the only source for labels:
     * `pm list packages` exposes names, paths and UIDs but never the resolved
     * label, because that needs resource lookup per APK.
     */
    fun load(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val manager = context.packageManager
        @Suppress("DEPRECATION")
        val packages = manager.getInstalledPackages(0)
        val rows = ArrayList<InstalledApp>(packages.size)
        for (info in packages) {
            val appInfo: ApplicationInfo = info.applicationInfo ?: continue
            val label = runCatching { manager.getApplicationLabel(appInfo).toString() }
                .getOrDefault(info.packageName)
            rows += InstalledApp(
                packageName = info.packageName,
                label = label.ifBlank { info.packageName },
                versionName = info.versionName,
                uid = appInfo.uid,
                isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            )
        }
        val filtered = if (includeSystem) rows else rows.filter { !it.isSystem }
        return filtered.sortedWith(
            compareBy<InstalledApp> { it.isSystem }
                .thenBy { it.label.lowercase() }
                .thenBy { it.packageName }
        )
    }

    /** Resolves the UID of a package name on Android versions without appInfo.uid. */
    fun uidOf(context: Context, packageName: String): Int {
        val manager = context.packageManager
        @Suppress("DEPRECATION")
        return runCatching {
            manager.getApplicationInfo(packageName, 0).uid
        }.getOrDefault(-1)
    }
}
