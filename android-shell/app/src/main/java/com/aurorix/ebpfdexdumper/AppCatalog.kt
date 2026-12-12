package com.aurorix.ebpfdexdumper

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Process
import java.util.Locale

/** A package instance, not just a package: secondary users have different UIDs. */
data class InstalledApp(
    val packageName: String,
    val label: String,
    val versionName: String?,
    val uid: Int,
    val isSystem: Boolean,
    val userId: Int = 0,
    val isClone: Boolean = false,
) {
    val key: String get() = "$packageName@$uid"
    fun matches(query: String): Boolean = query.trim().let { needle ->
        needle.isEmpty() || label.contains(needle, true) || packageName.contains(needle, true) ||
            uid.toString().contains(needle) || (isClone && "分身".contains(needle))
    }
    fun subtitle(): String = buildString {
        append(packageName)
        append(" · ").append(versionName?.takeIf { it.isNotBlank() } ?: "版本未知")
        append(" · UID ").append(uid)
        if (isClone) append(" · 分身（用户 ").append(userId).append("）")
    }
}

object AppCatalog {
    private val lock = Any()
    @Volatile private var ownerCache: List<InstalledApp>? = null
    private var cacheLocale = ""

    fun load(context: Context, includeSystem: Boolean): List<InstalledApp> =
        sort(loadOwner(context, true) + loadClones(context, true), includeSystem)

    @Suppress("DEPRECATION")
    fun loadOwner(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val locale = context.resources.configuration.locales.toLanguageTags()
        val rows = context.packageManager.getInstalledPackages(0).mapNotNull { info ->
            val app = info.applicationInfo ?: return@mapNotNull null
            InstalledApp(info.packageName,
                context.packageManager.getApplicationLabel(app).toString().ifBlank { info.packageName },
                info.versionName, app.uid, app.flags and ApplicationInfo.FLAG_SYSTEM != 0,
                userId = app.uid / 100000)
        }
        synchronized(lock) { ownerCache = rows; cacheLocale = locale }
        return sort(rows, includeSystem)
    }

    fun loadClones(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val locale = context.resources.configuration.locales.toLanguageTags()
        val owner = synchronized(lock) { ownerCache?.takeIf { cacheLocale == locale } }
            ?: loadOwner(context, true)
        val known = owner.associateBy { it.packageName }
        val ownUser = Process.myUid() / 100000
        // Numeric IDs are authoritative. Hidden UserHandle.of/getId reflection can
        // silently turn user 999 into the owner and must not participate here.
        val users = parseUserIds(BoundedShell.root("cmd user list"))
        val rows = ArrayList<InstalledApp>()
        for (user in users.filter { it != ownUser }) {
            val text = BoundedShell.root("pm list packages -f -U --user $user")
            for (entry in parsePackages(text, user)) {
                val base = known[entry.packageName]
                val archive = if (base == null) runCatching {
                    ApkLabel.metadata(context, entry.path)
                }.getOrNull() else null
                rows += InstalledApp(entry.packageName, base?.label ?: archive?.label ?: entry.packageName,
                    base?.versionName ?: archive?.version, entry.uid,
                    base?.isSystem ?: archive?.isSystem ?: entry.system, user, true)
            }
        }
        return sort(rows, includeSystem)
    }

    internal fun parseUserIds(text: String): List<Int> =
        Regex("UserInfo\\{(\\d+):").findAll(text).map { it.groupValues[1].toInt() }.distinct().toList()

    internal data class PackageRow(val packageName: String, val path: String, val uid: Int, val system: Boolean)

    internal fun parsePackages(text: String, user: Int): List<PackageRow> = text.lineSequence().mapNotNull { line ->
        val candidate = line.trim()
        if (!candidate.startsWith("package:")) return@mapNotNull null
        val match = Regex("^package:(.*)=([A-Za-z0-9_.]+)\\s+uid:(\\d+)\\s*$").matchEntire(candidate)
            ?: return@mapNotNull null
        val (path, pkg, rawUid) = match.destructured
        val supplied = rawUid.toIntOrNull() ?: return@mapNotNull null
        // Some vendor pm builds return appId instead of full UID for --user.
        val uid = if (supplied < 100000) user * 100000 + supplied else supplied
        if (uid / 100000 != user) return@mapNotNull null
        PackageRow(pkg, path, uid, listOf("/system/", "/system_ext/", "/apex/", "/product/", "/vendor/")
            .any { path.startsWith(it) })
    }.toList()

    private fun sort(rows: List<InstalledApp>, includeSystem: Boolean): List<InstalledApp> =
        rows.distinctBy { it.key }.filter { includeSystem || !it.isSystem }.sortedWith(
            compareBy<InstalledApp> { it.isSystem }.thenBy { it.label.lowercase(Locale.getDefault()) }
                .thenBy { it.packageName }.thenBy { it.uid })

    @Suppress("DEPRECATION")
    fun uidOf(context: Context, packageName: String): Int = runCatching {
        context.packageManager.getApplicationInfo(packageName, 0).uid
    }.getOrDefault(-1)
}
