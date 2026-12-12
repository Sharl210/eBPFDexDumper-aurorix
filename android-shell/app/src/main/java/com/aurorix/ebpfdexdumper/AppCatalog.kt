package com.aurorix.ebpfdexdumper

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import android.os.UserHandle
import android.os.UserManager
import java.util.concurrent.TimeUnit

/**
 * One installed package *instance*, as shown in the target picker.
 *
 * A package can exist several times on one device: the owner profile plus any
 * clone created by app-cloning features. Those clones live under another Android
 * user with their own UID, so `packageName` alone is not a unique key — `uid`
 * and `userId` are, and the dump targets the UID.
 */
data class InstalledApp(
    val packageName: String,
    val label: String,
    val versionName: String?,
    val uid: Int,
    val isSystem: Boolean,
    /** Android user (profile) that owns this instance; 0 is the owner. */
    val userId: Int = 0,
    /** True when this instance belongs to a cloned/secondary profile. */
    val isClone: Boolean = false,
) {
    /** Stable key for one package instance. */
    val key: String get() = "$packageName@$uid"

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
        if (isClone) append(" · 分身（用户 ").append(userId).append("）")
    }
}

object AppCatalog {
    /**
     * Lists every package instance visible to the app, one row per profile.
     *
     * PackageManager only reports the profile it is called for, so a cloned app
     * (a second WeChat under user 999, for example) never appears in the owner
     * listing. Each profile is queried separately and tagged, which is the only
     * way the picker can offer both instances.
     */
    fun load(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val rows = LinkedHashMap<String, InstalledApp>()
        for (user in profiles(context)) {
            collectForUser(context, user, includeSystem, rows)
        }
        return sortRows(rows, includeSystem)
    }

    /**
     * Loads the owner profile only.
     *
     * The picker shows this list immediately and appends clones once the
     * privileged query returns, so the screen is never empty while `su` runs.
     */
    fun loadOwner(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val rows = LinkedHashMap<String, InstalledApp>()
        collectForUser(context, Process.myUserHandle(), includeSystem, rows)
        return sortRows(rows, includeSystem)
    }

    /** Loads cloned profiles only; used to append after the owner list is shown. */
    fun loadClones(context: Context, includeSystem: Boolean): List<InstalledApp> {
        val rows = LinkedHashMap<String, InstalledApp>()
        for (user in profiles(context)) {
            if (user == Process.myUserHandle()) continue
            collectForUser(context, user, includeSystem, rows)
        }
        return sortRows(rows, includeSystem)
    }

    private fun sortRows(
        rows: LinkedHashMap<String, InstalledApp>,
        includeSystem: Boolean,
    ): List<InstalledApp> {
        val filtered = rows.values.filter { includeSystem || !it.isSystem }
        return filtered.sortedWith(
            compareBy<InstalledApp> { it.isSystem }
                .thenBy { it.label.lowercase() }
                .thenBy { it.packageName }
                .thenBy { it.uid }
        )
    }

    /**
     * Profiles this process may enumerate.
     *
     * `UserManager.getUserProfiles()` returns the owner plus every profile the
     * caller can see; on devices with app cloning the clone shows up as a
     * `MultiApp` user. A failure degrades to the current user instead of an empty
     * list, so the picker never silently shows nothing.
     */
    private fun profiles(context: Context): List<UserHandle> {
        // `getUserProfiles()` only returns profiles this process is allowed to
        // see, which excludes a cloning profile like ColorOS's `MultiApp` user —
        // exactly the case a cloned app needs. The full user list is readable
        // through UserManager regardless, and every non-owner profile is then
        // enumerated with a privileged `pm` call.
        val manager = context.getSystemService(UserManager::class.java)
        val users = runCatching { manager?.userProfiles }.getOrNull().orEmpty().toMutableList()
        // Add every user id the privileged shell reports, which includes cloning
        // profiles that `getUserProfiles()` hides.
        for (id in rootUserIds()) {
            val existing = users.any { userIdOf(it) == id }
            if (!existing) {
                users += userIdToHandle(id)
            }
        }
        if (users.isEmpty()) {
            @Suppress("DEPRECATION")
            return listOf(Process.myUserHandle())
        }
        return users.distinctBy { userIdOf(it) }.sortedBy { userIdOf(it) }
    }

    /** Reads the Android user list through the privileged shell. */
    private fun rootUserIds(): List<Int> = runCatching {
        val process = ProcessBuilder("su", "-c", "cmd user list").redirectErrorStream(true).start()
        val text = process.inputStream.bufferedReader().use { it.readText() }
        process.waitFor(5, TimeUnit.SECONDS)
        Regex("\\bUserInfo\\{(\\d+):([^:]*):[^}]*\\}").findAll(text)
            .mapNotNull { it.groupValues[1].toIntOrNull() }
            .toList()
    }.getOrDefault(emptyList())

    /** Builds a UserHandle for a numeric user id through the hidden API. */
    private fun userIdToHandle(id: Int): UserHandle = runCatching {
        val method = UserHandle::class.java.getMethod("of", Int::class.javaPrimitiveType)
        method.invoke(null, id) as UserHandle
    }.getOrElse {
        @Suppress("DEPRECATION")
        Process.myUserHandle()
    }

    /**
     * Collects packages of one profile.
     *
     * The owner profile is read through PackageManager, which resolves labels.
     * Cloned profiles additionally come from `pm list packages --user N` executed
     * as root: the app process cannot enumerate another profile on modern Android
     * (INTERACT_ACROSS_USERS is not grantable), but the privileged runner can, and
     * the UID it reports is exactly what the dump targets. Clone rows therefore
     * show the package name as their label until the user picks them.
     */
    private fun collectForUser(
        context: Context,
        user: UserHandle,
        includeSystem: Boolean,
        rows: MutableMap<String, InstalledApp>,
    ) {
        val own = user == Process.myUserHandle()
        val manager = context.packageManager
        @Suppress("DEPRECATION")
        val packages = runCatching { manager.getInstalledPackages(0) }.getOrDefault(emptyList())
        if (own) {
            for (info in packages) {
                val appInfo: ApplicationInfo = info.applicationInfo ?: continue
                val label = runCatching { manager.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(info.packageName)
                val entry = InstalledApp(
                    packageName = info.packageName,
                    label = label.ifBlank { info.packageName },
                    versionName = info.versionName,
                    uid = appInfo.uid,
                    isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                )
                rows[entry.key] = entry
            }
            return
        }
        val userId = userIdOf(user)
        for (row in queryPackagesAsRoot(userId)) {
            if (!includeSystem && row.isSystem) continue
            // A clone must look like any other row: label first, then package,
            // version and UID. PackageManager cannot answer for another profile,
            // so the label and version come out of the APK itself.
            val label = ApkLabel.read(row.path)?.takeIf { it.isNotBlank() } ?: row.packageName
            val entry = InstalledApp(
                packageName = row.packageName,
                label = label,
                versionName = ApkLabel.version(row.path),
                uid = row.uid,
                isSystem = row.isSystem,
                userId = userId,
                isClone = true,
            )
            rows[entry.key] = entry
        }
    }

    /**
     * Reads another profile's packages through a single `su` invocation.
     *
     * One `su` call costs hundreds of milliseconds, so probing each package
     * separately made the picker take tens of seconds. `pm list packages -f -U`
     * returns both the APK path and the UID in one pass, which is enough to
     * classify system packages (path under /system, /apex or /product) without a
     * second call per package.
     *
     * Returns one row per package with its APK path, UID and system flag.
     */
    private fun queryPackagesAsRoot(userId: Int): List<RootPackage> {
        val output = runCatching {
            val process = ProcessBuilder(
                "su", "-c", "pm list packages -f -U --user $userId"
            ).redirectErrorStream(true).start()
            val text = process.inputStream.bufferedReader().use { it.readText() }
            process.waitFor(8, TimeUnit.SECONDS)
            text
        }.getOrDefault("")
        val rows = ArrayList<RootPackage>()
        for (line in output.lineSequence()) {
            val body = line.removePrefix("package:").trim()
            // Format: `<apk-path>=<package> uid:<n>`. The path itself contains
            // '=' (data/app paths carry a base64-like directory), so the package
            // name starts after the *last* '=' before the trailing uid field.
            val withoutUid = body.substringBeforeLast(" uid:")
            val uid = body.substringAfterLast(" uid:").trim().toIntOrNull() ?: continue
            val split = withoutUid.lastIndexOf('=')
            if (split <= 0) continue
            val path = withoutUid.substring(0, split)
            val pkg = withoutUid.substring(split + 1).trim()
            if (pkg.isEmpty()) continue
            val system = path.startsWith("/system/") ||
                path.startsWith("/apex/") ||
                path.startsWith("/product/") ||
                path.startsWith("/vendor/")
            rows += RootPackage(pkg, uid, system, path)
        }
        return rows
    }

    /** One package row read from `pm list packages -f -U`. */
    private data class RootPackage(
        val packageName: String,
        val uid: Int,
        val isSystem: Boolean,
        val path: String,
    )

    @Suppress("DEPRECATION")
    private fun userIdOf(user: UserHandle): Int = runCatching {
        val field = UserHandle::class.java.getDeclaredField("id")
        field.isAccessible = true
        field.getInt(user)
    }.getOrDefault(0)

    /** Resolves the UID of a package on the current profile. */
    fun uidOf(context: Context, packageName: String): Int {
        @Suppress("DEPRECATION")
        return runCatching {
            context.packageManager.getApplicationInfo(packageName, 0).uid
        }.getOrDefault(-1)
    }
}