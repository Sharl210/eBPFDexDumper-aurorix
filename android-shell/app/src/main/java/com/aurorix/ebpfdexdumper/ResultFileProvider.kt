package com.aurorix.ebpfdexdumper

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/** Grants access to one enumerated result file, never to an arbitrary path. */
class ResultFileProvider : ContentProvider() {
    data class ResultFile(val canonicalPath: String, val canonicalRun: String, val displayName: String, val size: Long)

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? = withAuthorizedFile(uri) { file ->
        when (file.extension.lowercase()) {
            "json" -> "application/json"
            "txt", "log" -> "text/plain"
            "dex" -> "application/vnd.android.dex"
            "so" -> "application/x-sharedlib"
            else -> "application/octet-stream"
        }
    }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?): Cursor {
        val requested = projection?.toList() ?: listOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val cursor = MatrixCursor(requested.toTypedArray())
        withAuthorizedFile(uri) { file ->
            val grant = record(uri)
            cursor.addRow(requested.map { column -> when (column) {
                OpenableColumns.DISPLAY_NAME -> grant.displayName
                OpenableColumns.SIZE -> file.length().takeIf { it > 0 } ?: grant.size.takeIf { it > 0 }
                else -> null
            } })
        }
        return cursor
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        require(mode == "r") { "只允许读取结果文件" }
        val grant = record(uri)
        val file = validate(grant)
        // Direct open works for shared-storage files. For root-only custom paths,
        // run one constrained shell that resolves, checks containment, and reads
        // the exact enumerated file in the same process.
        runCatching { ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY) }
            .getOrNull()?.let { return it }

        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread({
            var process: Process? = null
            val stderr = StringBuilder()
            val stderrThread: Thread?
            try {
                val command = scopedCatCommand(grant.canonicalRun, grant.canonicalPath)
                process = ProcessBuilder("su", "-c", command).redirectErrorStream(false).start()
                val child = process
                stderrThread = Thread {
                    runCatching {
                        child.errorStream.bufferedReader().useLines { lines ->
                            lines.forEach { line -> if (stderr.length < MAX_DIAGNOSTIC_CHARS) stderr.append(line).append('\n') }
                        }
                    }
                }.apply { isDaemon = true; start() }
                val output = java.io.FileOutputStream(writeEnd.fileDescriptor)
                try {
                    child.inputStream.use { input -> input.copyTo(output) }
                    output.flush()
                    val code = child.waitFor()
                    stderrThread.join(1000)
                    if (code != 0) {
                        writeEnd.closeWithError(stderr.toString().trim().ifBlank { "Root 无法读取结果文件" })
                    } else {
                        writeEnd.close()
                    }
                } catch (error: Throwable) {
                    runCatching { writeEnd.closeWithError(error.message ?: "读取结果文件失败") }
                    child.destroyForcibly()
                }
            } catch (error: Throwable) {
                runCatching { writeEnd.closeWithError(error.message ?: "读取结果文件失败") }
                process?.destroyForcibly()
            }
        }, "result-provider-reader").apply { isDaemon = true; start() }
        return readEnd
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException("只读")
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = throw UnsupportedOperationException("只读")
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = throw UnsupportedOperationException("只读")

    private fun context(): Context = requireNotNull(context)
    private fun preferences() = context().getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun record(uri: Uri): ResultFile {
        require(uri.authority == "${context().packageName}.results") { "无效的结果地址" }
        val token = uri.lastPathSegment.orEmpty()
        require(token.matches(Regex("[A-Fa-f0-9]{64}"))) { "无效的结果凭据" }
        val raw = preferences().getString("result_$token", null) ?: throw SecurityException("结果访问凭据已失效")
        val parts = raw.split('\n', limit = 5)
        require(parts.size == 5) { "结果记录损坏" }
        val decoded = runCatching { parts.take(3).map { String(android.util.Base64.decode(it, android.util.Base64.NO_WRAP), Charsets.UTF_8) } }
            .getOrElse { throw SecurityException("结果记录损坏") }
        val expiresAt = parts[4].toLongOrNull() ?: throw SecurityException("结果记录损坏")
        if (System.currentTimeMillis() > expiresAt) {
            preferences().edit().remove("result_$token").apply()
            throw SecurityException("结果访问凭据已过期")
        }
        return ResultFile(decoded[0], decoded[1], decoded[2], parts[3].toLongOrNull() ?: -1)
    }

    private fun validate(grant: ResultFile): File {
        val run = resolveRootPath(grant.canonicalRun)
        val path = resolveRootPath(grant.canonicalPath)
        require(path.startsWith(run.trimEnd('/') + "/")) { "文件不在授权结果目录内" }
        require(isReadableFile(path)) { "结果文件不存在或不可读" }
        return File(path)
    }

    private fun resolveRootPath(path: String): String {
        val local = runCatching { File(path).canonicalPath }.getOrNull()
        if (local != null && local.startsWith("/")) return local
        return BoundedShell.root("readlink -f -- ${BoundedShell.quote(path)}").trim()
            .also { require(it.startsWith("/")) { "无法解析结果路径" } }
    }

    /**
     * A plain file check is authoritative only when the app can see the file.
     * Files under a user-chosen root are often readable by root alone, so an
     * unreadable local check must fall back to a contained root probe instead of
     * rejecting a result the browser already enumerated.
     */
    private fun isReadableFile(path: String): Boolean {
        val local = File(path)
        if (local.isFile) return local.canRead()
        return runCatching {
            BoundedShell.root(
                "p=\$(readlink -f -- ${BoundedShell.quote(path)}) || exit 1; " +
                    "[ -f \"\$p\" ] && [ -r \"\$p\" ] && printf yes",
            ).trim() == "yes"
        }.getOrDefault(false)
    }

    private fun scopedCatCommand(runPath: String, filePath: String): String {
        val root = BoundedShell.quote(runPath)
        val file = BoundedShell.quote(filePath)
        return "r=\$(readlink -f -- $root) || exit 10; p=\$(readlink -f -- $file) || exit 11; " +
            "case \"\$p\" in \"\$r\"/*) [ -f \"\$p\" ] || exit 12; cat -- \"\$p\" ;; *) exit 13 ;; esac"
    }

    private inline fun <T> withAuthorizedFile(uri: Uri, block: (File) -> T): T {
        val grant = record(uri)
        return block(validate(grant))
    }

    companion object {
        private const val PREFS = "result_file_grants"
        private const val TTL_MILLIS = 24L * 60L * 60L * 1000L
        private const val MAX_DIAGNOSTIC_CHARS = 2048
        private val random = SecureRandom()

        /** Creates a random, app-private capability for one enumerated result file. */
        fun issue(context: Context, result: ResultFile): Uri {
            val file = resolveForGrant(context, result.canonicalPath)
            val run = resolveForGrant(context, result.canonicalRun)
            require(file.startsWith(run.trimEnd('/') + "/")) { "文件不在所选采集目录中" }
            val allowed = File(file).isFile && File(file).canRead() || runCatching {
                BoundedShell.root(
                    "p=\$(readlink -f -- ${BoundedShell.quote(file)}) || exit 1; " +
                        "[ -f \"\$p\" ] && [ -r \"\$p\" ] && printf yes",
                ).trim() == "yes"
            }.getOrDefault(false)
            require(allowed) { "结果文件不存在或无法读取" }
            val tokenBytes = ByteArray(32).also(random::nextBytes)
            val token = tokenBytes.joinToString("") { "%02x".format(it) }
            fun encode(value: String) = android.util.Base64.encodeToString(value.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
            val payload = "${encode(file)}\n${encode(run)}\n${encode(result.displayName)}\n${result.size}\n${System.currentTimeMillis() + TTL_MILLIS}"
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val editor = prefs.edit()
            val now = System.currentTimeMillis()
            prefs.all.forEach { (key, value) ->
                if (key.startsWith("result_") && value is String) {
                    val expires = value.substringAfterLast('\n').toLongOrNull()
                    if (expires == null || expires < now) editor.remove(key)
                }
            }
            check(editor.putString("result_$token", payload).commit()) { "无法登记本次文件访问" }
            return Uri.Builder().scheme("content").authority("${context.packageName}.results").appendPath(token).build()
        }

        private fun resolveForGrant(context: Context, path: String): String {
            val local = runCatching { File(path).canonicalPath }.getOrNull()
            if (local != null && local.startsWith("/")) return local
            return BoundedShell.root("readlink -f -- ${BoundedShell.quote(path)}").trim()
                .also { require(it.startsWith("/")) { "无法解析结果路径" } }
        }
    }
}
