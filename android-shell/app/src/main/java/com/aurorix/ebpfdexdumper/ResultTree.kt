package com.aurorix.ebpfdexdumper

import java.io.File
import java.io.IOException

/** Browses beneath exactly one user-selected result root. */
internal class ResultTree(val root: File) {
    data class Entry(val file: File, val size: Long = -1L, val modified: Long = 0L)
    private val rootCanonical: String by lazy { canonical(root) }

    private fun canonical(file: File): String = runCatching { file.canonicalPath }
        .getOrElse {
            BoundedShell.root("readlink -f ${BoundedShell.quote(file.absolutePath)}").trim()
                .also { require(it.startsWith("/")) { "无法解析结果目录：${file.path}" } }
        }

    private fun within(path: String, base: String): Boolean = path == base || path.startsWith("$base/")

    private fun checked(path: File): String {
        val resolved = canonical(path)
        require(within(resolved, rootCanonical)) { "访问路径越出所选结果目录" }
        return resolved
    }

    fun directories(directory: File): List<Entry> {
        checked(directory)
        val local = directory.listFiles()
        if (local != null) return local.asSequence().filter { it.isDirectory }
            .filter { child -> runCatching {
                val resolved = canonical(child)
                within(resolved, rootCanonical) && resolved == File(canonical(directory), child.name).path
            }.getOrDefault(false) }
            .map { Entry(it, modified = it.lastModified()) }.sortedByDescending { it.file.name }.toList()

        val quoted = BoundedShell.quote(directory.absolutePath)
        val output = BoundedShell.root(
            "if [ ! -e $quoted ]; then exit 0; fi; [ -d $quoted ] || exit 4; " +
                "find $quoted -mindepth 1 -maxdepth 1 -type d -print0"
        )
        return output.split('\u0000').filter { it.isNotEmpty() }.map { path ->
            val file = File(path)
            checked(file)
            Entry(file)
        }.sortedByDescending { it.file.name }
    }

    /** Recursively returns every regular file in one run, including legacy UID/package folders. */
    fun files(run: File): List<Entry> {
        val runPath = checked(run)
        val local = run.listFiles()
        if (local != null) {
            val result = ArrayList<Entry>()
            fun walk(directory: File) {
                val children = directory.listFiles() ?: throw IOException("无法读取目录：${directory.path}")
                for (child in children) {
                    val canonical = canonical(child)
                    if (!within(canonical, runPath) || canonical != File(canonical(directory), child.name).path) continue
                    when {
                        child.isDirectory -> walk(child)
                        child.isFile -> result += Entry(child, child.length(), child.lastModified())
                    }
                }
            }
            try {
                walk(run)
                return result.sortedWith(compareBy<Entry> { it.file.extension != "dex" }
                    .thenByDescending { it.size }.thenBy { it.file.relativeTo(run).path })
            } catch (_: IOException) {
                // Root listing is the alternate access path for an unreadable subtree.
            }
        }
        val output = BoundedShell.root("find ${BoundedShell.quote(runPath)} -type f -print0", 60)
        return output.split('\u0000').filter { it.isNotEmpty() }.map { path ->
            val file = File(path)
            val resolved = canonical(file)
            require(within(resolved, runPath)) { "结果包含越界链接：$path" }
            Entry(file, file.length(), file.lastModified())
        }.sortedWith(compareBy<Entry> { it.file.extension != "dex" }
            .thenByDescending { it.size }.thenBy { it.file.path })
    }

    fun authorize(run: File, selected: Entry): ResultFileProvider.ResultFile {
        val runPath = checked(run)
        val selectedPath = canonical(selected.file)
        require(selectedPath.startsWith("$runPath/")) { "文件不在本次采集目录中" }
        require(files(run).any { canonical(it.file) == selectedPath }) { "结果文件已不存在" }
        return ResultFileProvider.ResultFile(selectedPath, runPath, selected.file.name, selected.file.length())
    }
}
