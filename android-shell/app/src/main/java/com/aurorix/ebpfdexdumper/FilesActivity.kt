package com.aurorix.ebpfdexdumper

import android.content.ClipData
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Browses app → capture time → every file saved by that capture. */
class FilesActivity : AppCompatActivity() {
    private lateinit var list: ListView
    private lateinit var empty: TextView
    private lateinit var summary: TextView
    private lateinit var rescan: Button
    private var root: File = File("/")
    private var level = Level.APPS
    private var apps = emptyList<AppFolder>()
    private var runs = emptyList<RunFolder>()
    private var files = emptyList<FileFolder>()
    private var selectedApp: AppFolder? = null
    private var selectedRun: RunFolder? = null
    private var visible: List<Any> = emptyList()
    private var scanError: String? = null
    private var generation = 0

    private enum class Level { APPS, RUNS, FILES }
    private data class AppFolder(
        val root: File,
        val directory: File,
        val legacy: Boolean,
        val runCount: Int? = null,
        val scanError: String? = null,
    )
    private data class RunFolder(
        val app: AppFolder,
        val directory: File,
        val label: String,
        val fileCount: Int? = null,
        val scanError: String? = null,
    )
    private data class FileFolder(val run: RunFolder, val entry: ResultTree.Entry)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_files)
        findViewById<View>(R.id.rootContainer).reserveSystemBars()

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        toolbar.setNavigationOnClickListener { stepBack() }
        list = findViewById(R.id.fileList)
        empty = findViewById(R.id.filesEmpty)
        summary = findViewById(R.id.filesSummary)
        rescan = findViewById(R.id.rescanButton)
        root = File(intent.getStringExtra(EXTRA_ROOT) ?: OutputLayout.defaultRoot(this).absolutePath)

        rescan.setOnClickListener { refresh() }
        list.setOnItemClickListener { _, _, position, _ ->
            when (level) {
                Level.APPS -> (visible.getOrNull(position) as? AppFolder)?.let { openApp(it) }
                Level.RUNS -> (visible.getOrNull(position) as? RunFolder)?.let { openRun(it) }
                Level.FILES -> (visible.getOrNull(position) as? FileFolder)?.let { openFile(it) }
            }
        }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() = stepBack()
        })
        if (savedInstanceState != null) restoreState(savedInstanceState)
        refresh()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("level", level.name)
        outState.putString("appPath", selectedApp?.directory?.absolutePath)
        outState.putString("appRoot", selectedApp?.root?.absolutePath)
        outState.putBoolean("legacy", selectedApp?.legacy ?: false)
        outState.putString("runPath", selectedRun?.directory?.absolutePath)
        super.onSaveInstanceState(outState)
    }

    private fun restoreState(state: Bundle) {
        val restored = runCatching { Level.valueOf(state.getString("level") ?: "APPS") }.getOrDefault(Level.APPS)
        if (restored != Level.APPS) {
            val appPath = state.getString("appPath") ?: return
            val appRoot = File(state.getString("appRoot") ?: root.absolutePath)
            val app = AppFolder(appRoot, File(appPath), state.getBoolean("legacy"))
            runs = listOf(RunFolder(app, File(state.getString("runPath") ?: appPath), ""))
            selectedApp = app
            selectedRun = runs.firstOrNull()
            level = restored
        }
    }

    private fun stepBack() {
        when (level) {
            Level.APPS -> finish()
            Level.RUNS -> { level = Level.APPS; runs = emptyList(); selectedApp = null; refresh() }
            Level.FILES -> { level = Level.RUNS; files = emptyList(); selectedRun = null; refresh() }
        }
    }

    private fun refresh() {
        val ticket = ++generation
        scanError = null
        rescan.isEnabled = false
        val currentLevel = level
        val currentApp = selectedApp
        val currentRun = selectedRun
        Thread({
            val result: Result<Any> = runCatching {
                when (currentLevel) {
                    Level.APPS -> discoverApps()
                    Level.RUNS -> currentApp?.let(::discoverRuns)
                        ?: throw java.io.IOException("未选择应用")
                    Level.FILES -> currentRun?.let(::discoverFiles)
                        ?: throw java.io.IOException("未选择采集记录")
                }
            }
            runOnUiThread {
                if (isFinishing || isDestroyed || ticket != generation) return@runOnUiThread
                rescan.isEnabled = true
                result.onSuccess { value ->
                    when (currentLevel) {
                        Level.APPS -> @Suppress("UNCHECKED_CAST") run { apps = value as List<AppFolder> }
                        Level.RUNS -> @Suppress("UNCHECKED_CAST") run { runs = value as List<RunFolder> }
                        Level.FILES -> @Suppress("UNCHECKED_CAST") run { files = value as List<FileFolder> }
                    }
                }.onFailure { scanError = it.message ?: "扫描失败" }
                render()
            }
        }, "result-browser-scan").apply { isDaemon = true; start() }
        renderLoading()
    }

    private fun roots(): List<Pair<File, Boolean>> {
        val candidates = buildList {
            add(root to false)
            OutputLayout.legacyRoots(this@FilesActivity).forEach { add(it to true) }
        }
        return candidates.distinctBy { runCatching { it.first.canonicalPath }.getOrDefault(it.first.absolutePath) }
    }

    private fun discoverApps(): List<AppFolder> {
        val result = ArrayList<AppFolder>()
        val failures = ArrayList<String>()
        for ((base, legacy) in roots()) {
            try {
                val tree = ResultTree(base)
                for (entry in tree.directories(base)) {
                    val packageDir = entry.file
                    val app = AppFolder(base, packageDir, legacy)
                    val runFolders = discoverRuns(app, countFiles = false)
                    if (runFolders.isNotEmpty()) {
                        result += app.copy(runCount = runFolders.size)
                    }
                }
            } catch (error: Exception) {
                failures += "${base.path}: ${error.message ?: "无法读取"}"
            }
        }
        if (result.isEmpty() && failures.isNotEmpty()) throw java.io.IOException(failures.joinToString("\n"))
        return result.distinctBy { it.directory.canonicalPath }.sortedWith(
            compareBy<AppFolder> { it.directory.name.lowercase(Locale.getDefault()) }
                .thenBy { it.legacy }.thenBy { it.root.path })
    }

    private fun discoverRuns(app: AppFolder, countFiles: Boolean = true): List<RunFolder> {
        val tree = ResultTree(app.root)
        val direct = tree.directories(app.directory)
        val timePattern = Regex("^\\d{4}-\\d{2}-\\d{2}[_T -]\\d{2}[-:]\\d{2}.*$")
        val timedDirect = direct.filter { timePattern.matches(it.file.name) }
        if (timedDirect.isNotEmpty()) return timedDirect.map { entry ->
            val run = RunFolder(app, entry.file, entry.file.name)
            if (!countFiles) return@map run
            val (count, failure) = try {
                tree.files(entry.file).size to null
            } catch (error: Exception) {
                null to (error.message ?: error.javaClass.simpleName)
            }
            run.copy(fileCount = count, scanError = failure)
        }

        // Older runs can wrap timestamp folders in uid/package-named directories.
        val nestedTimes = ArrayList<RunFolder>()
        fun findTimes(dir: File, depth: Int) {
            if (depth > 5) return
            for (entry in tree.directories(dir)) {
                if (timePattern.matches(entry.file.name)) nestedTimes += RunFolder(app, entry.file, entry.file.name)
                else findTimes(entry.file, depth + 1)
            }
        }
        for (entry in direct) {
            if (entry.file.name.startsWith("uid_") || entry.file.name.toIntOrNull() != null) {
                findTimes(entry.file, 1)
            }
        }
        if (nestedTimes.isNotEmpty()) return nestedTimes.distinctBy { it.directory.canonicalPath }
            .map { run ->
                if (!countFiles) return@map run
                val (count, failure) = try {
                    tree.files(run.directory).size to null
                } catch (error: Exception) {
                    null to (error.message ?: error.javaClass.simpleName)
                }
                run.copy(fileCount = count, scanError = failure)
            }
            .sortedByDescending { it.directory.name }

        val directWithData = direct.filter { directory ->
            tree.files(directory.file).isNotEmpty()
        }
        if (directWithData.isNotEmpty()) return directWithData.map { entry ->
            val run = RunFolder(app, entry.file, entry.file.name)
            if (!countFiles) return@map run
            val (count, failure) = try {
                tree.files(entry.file).size to null
            } catch (error: Exception) {
                null to (error.message ?: error.javaClass.simpleName)
            }
            run.copy(fileCount = count, scanError = failure)
        }

        // Very old layouts sometimes put output files directly under the package.
        val directFiles = tree.files(app.directory)
        if (directFiles.isNotEmpty()) {
            return listOf(RunFolder(app, app.directory, "本目录 · ${formatTime(app.directory)}", directFiles.size))
        }
        return emptyList()
    }

    private fun discoverFiles(run: RunFolder): List<FileFolder> = ResultTree(run.app.root)
        .files(run.directory).map { FileFolder(run, it) }

    private fun openApp(app: AppFolder) {
        level = Level.RUNS
        selectedApp = app
        runs = emptyList()
        val ticket = ++generation
        rescan.isEnabled = false
        Thread({
            val result = runCatching { discoverRuns(app) }
            runOnUiThread {
                if (isFinishing || isDestroyed || ticket != generation) return@runOnUiThread
                rescan.isEnabled = true
                result.onSuccess { runs = it }.onFailure { scanError = it.message ?: "无法读取该应用目录" }
                render()
            }
        }, "result-browser-runs").apply { isDaemon = true; start() }
        renderLoading()
    }

    private fun openRun(run: RunFolder) {
        level = Level.FILES
        selectedRun = run
        files = emptyList()
        val ticket = ++generation
        rescan.isEnabled = false
        Thread({
            val result = runCatching { discoverFiles(run) }
            runOnUiThread {
                if (isFinishing || isDestroyed || ticket != generation) return@runOnUiThread
                rescan.isEnabled = true
                result.onSuccess { files = it }.onFailure { scanError = it.message ?: "无法读取采集文件" }
                render()
            }
        }, "result-browser-files").apply { isDaemon = true; start() }
        renderLoading()
    }

    private fun openFile(item: FileFolder) {
        Toast.makeText(this, R.string.files_loading, Toast.LENGTH_SHORT).show()
        Thread({
            val prepared = runCatching {
                val tree = ResultTree(item.run.app.root)
                val resultFile = tree.authorize(item.run.directory, item.entry)
                ResultFileProvider.issue(applicationContext, resultFile)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                prepared.onFailure { error ->
                    Toast.makeText(this, getString(R.string.open_failed, error.message ?: "无法打开"), Toast.LENGTH_LONG).show()
                }.onSuccess { uri ->
                    val mime = when (item.entry.file.extension.lowercase(Locale.ROOT)) {
                        "json" -> "application/json"
                        "txt", "log" -> "text/plain"
                        "dex" -> "application/vnd.android.dex"
                        "so" -> "application/x-sharedlib"
                        else -> "application/octet-stream"
                    }
                    val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    intent.clipData = ClipData.newUri(contentResolver, item.entry.file.name, uri)
                    runCatching { startActivity(Intent.createChooser(intent, getString(R.string.open_with))) }
                        .onFailure { error ->
                            Toast.makeText(this, getString(R.string.open_failed, error.message ?: getString(R.string.open_no_app)), Toast.LENGTH_LONG).show()
                        }
                }
            }
        }, "result-authorize-open").apply { isDaemon = true; start() }
    }

    private fun renderLoading() {
        empty.visibility = View.VISIBLE
        empty.text = getString(R.string.files_loading)
        visible = emptyList()
        list.adapter = ItemAdapter(emptyList())
    }

    private fun render() {
        val entries: List<Any> = when (level) {
            Level.APPS -> apps
            Level.RUNS -> runs
            Level.FILES -> files
        }
        visible = entries
        supportActionBar?.title = when (level) {
            Level.APPS -> getString(R.string.files_by_app)
            Level.RUNS -> (runs.firstOrNull()?.app?.directory?.name ?: "按时间查看")
            Level.FILES -> runs.firstOrNull()?.label ?: getString(R.string.files_title)
        }
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        summary.text = when (level) {
            Level.APPS -> "应用 → 采集时间 → 本次采集的全部文件"
            Level.RUNS -> "选择一次采集，查看其中所有文件"
            Level.FILES -> "文件路径相对本次采集目录显示；点选后使用系统应用打开"
        }
        if (entries.isEmpty()) {
            empty.visibility = View.VISIBLE
            empty.text = scanError?.let { getString(R.string.files_scan_error, it) } ?: when (level) {
                Level.APPS -> getString(R.string.files_empty)
                Level.RUNS -> getString(R.string.files_runs_empty)
                Level.FILES -> getString(R.string.files_files_empty)
            }
        } else empty.visibility = View.GONE
        list.adapter = ItemAdapter(entries)
        rescan.visibility = View.VISIBLE
        rescan.isEnabled = true
    }

    private inner class ItemAdapter(private val items: List<Any>) : BaseAdapter() {
        override fun getCount(): Int = items.size
        override fun getItem(position: Int): Any = items[position]
        override fun getItemId(position: Int): Long = when (val item = items[position]) {
            is AppFolder -> item.directory.absolutePath.hashCode().toLong()
            is RunFolder -> item.directory.absolutePath.hashCode().toLong()
            is FileFolder -> item.entry.file.absolutePath.hashCode().toLong()
            else -> position.toLong()
        }

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val view = convertView ?: LayoutInflater.from(this@FilesActivity).inflate(R.layout.item_file, parent, false)
            val item = items[position]
            val title = view.findViewById<TextView>(R.id.fileName)
            val detail = view.findViewById<TextView>(R.id.fileDetail)
            val path = view.findViewById<TextView>(R.id.filePath)
            when (item) {
                is AppFolder -> {
                    title.text = item.directory.name
                    val count = item.runCount
                    val countText = count?.let { "$it 次采集" } ?: getString(R.string.files_scan_error, "计数未知")
                    detail.text = if (item.legacy) getString(R.string.files_legacy_root, item.root.path) + " · $countText" else "$countText · ${item.root.path}"
                    path.visibility = View.GONE
                }
                is RunFolder -> {
                    title.text = item.label
                    val count = item.fileCount ?: 0
                    detail.text = if (item.scanError != null) getString(R.string.files_scan_error, item.scanError) else getString(R.string.files_run_file_count, count) + " · ${formatTime(item.directory)}"
                    path.text = item.directory.relativeTo(item.app.root).path
                    path.visibility = View.VISIBLE
                }
                is FileFolder -> {
                    val relative = runCatching { item.entry.file.relativeTo(item.run.directory).path }
                        .getOrDefault(item.entry.file.name)
                    title.text = relative
                    detail.text = formatSize(item.entry.size.takeIf { it >= 0 } ?: item.entry.file.length()) +
                        " · " + item.entry.file.extension.ifBlank { "file" }
                    path.text = relative
                    path.visibility = View.VISIBLE
                }
            }
            return view
        }
    }

    private fun formatTime(file: File): String = runCatching {
        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(file.lastModified()))
    }.getOrDefault(file.name)

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / 1024.0 / 1024.0)
        bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }

    companion object { const val EXTRA_ROOT = "root" }
}
