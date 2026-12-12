package com.aurorix.ebpfdexdumper

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Browses captured results.
 *
 * The on-disk layout produced by a run is
 *
 * ```
 * <root>/<package>/<yyyy-MM-dd_HH-mm-ss>/<uid_xxxxx>/<files>
 * ```
 *
 * so the browser walks exactly those levels: applications, then runs, then the
 * per-UID folder (a run can cover several processes of one app), then files.
 * Walking the real structure is what keeps the screen honest — a level that
 * finds nothing shows nothing rather than pretending the tree is flatter than
 * it is.
 */
class FilesActivity : AppCompatActivity() {

    private lateinit var list: ListView
    private lateinit var empty: TextView
    private lateinit var summary: TextView
    private lateinit var root: File

    private var level = Level.APPS
    private var currentPackage: String? = null
    private var currentRun: File? = null
    private var currentUidDir: File? = null

    private enum class Level { APPS, RUNS, UIDS, FILES }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_files)

        findViewById<View>(R.id.rootContainer).reserveSystemBars()

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        toolbar.setNavigationOnClickListener { onBackPressedDispatcher.onBackPressed() }

        val rootPath = intent.getStringExtra(EXTRA_ROOT)
        root = if (rootPath != null) File(rootPath) else OutputLayout.defaultRoot(this)
        currentPackage = intent.getStringExtra(EXTRA_PACKAGE)
        if (currentPackage != null) level = Level.RUNS

        list = findViewById(R.id.fileList)
        empty = findViewById(R.id.filesEmpty)
        summary = findViewById(R.id.filesSummary)

        list.setOnItemClickListener { _, _, position, _ ->
            val items = currentItems()
            when (level) {
                Level.APPS -> {
                    currentPackage = items.getOrNull(position)?.name ?: return@setOnItemClickListener
                    level = Level.RUNS
                    render()
                }
                Level.RUNS -> {
                    currentRun = items.getOrNull(position) ?: return@setOnItemClickListener
                    enterRun()
                }
                Level.UIDS -> {
                    currentUidDir = items.getOrNull(position) ?: return@setOnItemClickListener
                    level = Level.FILES
                    render()
                }
                Level.FILES -> openFile(items.getOrNull(position) ?: return@setOnItemClickListener)
            }
        }

        render()
    }

    /**
     * Enters a run. When the run holds a single UID folder, that level is
     * skipped: making the user tap through a folder that has exactly one child
     * adds a step and nothing else.
     */
    private fun enterRun() {
        val children = currentRun?.listChildrenDirs().orEmpty()
        currentUidDir = when (children.size) {
            1 -> children.first()
            else -> null
        }
        level = if (children.size == 1) Level.FILES else Level.UIDS
        render()
    }

    private fun runDirs(): List<File> = currentPackage?.let { pkg ->
        File(root, pkg).listChildrenDirs()
    }.orEmpty()

    private fun uidDirs(): List<File> = currentRun?.listChildrenDirs().orEmpty()

    private fun files(): List<File> = currentUidDir?.listFiles()
        ?.filter { it.isFile }
        ?.sortedWith(
            compareByDescending<File> { it.extension == "dex" }
                .thenByDescending { it.length() }
        )
        .orEmpty()

    private fun currentItems(): List<File> = when (level) {
        Level.APPS -> root.listChildrenDirs()
        Level.RUNS -> runDirs()
        Level.UIDS -> uidDirs()
        Level.FILES -> files()
    }

    /** Opens a captured file through whichever app the user picks. */
    private fun openFile(file: File) {
        val uri = runCatching {
            FileProvider.getUriForFile(this, "$packageName.files", file)
        }.getOrElse {
            Toast.makeText(this, getString(R.string.open_failed, it.message ?: ""), Toast.LENGTH_LONG).show()
            return
        }
        val mime = when (file.extension) {
            "json" -> "application/json"
            "txt", "log" -> "text/plain"
            else -> "application/octet-stream"
        }
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, mime)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            startActivity(Intent.createChooser(intent, getString(R.string.open_with)))
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, R.string.open_no_app, Toast.LENGTH_LONG).show()
        }
    }

    private fun render() {
        val items = currentItems()
        supportActionBar?.title = when (level) {
            Level.APPS -> getString(R.string.files_by_app)
            Level.RUNS -> currentPackage ?: getString(R.string.files_by_time)
            Level.UIDS -> getString(R.string.files_by_process)
            Level.FILES -> currentRun?.name ?: getString(R.string.files_title)
        }
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        summary.text = when (level) {
            Level.APPS -> getString(R.string.files_hint)
            Level.RUNS -> getString(R.string.files_runs_hint)
            Level.UIDS -> getString(R.string.files_uids_hint)
            Level.FILES -> getString(R.string.files_files_hint)
        }
        empty.visibility = if (items.isEmpty()) View.VISIBLE else View.GONE
        empty.text = when (level) {
            Level.APPS -> getString(R.string.files_empty)
            Level.RUNS -> getString(R.string.files_runs_empty)
            Level.UIDS -> getString(R.string.files_uids_empty)
            Level.FILES -> getString(R.string.files_files_empty)
        }
        list.adapter = ItemAdapter(items)
    }

    private inner class ItemAdapter(private val items: List<File>) : BaseAdapter() {
        override fun getCount(): Int = items.size
        override fun getItem(position: Int): Any = items[position]
        override fun getItemId(position: Int): Long = items[position].absolutePath.hashCode().toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val view = convertView ?: LayoutInflater.from(this@FilesActivity)
                .inflate(R.layout.item_file, parent, false)
            val item = items[position]
            view.findViewById<TextView>(R.id.fileName).text = when (level) {
                Level.APPS -> item.name
                Level.RUNS -> item.name
                Level.UIDS -> item.name
                Level.FILES -> item.name
            }
            val detail = view.findViewById<TextView>(R.id.fileDetail)
            detail.text = when (level) {
                Level.APPS -> getString(R.string.files_app_count, File(item, "").listChildrenDirs().size)
                Level.RUNS -> {
                    val files = item.walkTopDown().count { it.isFile }
                    getString(R.string.files_run_count, files, formatTime(item))
                }
                Level.UIDS -> getString(R.string.files_uid_count, item.listFiles()?.count { it.isFile } ?: 0)
                Level.FILES -> getString(R.string.files_file_detail, formatSize(item.length()), item.extension.ifBlank { "file" })
            }
            val path = view.findViewById<TextView>(R.id.filePath)
            if (level == Level.FILES) {
                path.text = item.absolutePath
                path.visibility = View.VISIBLE
            } else {
                path.text = null
                path.visibility = View.GONE
            }
            return view
        }
    }

    private fun File.listChildrenDirs(): List<File> =
        listFiles()?.filter { it.isDirectory }?.sortedByDescending { it.name }.orEmpty()

    private fun formatTime(dir: File): String = runCatching {
        SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date(dir.lastModified()))
    }.getOrDefault(dir.name)

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / 1024.0 / 1024.0)
        bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }

    companion object {
        const val EXTRA_ROOT = "root"
        const val EXTRA_PACKAGE = "package"
    }
}