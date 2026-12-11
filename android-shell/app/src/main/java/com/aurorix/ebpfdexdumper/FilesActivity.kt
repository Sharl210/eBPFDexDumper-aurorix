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
 * Browses captured results in three levels:
 *
 * 1. applications that have at least one capture,
 * 2. capture timestamps for the chosen application,
 * 3. the files of one capture, openable through the system's share/open dialog.
 *
 * Each level is a plain list; the toolbar title and the back button carry the
 * current position so the structure never needs extra explanation.
 */
class FilesActivity : AppCompatActivity() {

    private lateinit var list: ListView
    private lateinit var empty: TextView
    private lateinit var summary: TextView
    private lateinit var root: File

    private var level = Level.APPS
    private var currentPackage: String? = null
    private var currentRun: File? = null

    private enum class Level { APPS, RUNS, FILES }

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

        list = findViewById(R.id.fileList)
        empty = findViewById(R.id.filesEmpty)
        summary = findViewById(R.id.filesSummary)

        list.setOnItemClickListener { _, _, position, _ ->
            when (level) {
                Level.APPS -> enterPackage(position)
                Level.RUNS -> enterRun(position)
                Level.FILES -> openFile(position)
            }
        }

        // Jumping straight into a package keeps the entry point from the run screen.
        if (currentPackage != null) {
            level = Level.RUNS
        }
        render()
    }

    private fun packages(): List<File> =
        root.listFiles()
            ?.filter { it.isDirectory }
            ?.sortedByDescending { it.lastModified() }
            ?: emptyList()

    private fun runs(): List<File> {
        val dir = root.resolve(currentPackage ?: return emptyList())
        return dir.listFiles()
            ?.filter { it.isDirectory }
            ?.sortedByDescending { it.name }
            ?: emptyList()
    }

    private fun files(): List<File> =
        currentRun?.listFiles()
            ?.filter { it.isFile }
            ?.sortedWith(compareByDescending<File> { it.extension == "dex" }.thenBy { it.name })
            ?: emptyList()

    private fun enterPackage(position: Int) {
        val app = packages().getOrNull(position) ?: return
        currentPackage = app.name
        level = Level.RUNS
        render()
    }

    private fun enterRun(position: Int) {
        val run = runs().getOrNull(position) ?: return
        currentRun = run
        level = Level.FILES
        render()
    }

    /** Hands the file to whichever app the user picks from the system sheet. */
    private fun openFile(position: Int) {
        val file = files().getOrNull(position) ?: return
        val uri: Uri = runCatching {
            FileProvider.getUriForFile(this, "$packageName.files", file)
        }.getOrElse {
            Toast.makeText(this, getString(R.string.open_failed, it.message ?: ""), Toast.LENGTH_LONG).show()
            return
        }
        val mime = when (file.extension) {
            "dex" -> "application/octet-stream"
            "json" -> "application/json"
            "so" -> "application/octet-stream"
            else -> "*/*"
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
        val items: List<File> = when (level) {
            Level.APPS -> packages()
            Level.RUNS -> runs()
            Level.FILES -> files()
        }
        supportActionBar?.title = when (level) {
            Level.APPS -> getString(R.string.files_by_app)
            Level.RUNS -> currentPackage ?: getString(R.string.files_by_time)
            Level.FILES -> currentRun?.name ?: getString(R.string.files_title)
        }
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        summary.text = when (level) {
            Level.APPS -> getString(R.string.files_hint)
            Level.RUNS -> getString(R.string.files_runs_hint)
            Level.FILES -> getString(R.string.files_files_hint)
        }
        empty.visibility = if (items.isEmpty()) View.VISIBLE else View.GONE
        empty.text = when (level) {
            Level.APPS -> getString(R.string.files_empty)
            Level.RUNS -> getString(R.string.files_runs_empty)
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
                Level.FILES -> item.name
            }
            val detail = view.findViewById<TextView>(R.id.fileDetail)
            detail.text = when (level) {
                Level.APPS -> getString(R.string.files_app_count, runsOf(item.name).size)
                Level.RUNS -> getString(R.string.files_run_count, item.listFiles()?.size ?: 0, formatTime(item))
                Level.FILES -> getString(R.string.files_file_detail, formatSize(item.length()), item.extension.ifBlank { "file" })
            }
            val path = view.findViewById<TextView>(R.id.filePath)
            path.text = when (level) {
                Level.FILES -> item.absolutePath
                else -> null
            }
            path.visibility = if (path.text.isNullOrEmpty()) View.GONE else View.VISIBLE
            return view
        }
    }

    private fun runsOf(packageName: String): List<File> =
        root.resolve(packageName).listFiles()?.filter { it.isDirectory } ?: emptyList()

    private fun formatTime(dir: File): String =
        runCatching {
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