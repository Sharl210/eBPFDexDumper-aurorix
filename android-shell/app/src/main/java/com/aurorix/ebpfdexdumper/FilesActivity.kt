package com.aurorix.ebpfdexdumper

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.ListView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import java.io.File

/** Lists files produced by runs in the chosen output directory. */
class FilesActivity : AppCompatActivity() {

    private lateinit var list: ListView
    private lateinit var empty: TextView
    private lateinit var summary: TextView
    private lateinit var dir: File
    private var rows: List<File> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_files)

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.title = getString(R.string.files_title)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        toolbar.setNavigationOnClickListener { finish() }

        val path = intent.getStringExtra(EXTRA_DIR)
        dir = if (path != null) File(path) else File(filesDir, "dumps")

        list = findViewById(R.id.fileList)
        empty = findViewById(R.id.filesEmpty)
        summary = findViewById(R.id.filesSummary)

        findViewById<Button>(R.id.rescanButton).setOnClickListener { scan() }
        scan()
    }

    private fun scan() {
        rows = if (dir.isDirectory) {
            dir.walkTopDown()
                .filter { it.isFile }
                .filter { it.extension in setOf("dex", "partial", "so", "json") }
                .sortedBy { it.absolutePath }
                .toList()
        } else emptyList()

        summary.text = getString(R.string.files_hint)
        empty.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
        empty.text = getString(R.string.files_empty)
        list.adapter = FileAdapter(rows)
    }

    private inner class FileAdapter(private val items: List<File>) : BaseAdapter() {
        override fun getCount(): Int = items.size
        override fun getItem(position: Int): Any = items[position]
        override fun getItemId(position: Int): Long = items[position].absolutePath.hashCode().toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val view = convertView ?: LayoutInflater.from(this@FilesActivity)
                .inflate(R.layout.item_file, parent, false)
            val file = items[position]
            val partial = file.extension == "partial"
            view.findViewById<TextView>(R.id.fileName).text = file.name
            val detail = view.findViewById<TextView>(R.id.fileDetail)
            detail.text = buildString {
                append(file.parentFile?.name ?: "")
                append(" · ")
                append(formatSize(file.length()))
                if (partial) append(" · ").append(getString(R.string.files_incomplete))
            }
            view.findViewById<TextView>(R.id.filePath).text = file.absolutePath
            return view
        }
    }

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / 1024.0 / 1024.0)
        bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }

    companion object {
        const val EXTRA_DIR = "dir"
    }
}
