package com.aurorix.ebpfdexdumper

import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.ListView
import android.widget.ProgressBar
import androidx.appcompat.widget.SwitchCompat
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar

/** Lists installed packages so the user picks a running app instead of an APK file. */
class AppPickerActivity : AppCompatActivity() {

    private lateinit var list: ListView
    private lateinit var progress: ProgressBar
    private lateinit var empty: TextView
    private var all: List<InstalledApp> = emptyList()
    private var shown: List<InstalledApp> = emptyList()
    private var query: String = ""
    private var includeSystem = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_app_picker)

        findViewById<View>(R.id.rootContainer).reserveSystemBars()

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.title = getString(R.string.pick_app)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        toolbar.setNavigationOnClickListener { finish() }

        list = findViewById(R.id.appList)
        progress = findViewById(R.id.appsProgress)
        empty = findViewById(R.id.appsEmpty)

        val search: EditText = findViewById(R.id.searchField)
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                query = s?.toString().orEmpty()
                render()
            }
        })

        val systemSwitch: SwitchCompat = findViewById(R.id.systemSwitch)
        systemSwitch.setOnCheckedChangeListener { _, checked ->
            includeSystem = checked
            render()
        }

        list.setOnItemClickListener { _, _, position, _ ->
            val app = shown.getOrNull(position) ?: return@setOnItemClickListener
            val data = Intent()
                .putExtra(EXTRA_PACKAGE, app.packageName)
                .putExtra(EXTRA_LABEL, app.label)
                .putExtra(EXTRA_VERSION, app.versionName)
                .putExtra(EXTRA_UID, app.uid)
                .putExtra(EXTRA_USER, app.userId)
                .putExtra(EXTRA_CLONE, app.isClone)
            setResult(RESULT_OK, data)
            finish()
        }

        load()
    }

    /**
     * Loads the owner profile first and appends clones when they arrive.
     *
     * The owner list comes from PackageManager and returns in milliseconds, so
     * the screen fills immediately. Clones need a privileged `pm` call, which is
     * slower; showing them only after that call is what keeps the picker from
     * looking frozen.
     */
    private fun load() {
        progress.visibility = View.VISIBLE
        empty.visibility = View.GONE
        Thread {
            val result = runCatching {
                val owner = AppCatalog.loadOwner(this, true)
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) { all = owner; render() }
                }
                owner + AppCatalog.loadClones(this, true)
            }
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    result.onSuccess { all = it }
                    progress.visibility = View.GONE
                    render()
                    result.exceptionOrNull()?.let {
                        android.widget.Toast.makeText(this,
                            "部分应用未能读取：${it.message}", android.widget.Toast.LENGTH_LONG).show()
                    }
                }
            }
        }.start()
    }

    private fun render() {
        shown = all.filter { (includeSystem || !it.isSystem) && it.matches(query) }
            .sortedWith(compareBy<InstalledApp> { it.isSystem }.thenBy { it.label.lowercase() }
                .thenBy { it.packageName }.thenBy { it.uid })
        empty.visibility = if (shown.isEmpty()) View.VISIBLE else View.GONE
        empty.text = getString(if (all.isEmpty()) R.string.apps_empty else R.string.apps_no_match)
        list.adapter = AppAdapter(shown)
    }

    private inner class AppAdapter(private val rows: List<InstalledApp>) : BaseAdapter() {
        override fun getCount(): Int = rows.size
        override fun getItem(position: Int): Any = rows[position]
        override fun getItemId(position: Int): Long = rows[position].key.hashCode().toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val view = convertView ?: LayoutInflater.from(this@AppPickerActivity)
                .inflate(R.layout.item_app, parent, false)
            val app = rows[position]
            view.findViewById<TextView>(R.id.appLabel).text = app.label
            view.findViewById<TextView>(R.id.appSub).text = app.subtitle()
            return view
        }
    }

    companion object {
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_LABEL = "label"
        const val EXTRA_VERSION = "version"
        const val EXTRA_UID = "uid"
        const val EXTRA_USER = "user"
        const val EXTRA_CLONE = "clone"
    }
}