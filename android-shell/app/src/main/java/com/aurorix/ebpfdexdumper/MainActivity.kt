package com.aurorix.ebpfdexdumper

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.RadioGroup
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.core.content.ContextCompat
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Main screen: pick a target, choose how to capture, start and watch a run.
 *
 * This is an ordinary Android Activity so the app appears in system settings,
 * can be granted permissions through the normal UI, and its root request goes
 * through the device's superuser manager like any other app.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var session: RunnerSession
    private lateinit var binary: File
    private val main = Handler(Looper.getMainLooper())

    private lateinit var targetName: TextView
    private lateinit var targetSub: TextView
    private lateinit var rootState: TextView
    private lateinit var statusText: TextView
    private lateinit var statusBar: ProgressBar
    private lateinit var logView: TextView
    private lateinit var startButton: Button
    private lateinit var modeGroup: RadioGroup
    private lateinit var traceSwitch: Switch
    private lateinit var fixSwitch: Switch
    private lateinit var elfSwitch: Switch

    private var selected: InstalledApp? = null
    private var rootGranted = false
    private var running = false
    private val logLines = ArrayList<String>()

    private val pickTarget = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode != RESULT_OK) return@registerForActivityResult
        val data = result.data ?: return@registerForActivityResult
        val pkg = data.getStringExtra(AppPickerActivity.EXTRA_PACKAGE) ?: return@registerForActivityResult
        val label = data.getStringExtra(AppPickerActivity.EXTRA_LABEL).orEmpty()
        val version = data.getStringExtra(AppPickerActivity.EXTRA_VERSION)
        val uid = data.getIntExtra(AppPickerActivity.EXTRA_UID, -1)
        selected = InstalledApp(pkg, label.ifBlank { pkg }, version, uid, false)
        renderTarget()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.title = getString(R.string.title)

        targetName = findViewById(R.id.targetName)
        targetSub = findViewById(R.id.targetSub)
        rootState = findViewById(R.id.rootState)
        statusText = findViewById(R.id.statusText)
        statusBar = findViewById(R.id.statusBar)
        logView = findViewById(R.id.logView)
        startButton = findViewById(R.id.startButton)
        modeGroup = findViewById(R.id.modeGroup)
        traceSwitch = findViewById(R.id.traceSwitch)
        fixSwitch = findViewById(R.id.fixSwitch)
        elfSwitch = findViewById(R.id.elfSwitch)

        findViewById<View>(R.id.targetRow).setOnClickListener { pickTarget.launch(Intent(this, AppPickerActivity::class.java)) }
        findViewById<Button>(R.id.rootCheckButton).setOnClickListener { checkRoot() }
        startButton.setOnClickListener { if (running) stopRun() else startRun() }
        findViewById<Button>(R.id.detailsButton).setOnClickListener {
            startActivity(Intent(this, FilesActivity::class.java).putExtra(FilesActivity.EXTRA_DIR, outputDir().absolutePath))
        }

        fixSwitch.isChecked = true
        statusText.text = getString(R.string.status_ready)

        Thread {
            val result = runCatching { RunnerSession.materialize(this) }
            main.post {
                result.onSuccess {
                    binary = it
                }.onFailure { error ->
                    statusText.text = error.message ?: getString(R.string.status_failed)
                }
            }
        }.start()

        renderTarget()
        checkRootQuietly()
    }

    private fun outputDir(): File = File(getExternalFilesDir(null) ?: filesDir, "dumps").apply { mkdirs() }

    private fun renderTarget() {
        val app = selected
        if (app == null) {
            targetName.text = getString(R.string.choose_app_empty)
            targetSub.text = getString(R.string.choose_app_hint)
        } else {
            targetName.text = app.label
            targetSub.text = app.subtitle()
        }
    }

    /** Asks the device's superuser manager for one root shell and remembers the answer. */
    private fun checkRoot() {
        rootState.text = getString(R.string.root_checking)
        Thread {
            val granted = runCatching {
                val proc = ProcessBuilder("su", "-c", "id -u").redirectErrorStream(true).start()
                val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                proc.waitFor()
                out.trim() == "0"
            }.getOrDefault(false)
            main.post {
                rootGranted = granted
                rootState.text = getString(if (granted) R.string.root_granted else R.string.root_denied)
                rootState.setTextColor(
                    ContextCompat.getColor(
                        this,
                        if (granted) R.color.state_ok else R.color.state_bad
                    )
                )
            }
        }.start()
    }

    private fun checkRootQuietly() {
        Thread {
            val granted = runCatching {
                val proc = ProcessBuilder("su", "-c", "id -u").redirectErrorStream(true).start()
                val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                proc.waitFor()
                out.trim() == "0"
            }.getOrDefault(false)
            main.post {
                rootGranted = granted
                rootState.text = getString(if (granted) R.string.root_granted else R.string.root_denied)
                rootState.setTextColor(
                    ContextCompat.getColor(
                        this,
                        if (granted) R.color.state_ok else R.color.state_bad
                    )
                )
            }
        }.start()
    }

    private fun selectedMode(): String = when (modeGroup.checkedRadioButtonId) {
        R.id.modeLifecycle -> "lifecycle"
        R.id.modeMaps -> "maps-only"
        else -> "full"
    }

    private fun startRun() {
        val app = selected
        if (app == null) {
            toast(getString(R.string.need_app)); return
        }
        if (!rootGranted) {
            toast(getString(R.string.need_root)); checkRoot(); return
        }
        if (!::binary.isInitialized) {
            toast(getString(R.string.status_starting)); return
        }
        logLines.clear()
        logView.text = ""
        running = true
        startButton.text = getString(R.string.stop)
        statusBar.visibility = View.VISIBLE
        statusText.text = getString(R.string.status_starting)
        statusBar.isIndeterminate = true

        session = RunnerSession(this, binary)
        session.start(
            packageName = app.packageName,
            outputDir = outputDir().absolutePath,
            probeMode = selectedMode(),
            trace = traceSwitch.isChecked,
            autoFix = fixSwitch.isChecked,
            nativeElf = elfSwitch.isChecked,
            listener = object : RunnerListener {
                override fun onEvent(event: RunnerEvent) {
                    main.post { applyEvent(event) }
                }

                override fun onDiagnostic(line: String) {
                    main.post { appendLog(line) }
                }

                override fun onExit(code: Int) {
                    main.post { finishRun(code) }
                }
            },
        )
    }

    private fun applyEvent(event: RunnerEvent) {
        appendLog("${eventLabel(event.event)}  ${event.message ?: event.stage ?: event.path ?: ""}".trim())
        when {
            event.event == "progress" && event.stage == "capturing" ->
                statusText.text = getString(R.string.status_capturing)
            event.event == "progress" && event.stage == "ready" ->
                statusText.text = getString(R.string.status_capturing)
            event.event == "run_finished" ->
                statusText.text = getString(if (event.success == false) R.string.status_failed else R.string.status_done)
        }
    }

    private fun appendLog(line: String) {
        if (line.isBlank()) return
        logLines.add(line)
        while (logLines.size > 300) logLines.removeAt(0)
        logView.text = logLines.joinToString("\n")
    }

    private fun stopRun() {
        statusText.text = getString(R.string.status_stopping)
        startButton.isEnabled = false
        Thread { session.stop() }.start()
    }

    private fun finishRun(code: Int) {
        running = false
        startButton.isEnabled = true
        startButton.text = getString(R.string.start)
        statusBar.visibility = View.GONE
        runCatching { session.destroy() }
        if (statusText.text != getString(R.string.status_done)) {
            statusText.text = getString(if (code == 0) R.string.status_done else R.string.status_failed)
        }
        appendLog("进程退出，代码 $code")
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (running) runCatching { session.destroy() }
    }
}
