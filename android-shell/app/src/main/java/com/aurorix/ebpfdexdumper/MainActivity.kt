package com.aurorix.ebpfdexdumper

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.RadioGroup
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import androidx.activity.enableEdgeToEdge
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
    private lateinit var prefs: OutputPreference

    private val permissionLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.any { !it }) {
            appendLog("有些权限没有授予。采集仍然可以跑，但屏幕关掉后更容易被系统冻结。")
        }
        requestOverlay()
    }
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
    private lateinit var traceSwitch: SwitchCompat
    private lateinit var fixSwitch: SwitchCompat
    private lateinit var elfSwitch: SwitchCompat

    private var selected: InstalledApp? = null
    private var rootGranted = false
    private var running = false
    // Bounded buffer: a long run emits thousands of events, and an unbounded
    // list is the easiest way for this screen to grow without limit.
    private val logLines = ArrayList<String>(LOG_CAP)
    private var logDirty = false
    private val logFlush = Runnable {
        if (logDirty) {
            logDirty = false
            logView.text = logLines.joinToString("\n")
        }
    }

    private val pickTarget = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode != RESULT_OK) return@registerForActivityResult
        val data = result.data ?: return@registerForActivityResult
        val pkg = data.getStringExtra(AppPickerActivity.EXTRA_PACKAGE) ?: return@registerForActivityResult
        val label = data.getStringExtra(AppPickerActivity.EXTRA_LABEL).orEmpty()
        val version = data.getStringExtra(AppPickerActivity.EXTRA_VERSION)
        val uid = data.getIntExtra(AppPickerActivity.EXTRA_UID, -1)
        val user = data.getIntExtra(AppPickerActivity.EXTRA_USER, 0)
        val clone = data.getBooleanExtra(AppPickerActivity.EXTRA_CLONE, false)
        selected = InstalledApp(pkg, label.ifBlank { pkg }, version, uid, false, user, clone)
        renderTarget()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Edge-to-edge is the platform default on Android 15+, but the content
        // must stay clear of the status bar. Padding the root by the system bar
        // insets keeps the bar visible and reserves its space instead of letting
        // it overlap the first card.
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        findViewById<View>(R.id.rootContainer).reserveSystemBars()

        val toolbar: Toolbar = findViewById(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.title = getString(R.string.title)

        prefs = OutputPreference(this)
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
        findViewById<Button>(R.id.pickPathButton).setOnClickListener { pickOutputPath() }
        findViewById<Button>(R.id.batteryButton).setOnClickListener { requestBatteryExemption() }
        startButton.setOnClickListener { if (running) stopRun() else startRun() }
        findViewById<Button>(R.id.detailsButton).setOnClickListener {
            val packageName = selected?.packageName
            startActivity(
                Intent(this, FilesActivity::class.java)
                    .putExtra(FilesActivity.EXTRA_ROOT, prefs.root)
                    .putExtra(FilesActivity.EXTRA_PACKAGE, packageName)
            )
        }

        fixSwitch.isChecked = true
        // Native coverage is a read-only scan of memory the target already
        // mapped, so it is on unless the user turns it off.
        elfSwitch.isChecked = true
        statusText.text = getString(R.string.status_ready)
        renderOutputPath()

        // Permissions the run actually depends on. Each is requested with the
        // reason shown inline, not as an unexplained system dialog.
        requestRuntimePermissions()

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

    /**
     * Directory for the current run: the user's chosen root plus package and
     * timestamp. The core creates it as root, which is why the path is passed
     * down instead of being prepared here.
     */
    private fun runDirectory(packageName: String): File =
        OutputLayout.runDirectory(File(prefs.root), packageName)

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
        // A new run starts from an empty log so old lines are never mistaken for
        // the current run's progress.
        logLines.clear()
        logView.text = ""
        running = true
        startButton.text = getString(R.string.stop)
        statusBar.visibility = View.VISIBLE
        statusText.text = getString(R.string.status_starting)
        statusBar.isIndeterminate = true

        // Start the foreground service before the runner: it owns the silent
        // audio stream and the ongoing notification that keep the run from being
        // frozen when the screen turns off.
        CaptureService.start(this, getString(R.string.status_starting))

        // Bring the target to the foreground. Probes are process-wide once
        // attached, so the target must already be running; launching it here
        // removes the guesswork about ordering.
        launchTarget(app.packageName)

        session = RunnerSession(this, binary)
        session.start(
            packageName = app.packageName,
            uid = app.uid,
            outputDir = runDirectory(app.packageName).absolutePath,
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

    /**
     * Asks for the permissions the capture path needs.
     *
     * Notification permission keeps the ongoing run notification visible; storage
     * lets the file browser read results under Downloads; the overlay permission
     * is what a floating status panel needs. All three are optional refinements —
     * the run itself only requires root.
     */
    private fun requestRuntimePermissions() {
        val wanted = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (!Environment.isExternalStorageManager()) {
                    startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:$packageName"),
                        )
                    )
                }
            } else {
                add(Manifest.permission.READ_EXTERNAL_STORAGE)
            }
        }
        if (wanted.isNotEmpty()) {
            permissionLauncher.launch(wanted.toTypedArray())
        }
    }

    /**
     * Lets the user choose the output root.
     *
     * An editable dialog is offered instead of the system folder picker because
     * the runner writes as root: any absolute path is usable, including ones the
     * picker would not expose.
     */
    private fun pickOutputPath() {
        val input = android.widget.EditText(this).apply {
            setText(prefs.root)
            setSelection(text.length)
        }
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.change_path)
            .setMessage(R.string.change_path_hint)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val value = input.text.toString().trim()
                if (value.isNotEmpty()) {
                    prefs.root = value
                    renderOutputPath()
                }
            }
            .setNeutralButton(R.string.use_default) { _, _ ->
                prefs.root = OutputLayout.defaultRoot(this).absolutePath
                renderOutputPath()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * Opens the system screens that decide whether a run survives the background.
     *
     * OEM power managers freeze or kill long-running processes unless the app is
     * exempted. There is no single API that grants this, so the app sends the
     * user to the two settings that matter and explains what to pick. Ignoring
     * the request is harmless: the capture simply gets likelier to be interrupted.
     */
    private fun requestBatteryExemption() {
        val power = getSystemService(android.os.PowerManager::class.java)
        if (power?.isIgnoringBatteryOptimizations(packageName) == true) {
            appendLog("系统已经允许本应用在后台继续运行。")
            return
        }
        val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:$packageName"))
        val ok = runCatching { startActivity(direct) }.isSuccess
        if (!ok) {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                .onFailure { toast(getString(R.string.battery_settings_missing)) }
        }
    }

    private fun requestOverlay() {
        if (!Settings.canDrawOverlays(this)) {
            runCatching {
                startActivity(
                    Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
                )
            }
        }
    }

    private fun renderOutputPath() {
        findViewById<TextView>(R.id.outputPath).text = prefs.root
        findViewById<TextView>(R.id.outputPathHint).text = getString(
            if (prefs.isDefault()) R.string.output_hint else R.string.output_hint_custom
        )
    }

    /**
     * Starts the target so it decrypts from scratch.
     *
     * A packer only decrypts once, at startup. If the app is already running, the
     * real DEX is already in memory and the run captures the current state — fine
     * — but a process left over from an earlier session may have been killed
     * mid-load. Force-stopping first makes every run a cold start, which is the
     * only way to observe the whole decrypt path. The stop needs root and is done
     * through the same su channel the runner uses.
     */
    private fun launchTarget(packageName: String) {
        Thread {
            runCatching {
                ProcessBuilder("su", "-c", "am force-stop $packageName").start().waitFor()
            }
            val launch = packageManager.getLaunchIntentForPackage(packageName)
            if (launch == null) {
                main.post { appendLog("这个应用没有可打开的界面，请手动打开它。") }
                return@Thread
            }
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            main.post {
                runCatching { startActivity(launch) }
                    .onFailure { appendLog("无法自动打开目标应用：${it.message}") }
            }
        }.start()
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
        if (logLines.size > LOG_CAP) {
            logLines.subList(0, logLines.size - LOG_CAP).clear()
        }
        // Coalesce redraws: rebuilding the whole text view per event is what
        // makes a busy run feel slow. At most one rebuild per 200 ms.
        if (!logDirty) {
            logDirty = true
            main.removeCallbacks(logFlush)
            main.postDelayed(logFlush, 200)
        }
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
        CaptureService.stop(this)
        if (statusText.text != getString(R.string.status_done)) {
            statusText.text = getString(if (code == 0) R.string.status_done else R.string.status_failed)
        }
        appendLog("进程退出，代码 $code")
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private companion object {
        /** Keeps the on-screen log bounded; older lines are dropped first. */
        const val LOG_CAP = 200
    }

    override fun onDestroy() {
        super.onDestroy()
        if (running) {
            runCatching { session.destroy() }
            CaptureService.stop(this)
        }
    }
}
