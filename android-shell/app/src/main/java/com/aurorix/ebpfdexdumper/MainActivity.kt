package com.aurorix.ebpfdexdumper

import android.Manifest
import android.content.Context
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
    private var artifactsFound = 0
    /** Target awaiting the core's "armed" signal, as (package, userId). */
    private var pendingLaunch: Pair<String, Int>? = null
    private var progressPercent = 0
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
        renderBatteryCard()

        // Permissions the run actually depends on. Each is requested with the
        // reason shown inline, not as an unexplained system dialog.
        requestRuntimePermissions()
        registerOverlayStopReceiver()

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
        OverlayBallService.start(this)

        // The target is launched when the core reports "armed", not here: the
        // Application constructor runs in the first moments of process start, so
        // starting the app before the probes exist means never observing it.
        pendingLaunch = app.packageName to app.userId

        artifactsFound = 0
        progressPercent = 0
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
        renderBatteryCard()
                }
            }
            .setNeutralButton(R.string.use_default) { _, _ ->
                prefs.root = OutputLayout.defaultRoot(this).absolutePath
                renderOutputPath()
        renderBatteryCard()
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
            // Nothing to do; hide the card instead of logging the same line on
            // every tap.
            renderBatteryCard()
            toast(getString(R.string.battery_already_ok))
            return
        }
        val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:$packageName"))
        val ok = runCatching { startActivity(direct) }.isSuccess
        main.postDelayed({ renderBatteryCard() }, 800)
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

    /**
     * Shows the battery card only while an exemption is actually missing.
     *
     * Keeping it on screen after the user grants it turns a one-time setup step
     * into permanent clutter, and repeated log lines made it look like an error.
     */
    private fun renderBatteryCard() {
        val power = getSystemService(android.os.PowerManager::class.java)
        val exempt = power?.isIgnoringBatteryOptimizations(packageName) == true
        findViewById<View>(R.id.batteryCard).visibility = if (exempt) View.GONE else View.VISIBLE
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
    private fun launchTarget(packageName: String, userId: Int) {
        Thread {
            // The target is opened through the normal app path, never by a
            // root-spawned process. Launching through `su` leaves the target's
            // parent as `su` with callingUid 0, which is exactly what a packer
            // checks for; `startActivity` makes the system create the process the
            // ordinary way, and QUERY_ALL_PACKAGES in the manifest means the
            // "open other apps" confirmation does not appear either.
            //
            // A clone lives in another profile, and an activity in this profile
            // cannot be started into it directly; the launch intent is resolved
            // for this profile and used as-is.
            if (userId != 0) {
                appendLog("分身应用无法由本进程直接打开，请手动启动它；探针已经就绪，开始后会立即附着。")
            }

            // Only stop the target if it is already running. A packer decrypts
            // once per process, so a live process would replay nothing; a dead one
            // needs no stop at all. Skipping the stop when unnecessary avoids a
            // root invocation entirely on the common path.
            if (isProcessRunning(packageName)) {
                runCatching {
                    ProcessBuilder("su", "-c", "am force-stop $packageName").start().waitFor()
                }
                main.post { appendLog("目标正在运行，已先停掉以便从头解密。") }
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

    /** True when the app already has a live process. */
    private fun isProcessRunning(packageName: String): Boolean = runCatching {
        val process = ProcessBuilder("pgrep", "-f", packageName).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        process.waitFor() == 0 && output.isNotBlank()
    }.getOrDefault(false)

    /** Mirrors run state into the floating panel. */
    private fun pushOverlayState() {
        val files = artifactsFound
        val status = statusText.text?.toString().orEmpty().ifBlank { getString(R.string.running) }
        OverlayBallService.update(this, status, getString(R.string.overlay_files, files), progressPercent)
    }

    private fun applyEvent(event: RunnerEvent) {
        // The core reports the file count it has actually written; the panel
        // shows that number and derives the bar from it instead of inventing a
        // percentage.
        event.files?.let { count ->
            artifactsFound = count.toInt()
            progressPercent = minOf(95, 10 + artifactsFound.coerceAtMost(17) * 5)
        }
        if (event.event == "artifact") {
            if (event.files == null) artifactsFound += 1
            progressPercent = minOf(95, 10 + artifactsFound.coerceAtMost(17) * 5)
        }
        // Stage names come from the core; map them to what the user needs to see
        // so the panel never shows a raw identifier like "draining".
        when (event.stage) {
            "armed" -> {
                statusText.text = getString(R.string.stage_armed)
                progressPercent = 5
                // Probes are attached now; launching here is what makes the
                // Application construction observable at runtime.
                pendingLaunch?.let { (pkg, user) -> launchTarget(pkg, user) }
                pendingLaunch = null
            }
            "draining" -> { statusText.text = getString(R.string.stage_draining); progressPercent = 96 }
            "flush" -> { statusText.text = getString(R.string.stage_flush); progressPercent = 97 }
            "repair" -> { statusText.text = getString(R.string.stage_repair); progressPercent = 98 }
            "report" -> { statusText.text = getString(R.string.stage_report); progressPercent = 99 }
            "done" -> { statusText.text = getString(R.string.stage_done); progressPercent = 100 }
        }
        if (event.event == "run_finished") progressPercent = 100
        appendLog("${eventLabel(event.event)}  ${event.message ?: event.stage ?: event.path ?: ""}".trim())
        pushOverlayState()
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
        pushOverlayState()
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

    /**
     * Listens for the floating panel's stop action.
     *
     * The panel lives in another service, so its stop button cannot touch the
     * session directly. It broadcasts instead, and the stop happens here where
     * the run actually lives — the same path the on-screen button uses, ending
     * the capture and returning to the app rather than only hiding the overlay.
     */
    private fun registerOverlayStopReceiver() {
        val filter = android.content.IntentFilter(OverlayBallService.ACTION_REQUEST_STOP)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(overlayStopReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(overlayStopReceiver, filter)
        }
    }

    private val overlayStopReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (running) stopRun()
            OverlayBallService.stop(this@MainActivity)
            bringSelfToFront()
        }
    }


    private fun stopRun() {
        statusText.text = getString(R.string.status_stopping)
        startButton.isEnabled = false
        Thread { session.stop() }.start()
    }

    /**
     * Brings this app back to the front once the run finishes on its own.
     *
     * A capture started from here usually ends while the user is looking at the
     * target app, so the result would otherwise be found by luck. Returning
     * automatically closes the loop the user asked for: tap start, wait, see the
     * outcome.
     */
    private fun bringSelfToFront() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { startActivity(intent) }
    }

    private fun finishRun(code: Int) {
        running = false
        startButton.isEnabled = true
        startButton.text = getString(R.string.start)
        statusBar.visibility = View.GONE
        runCatching { session.destroy() }
        CaptureService.stop(this)
        OverlayBallService.stop(this)
        if (statusText.text != getString(R.string.status_done)) {
            statusText.text = getString(if (code == 0) R.string.status_done else R.string.status_failed)
        }
        appendLog("进程退出，代码 $code")
        if (!isFinishing) bringSelfToFront()
    }

    override fun onResume() {
        super.onResume()
        // Coming back from the system battery screen: the card should disappear
        // once the exemption is in place.
        renderBatteryCard()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private companion object {
        /** Keeps the on-screen log bounded; older lines are dropped first. */
        const val LOG_CAP = 200
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(overlayStopReceiver) }
        if (running) {
            runCatching { session.destroy() }
            CaptureService.stop(this)
            OverlayBallService.stop(this)
        }
        super.onDestroy()
    }
}
