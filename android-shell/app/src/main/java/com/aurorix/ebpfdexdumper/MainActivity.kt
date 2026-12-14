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

    private lateinit var prefs: OutputPreference

    private val permissionLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.any { !it }) {
            appendLog("有些权限没有授予。采集仍然可以跑，但屏幕关掉后更容易被系统冻结。")
        }
        requestOverlay()
    }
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
    private lateinit var nativeBufferSwitch: SwitchCompat
    private lateinit var modeSummary: TextView
    private lateinit var homeContent: View
    private lateinit var settingsContent: View
    private lateinit var tabCapture: TextView
    private lateinit var tabSettings: TextView

    private var selected: InstalledApp? = null
    private var rootGranted = false
    private var running = false
    private var selectedTab = TAB_CAPTURE
    private var resumed = false
    private var logRevision = -1L
    private var logDirty = false
    private val logFlush = Runnable {
        logDirty = false
        logView.text = CaptureStateStore.logPreview()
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
        // Remembering the choice is what makes the next run one tap: the same
        // app is what a user dumps repeatedly, and re-picking it every time was
        // pure friction.
        prefs.target = selected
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
        findViewById<Button>(R.id.copyLogButton).setOnClickListener { copyLog() }
        startButton = findViewById(R.id.startButton)
        modeGroup = findViewById(R.id.modeGroup)
        modeGroup.check(prefs.mode.radioButtonId(
            fullId = R.id.modeFull,
            lifecycleId = R.id.modeLifecycle,
            mapsOnlyId = R.id.modeMaps,
            minimalId = R.id.modeMinimal,
        ))
        traceSwitch = findViewById(R.id.traceSwitch)
        fixSwitch = findViewById(R.id.fixSwitch)
        elfSwitch = findViewById(R.id.elfSwitch)
        nativeBufferSwitch = findViewById(R.id.nativeBufferSwitch)
        modeSummary = findViewById(R.id.modeSummary)
        homeContent = findViewById(R.id.homeContent)
        settingsContent = findViewById(R.id.settingsContent)
        tabCapture = findViewById(R.id.tabCapture)
        tabSettings = findViewById(R.id.tabSettings)

        findViewById<View>(R.id.targetRow).setOnClickListener { pickTarget.launch(Intent(this, AppPickerActivity::class.java)) }
        findViewById<Button>(R.id.rootCheckButton).setOnClickListener { checkRoot() }
        findViewById<Button>(R.id.pickPathButton).setOnClickListener { pickOutputPath() }
        findViewById<Button>(R.id.batteryButton).setOnClickListener { requestBatteryExemption() }
        startButton.setOnClickListener { if (running) stopRun() else startRun() }
        findViewById<Button>(R.id.detailsButton).setOnClickListener {
            startActivity(
                Intent(this, FilesActivity::class.java)
                    .putExtra(FilesActivity.EXTRA_ROOT, prefs.root)
            )
        }
        tabCapture.setOnClickListener { showTab(TAB_CAPTURE) }
        tabSettings.setOnClickListener { showTab(TAB_SETTINGS) }
        modeGroup.setOnCheckedChangeListener { _, checkedId ->
            prefs.mode = CaptureMode.fromRadioButtonId(
                checkedId = checkedId,
                fullId = R.id.modeFull,
                lifecycleId = R.id.modeLifecycle,
                mapsOnlyId = R.id.modeMaps,
            )
            renderModeSummary()
        }

        // Restored from preferences, not hard-coded: a switch that resets on
        // every launch makes the user re-check it before each run, and one that
        // silently changed the next run's behavior is worse than a wrong default.
        traceSwitch.isChecked = prefs.trace
        fixSwitch.isChecked = prefs.autoFix
        elfSwitch.isChecked = prefs.nativeElf
        nativeBufferSwitch.isChecked = prefs.nativeBuffer
        listOf(traceSwitch, fixSwitch, elfSwitch, nativeBufferSwitch).forEach { switch ->
            switch.setOnCheckedChangeListener { _, checked ->
                when (switch.id) {
                    R.id.traceSwitch -> prefs.trace = checked
                    R.id.fixSwitch -> prefs.autoFix = checked
                    R.id.elfSwitch -> prefs.nativeElf = checked
                    R.id.nativeBufferSwitch -> prefs.nativeBuffer = checked
                }
            }
        }
        statusText.text = getString(R.string.status_ready)
        renderOutputPath()
        renderBatteryCard()

        // Permissions the run actually depends on. Each is requested with the
        // reason shown inline, not as an unexplained system dialog.
        if (savedInstanceState == null && !CaptureStateStore.state.running) requestRuntimePermissions()
        CaptureStateStore.observe(stateObserver)

        savedInstanceState?.getString("selectedPackage")?.let { pkg ->
            if (!CaptureStateStore.state.running) selected = InstalledApp(pkg,
                savedInstanceState.getString("selectedLabel") ?: pkg,
                savedInstanceState.getString("selectedVersion"), savedInstanceState.getInt("selectedUid", -1),
                false, savedInstanceState.getInt("selectedUser", 0), savedInstanceState.getBoolean("selectedClone"))
        }
        // A saved instance state only exists across a config change. On a cold
        // start the last target comes from preferences, so the page opens ready
        // to start instead of asking for the same app again. A run already in
        // flight keeps its own request, which is the authority while it runs.
        if (selected == null && !CaptureStateStore.state.running) selected = prefs.target
        renderTarget()
        renderModeSummary()
        showTab(savedInstanceState?.getInt("selectedTab", TAB_CAPTURE) ?: TAB_CAPTURE)
        showRequestedPage(intent)
        if (!CaptureStateStore.state.running) checkRootQuietly()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        showRequestedPage(intent)
    }

    private fun showRequestedPage(intent: Intent) {
        if (intent.action != ACTION_SHOW_CAPTURE) return
        intent.action = null
        showTab(TAB_CAPTURE)
        // The previous scroll position may be deep inside a long session log.
        statusText.post {
            val area = android.graphics.Rect()
            statusText.getDrawingRect(area)
            statusText.requestRectangleOnScreen(area, true)
        }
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

    private fun renderModeSummary() {
        if (!::modeSummary.isInitialized) return
        val mode = selectedMode()
        val label = when (mode) {
            "lifecycle" -> getString(R.string.mode_lifecycle)
            "maps-only" -> getString(R.string.mode_maps)
            else -> getString(R.string.mode_full)
        }
        modeSummary.text = getString(R.string.mode_summary_value, label)
    }

    private fun showTab(tab: Int) {
        selectedTab = if (tab == TAB_SETTINGS) TAB_SETTINGS else TAB_CAPTURE
        homeContent.visibility = if (selectedTab == TAB_CAPTURE) View.VISIBLE else View.GONE
        settingsContent.visibility = if (selectedTab == TAB_SETTINGS) View.VISIBLE else View.GONE
        tabCapture.setTextColor(ContextCompat.getColor(this,
            if (selectedTab == TAB_CAPTURE) R.color.ink else R.color.muted))
        tabSettings.setTextColor(ContextCompat.getColor(this,
            if (selectedTab == TAB_SETTINGS) R.color.ink else R.color.muted))
        tabCapture.isSelected = selectedTab == TAB_CAPTURE
        tabSettings.isSelected = selectedTab == TAB_SETTINGS
        supportActionBar?.title = getString(if (selectedTab == TAB_CAPTURE) R.string.tab_work else R.string.tab_settings)
        if (resumed) CaptureStateStore.setCapturePageVisible(selectedTab == TAB_CAPTURE)
        if (selectedTab == TAB_SETTINGS) renderBatteryCard()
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

    private fun selectedMode(): String = CaptureMode.fromRadioButtonId(
        checkedId = modeGroup.checkedRadioButtonId,
        fullId = R.id.modeFull,
        lifecycleId = R.id.modeLifecycle,
        mapsOnlyId = R.id.modeMaps,
        minimalId = R.id.modeMinimal,
    ).cliValue

    private fun startRun() {
        val app = selected
        if (app == null) {
            toast(getString(R.string.need_app)); return
        }
        if (!rootGranted) {
            toast(getString(R.string.need_root)); checkRoot(); return
        }
        val request = CaptureRequest(app.packageName, app.label, app.uid, app.userId,
            runDirectory(app.packageName).absolutePath, selectedMode(), traceSwitch.isChecked,
            fixSwitch.isChecked, elfSwitch.isChecked, nativeBufferSwitch.isChecked,
            app.versionName, app.isClone)
        runCatching { CaptureService.start(this, request) }
            .onFailure { appendLog("无法启动采集服务：${it.message}") }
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

    private var displayed: CaptureState? = null
    private val stateObserver: (CaptureState) -> Unit = render@{ state ->
        if (logRevision != state.logRevision) {
            logRevision = state.logRevision
            scheduleLogRefresh()
        }
        val old = displayed
        if (old != null && old.request === state.request && old.progress == state.progress &&
            old.status == state.status && old.files == state.files && old.outputs == state.outputs &&
            old.running == state.running &&
            old.stopping == state.stopping) return@render
        displayed = state
        running = state.running
        state.request?.let { request ->
            if (selected == null || (state.running && old?.request !== request)) {
                selected = InstalledApp(request.packageName, request.label, request.versionName, request.uid,
                    false, request.userId, request.isClone)
                renderTarget()
            }
        }
        val progress = state.progress
        statusText.text = state.details
        statusBar.visibility = if (state.running) View.VISIBLE else View.GONE
        statusBar.isIndeterminate = progress?.percent == null
        statusBar.progress = progress?.percent ?: 0
        val timer = findViewById<android.widget.Chronometer>(R.id.elapsedTime)
        if (state.running && progress != null) {
            if (timer.base != progress.sessionStartedAt || timer.visibility != View.VISIBLE) {
                timer.base = progress.sessionStartedAt
                timer.visibility = View.VISIBLE
                timer.start()
            }
        } else {
            timer.stop()
            timer.visibility = View.GONE
        }
        startButton.text = getString(when {
            state.stopping -> R.string.status_stopping
            state.running -> R.string.stop
            else -> R.string.start
        })
        startButton.isEnabled = !state.stopping
        modeGroup.isEnabled = !state.running
        traceSwitch.isEnabled = !state.running
        fixSwitch.isEnabled = !state.running
        elfSwitch.isEnabled = !state.running
        nativeBufferSwitch.isEnabled = !state.running
        findViewById<View>(R.id.pickPathButton).isEnabled = !state.running
        findViewById<View>(R.id.rootCheckButton).isEnabled = !state.running
        findViewById<View>(R.id.batteryButton).isEnabled = !state.running
        findViewById<View>(R.id.targetRow).isEnabled = !state.running
    }

    private fun scheduleLogRefresh() {
        if (!logDirty) {
            logDirty = true
            main.postDelayed(logFlush, 200)
        }
    }

    private fun appendLog(line: String) = CaptureStateStore.appendLog(line)

    private fun copyLog() {
        val text = CaptureStateStore.logSnapshot()
        if (text.isBlank()) return toast(getString(R.string.log_empty))
        runCatching {
            val clip = android.content.ClipData.newPlainText(getString(R.string.session_log), text)
            clip.description.extras = android.os.PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
            checkNotNull(getSystemService(android.content.ClipboardManager::class.java)).setPrimaryClip(clip)
        }.onSuccess { toast(getString(R.string.log_copied)) }
            .onFailure { toast(getString(R.string.log_copy_failed)) }
    }

    private fun stopRun() {
        runCatching { CaptureService.stop(this) }
            .onFailure { appendLog("无法提交停止请求：${it.message}") }
    }

    override fun onPause() {
        resumed = false
        CaptureStateStore.setCapturePageVisible(false)
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        CaptureStateStore.setCapturePageVisible(selectedTab == TAB_CAPTURE)
        // Coming back from the system battery screen: the card should disappear
        // once the exemption is in place.
        renderBatteryCard()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val TAB_CAPTURE = 0
        private const val TAB_SETTINGS = 1
        private const val ACTION_SHOW_CAPTURE = "com.aurorix.ebpfdexdumper.SHOW_CAPTURE"

        fun captureIntent(context: android.content.Context): Intent = Intent(context, MainActivity::class.java)
            .setAction(ACTION_SHOW_CAPTURE)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT or
                Intent.FLAG_ACTIVITY_SINGLE_TOP)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        selected?.let {
            outState.putString("selectedPackage", it.packageName)
            outState.putString("selectedLabel", it.label)
            outState.putString("selectedVersion", it.versionName)
            outState.putInt("selectedUid", it.uid)
            outState.putInt("selectedUser", it.userId)
            outState.putBoolean("selectedClone", it.isClone)
        }
        outState.putInt("selectedTab", selectedTab)
        super.onSaveInstanceState(outState)
    }

    override fun onDestroy() {
        CaptureStateStore.remove(stateObserver)
        main.removeCallbacks(logFlush)
        // Activity recreation never owns or cancels the foreground service run.
        super.onDestroy()
    }
}
