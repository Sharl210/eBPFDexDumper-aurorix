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
    private lateinit var modeSummary: TextView
    private lateinit var homeContent: View
    private lateinit var settingsContent: View
    private lateinit var tabCapture: TextView
    private lateinit var tabSettings: TextView

    private var selected: InstalledApp? = null
    private var rootGranted = false
    private var running = false
    private var selectedTab = TAB_CAPTURE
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
        modeGroup.check(prefs.mode.radioButtonId(
            fullId = R.id.modeFull,
            lifecycleId = R.id.modeLifecycle,
            mapsOnlyId = R.id.modeMaps,
        ))
        traceSwitch = findViewById(R.id.traceSwitch)
        fixSwitch = findViewById(R.id.fixSwitch)
        elfSwitch = findViewById(R.id.elfSwitch)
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

        fixSwitch.isChecked = true
        // Native coverage is a read-only scan of memory the target already
        // mapped, so it is on unless the user turns it off.
        elfSwitch.isChecked = true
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
        renderTarget()
        renderModeSummary()
        showTab(savedInstanceState?.getInt("selectedTab", TAB_CAPTURE) ?: TAB_CAPTURE)
        if (!CaptureStateStore.state.running) checkRootQuietly()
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
            fixSwitch.isChecked, elfSwitch.isChecked, app.versionName, app.isClone)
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

    private val stateObserver: (CaptureState) -> Unit = { state ->
        running = state.running
        state.request?.let { request ->
            if (selected == null || state.running) {
                selected = InstalledApp(request.packageName, request.label, request.versionName, request.uid,
                    false, request.userId, request.isClone)
                renderTarget()
            }
        }
        statusText.text = state.status
        statusBar.visibility = if (state.running) View.VISIBLE else View.GONE
        statusBar.isIndeterminate = true
        startButton.text = getString(if (state.running) R.string.stop else R.string.start)
        startButton.isEnabled = !state.stopping
        modeGroup.isEnabled = !state.running
        traceSwitch.isEnabled = !state.running
        fixSwitch.isEnabled = !state.running
        elfSwitch.isEnabled = !state.running
        findViewById<View>(R.id.pickPathButton).isEnabled = !state.running
        findViewById<View>(R.id.rootCheckButton).isEnabled = !state.running
        findViewById<View>(R.id.batteryButton).isEnabled = !state.running
        findViewById<View>(R.id.targetRow).isEnabled = !state.running
        logLines.clear()
        logLines.addAll(state.logs)
        scheduleLogRefresh()
    }

    private fun scheduleLogRefresh() {
        if (!logDirty) {
            logDirty = true
            main.postDelayed(logFlush, 200)
        }
    }

    private fun appendLog(line: String) {
        if (line.isBlank()) return
        logLines.add(line)
        if (logLines.size > LOG_CAP) logLines.subList(0, logLines.size - LOG_CAP).clear()
        scheduleLogRefresh()
    }

    private fun stopRun() {
        runCatching { CaptureService.stop(this) }
            .onFailure { appendLog("无法提交停止请求：${it.message}") }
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
        const val TAB_CAPTURE = 0
        const val TAB_SETTINGS = 1
        /** Keeps the on-screen log bounded; older lines are dropped first. */
        const val LOG_CAP = 200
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
