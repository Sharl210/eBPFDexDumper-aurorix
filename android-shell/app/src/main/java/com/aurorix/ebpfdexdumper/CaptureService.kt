package com.aurorix.ebpfdexdumper

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import kotlin.concurrent.thread

/**
 * Keeps a capture run alive while the screen is off.
 *
 * Two mechanisms do the work:
 *  - a foreground notification with `dataSync` type, so the system treats the
 *    run as user-visible work instead of a background drain;
 *  - a silent AudioTrack. A process that holds an audio stream is granted a
 *    higher priority by most OEM power managers, which is what keeps the dump
 *    from being frozen mid-run. The track writes the smallest possible buffer of
 *    silence and sleeps, so it costs no meaningful power.
 */
class CaptureService : Service() {

    private var audio: AudioTrack? = null
    @Volatile private var audioRunning = false

    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    @Volatile private var session: RunnerSession? = null
    private var request: CaptureRequest? = null
    private var launchPending = false
    @Volatile private var stopRequested = false
    private var launchError: String? = null
    private var generation = 0L
    private lateinit var tracker: CaptureProgressTracker
    private var returnRequested = false
    private val panelStop: () -> Unit = {
        if (CaptureStateStore.state.running && !CaptureStateStore.state.stopping) {
            returnRequested = true
            requestStop(fromPanel = true)
        }
    }
    private var refreshPending = false
    private val refresh = Runnable {
        refreshPending = false
        val state = CaptureStateStore.state
        if (state.running) {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, buildNotification(state.description))
        }
    }

    override fun onCreate() {
        super.onCreate()
        CaptureStateStore.onPanelStop = panelStop
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            requestStop()
            if (!CaptureStateStore.state.running) stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action != ACTION_START || CaptureStateStore.state.running) return START_NOT_STICKY
        val pkg = intent.getStringExtra("package") ?: run { stopSelf(); return START_NOT_STICKY }
        val output = intent.getStringExtra("output") ?: run { stopSelf(); return START_NOT_STICKY }
        request = CaptureRequest(pkg, intent.getStringExtra("label") ?: pkg,
            intent.getIntExtra("uid", -1), intent.getIntExtra("user", 0), output,
            intent.getStringExtra("mode") ?: "full", intent.getBooleanExtra("trace", false),
            intent.getBooleanExtra("fix", true), intent.getBooleanExtra("elf", true),
            intent.getBooleanExtra("nativeBuffer", false),
            intent.getStringExtra("version"), intent.getBooleanExtra("clone", false))
        val config = request!!
        generation += 1
        val token = generation
        stopRequested = false
        launchError = null
        launchPending = true
        returnRequested = false
        tracker = CaptureProgressTracker(SystemClock.elapsedRealtime(), config.autoFix)
        createChannel()
        val initial = CaptureState(running = true, request = config, status = getString(R.string.status_starting),
            capturePageVisible = CaptureStateStore.state.capturePageVisible, progress = tracker.current)
        startForeground(NOTIFICATION_ID, buildNotification(initial.description))
        CaptureStateStore.begin(initial, "开始 ${config.packageName} · ${config.probeMode} · 自动修复=${config.autoFix}")
        startSilentAudio()
        OverlayBallService.start(this)
        thread(name = "runner-start") {
            runCatching {
                require(config.uid > 0 && config.uid / 100000 == config.userId) { "所选用户与 UID 不一致，已取消采集" }
                val binary = RunnerSession.materialize(applicationContext)
                val events = java.io.File(filesDir, "runner/events-${java.util.UUID.randomUUID()}.bin")
                val runner = RunnerSession(applicationContext, binary, events)
                // Publish the handle only after start has cleared the control file.
                runner.start(config.packageName, config.uid, config.outputDir, config.probeMode,
                    config.trace, config.autoFix, config.nativeElf, config.nativeBuffer,
                    listener = object : RunnerListener {
                        override fun onEvent(event: RunnerEvent) { main.post { if (generation == token) applyEvent(event) } }
                        override fun onDiagnostic(line: String) { main.post { if (generation == token) addLog(line) } }
                        override fun onExit(code: Int) { main.post { if (generation == token) finish(code) } }
                    })
                main.post {
                    if (generation == token && CaptureStateStore.state.running) {
                        session = runner
                        if (stopRequested) submitStop(runner, token)
                    } else if (runner.isRunning) {
                        thread(name = "runner-cancel-start") { runCatching { runner.stop() } }
                    }
                }
            }.onFailure { error -> main.post {
                if (generation == token) { addLog(error.message ?: "采集程序启动失败"); finish(-1) }
            } }
        }
        return START_NOT_STICKY
    }

    private fun addLog(line: String) = CaptureStateStore.appendLog(line)

    private fun describe(progress: CaptureProgress): String = getString(when (progress.stage) {
        "starting" -> R.string.status_starting
        "armed" -> R.string.stage_launch_ready
        "request" -> R.string.wait_stop
        "draining" -> R.string.stage_draining
        "flush" -> R.string.stage_flush
        // Both are file-by-file steps on the slow output volume. Falling through to
        // "正在采集" left the panel claiming it was still collecting during finish.
        "flush_work" -> R.string.stage_flush_work
        "partial_work" -> R.string.stage_partial_work
        "repair" -> R.string.stage_repair
        "report" -> R.string.stage_report
        "done", "run_finished" -> R.string.wait_exit
        "unpack" -> when (progress.reason) {
            "no_output" -> R.string.wait_output
            "absent" -> R.string.wait_exit_check
            "pending" -> R.string.wait_pending
            "changed" -> R.string.check_reset
            "checking" -> R.string.check_active
            "unfinished" -> R.string.check_unfinished
            "dex_settled" -> R.string.check_dex_settled
            "incomplete" -> R.string.check_incomplete
            else -> R.string.wait_check
        }
        else -> R.string.status_capturing
    })

    private fun applyEvent(event: RunnerEvent) {
        val old = CaptureStateStore.state
        if (!old.running || (old.runId != null && event.runId != null && old.runId != event.runId)) return
        val finished = event.event == "run_finished"
        val stage = if (finished) "run_finished" else event.stage.takeIf { event.event == "progress" }
        val now = SystemClock.elapsedRealtime()
        tracker.event(stage, now, event.reason, event.rounds, event.pending, event.repair,
            event.discovered, event.saved, event.rejected, event.fileWork)
        val progress = tracker.current
        val reported = if (finished) old.withResultReport(event.status, event.success) else old
        val next = reported.copy(status = describe(progress), progress = progress, stopping = progress.stopping,
            runId = event.runId ?: old.runId,
            runnerPid = if (event.event == "run_started") event.pid else old.runnerPid,
            files = event.files ?: old.files,
            outputs = old.outputs.observe(event))
        val eventText = when {
            finished -> listOfNotNull(event.status ?: "未报告状态", "success=${event.success}",
                if (next.conflictingReports) getString(R.string.status_conflicting_reports) else null,
                runFinishedSummary(event.probeMode, event.attachedArt),
                stopLabel(progress.reason), event.message).joinToString(" · ")
            stage == "unpack" -> listOfNotNull(
                event.reason ?: "检查中",
                event.discovered?.let { "已发现 $it 个 DEX" },
                event.saved?.let { "已完整落盘 $it 个" },
                event.rejected?.takeIf { it > 0 }?.let { "非目标 $it 个" },
                event.pending?.takeIf { it > 0 }?.let { "待拼装 $it 项" },
            ).joinToString(" · ")
            stage == "draining" -> "开始收尾 · ${stopLabel(event.reason) ?: event.reason ?: "未知原因"}"
            stage == "capturing" -> "原始累计写入 ${next.files} 个"
            stage == "repair_work" -> event.repair?.summary ?: "修复计数不可用"
            stage == "flush_work" || stage == "partial_work" ->
                event.fileWork?.label ?: "文件处理计数不可用"
            event.event == "warning" -> event.warningText()
            else -> event.message ?: event.stage ?: event.path ?: event.kind ?: event.status ?: event.event
        }
        val elapsed = now - tracker.startedAt
        CaptureStateStore.appendLog("${elapsedStamp(elapsed)} ${eventLabel(event.event)}  $eventText".trim(), next)
        if (old.description != next.description && !refreshPending) {
            refreshPending = true
            main.postDelayed(refresh, 200)
        }
        // armed is launch readiness, NOT proof that pid-scoped probes are attached.
        if (launchPending && !stopRequested && stage == "armed" && event.launchReady == true) {
            launchPending = false
            launchTarget()
        }
    }

    private fun launchTarget() {
        val target = request ?: return
        // Every live process of the target ends before the official launch, so
        // the run always probes a process it started itself. Skipping this let a
        // warm process that was already running be probed in whatever state it
        // happened to be in, which is not reproducible between runs. `su` blocks,
        // so it runs off the main thread and the launch waits for it: a kill that
        // lands after the launch would defeat the point.
        thread(name = "target-pre-kill") {
            val killed = TargetProcess.kill(target.packageName, target.userId)
            main.post {
                // A stop request or a replaced run between the kill and here means
                // this launch is no longer wanted; starting the app anyway would
                // leave it running with no capture attached.
                if (stopRequested || request != target) return@post
                addLog(if (killed) "已结束目标原有进程，准备启动" else "未能结束目标原有进程，继续启动")
                startTargetActivity(target)
            }
        }
    }

    private fun startTargetActivity(target: CaptureRequest) {
        runCatching {
            require(target.uid > 0 && target.uid / 100000 == target.userId) { "所选用户与 UID 不一致，已取消启动" }
            val ownUser = android.os.Process.myUid() / 100000
            if (target.userId == ownUser) {
                val intent = packageManager.getLaunchIntentForPackage(target.packageName)
                    ?: error("目标没有可打开的主界面")
                startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else {
                val users = getSystemService(android.os.UserManager::class.java)
                val expectedUser = android.os.UserHandle.getUserHandleForUid(target.uid)
                val user = users.userProfiles.firstOrNull { it == expectedUser }
                    ?: error("系统没有向本应用开放用户 ${target.userId} 的启动权限")
                val launcher = getSystemService(android.content.pm.LauncherApps::class.java)
                    ?: error("系统未提供分身启动接口")
                val activity = launcher.getActivityList(target.packageName, user).firstOrNull()
                    ?: error("用户 ${target.userId} 没有可访问的目标启动入口")
                launcher.startMainActivity(activity.componentName, user, null, null)
            }
            // A successful dispatch is not evidence of launch/attachment. The
            // runner's attached event is the only positive attachment signal.
            addLog("已向用户 ${target.userId} 请求打开目标，等待采集程序确认")
        }.onFailure {
            launchError = "无法准确打开所选应用：${it.message}"
            addLog(launchError!!)
            requestStop()
        }
    }

    private fun requestStop(fromPanel: Boolean = false) {
        val state = CaptureStateStore.state
        if (!state.running || state.stopping || stopRequested) return
        stopRequested = true
        launchPending = false
        tracker.requestStop(SystemClock.elapsedRealtime())
        val pending = state.copy(stopping = true, status = getString(R.string.wait_stop), progress = tracker.current)
        val elapsed = SystemClock.elapsedRealtime() - tracker.startedAt
        val message = if (fromPanel) "悬浮面板请求停止，返回采集页" else "请求停止"
        CaptureStateStore.appendLog("${elapsedStamp(elapsed)} $message", pending)
        // Keep the overlay visible through the launch request. Only a resumed
        // capture page can hide it; startActivity may be silently declined.
        if (fromPanel) {
            runCatching { startActivity(MainActivity.captureIntent(this)) }
                .onFailure { addLog("无法直接返回，请点通知查看收尾：${it.message}") }
        }
        main.removeCallbacks(refresh)
        main.post(refresh)
        session?.let { submitStop(it, generation) }
    }

    private fun submitStop(runner: RunnerSession, token: Long) {
        thread(name = "runner-stop") {
            runCatching { runner.stop() }.onFailure { error -> main.post {
                val state = CaptureStateStore.state
                if (generation != token || !state.running || session !== runner || tracker.current.stage != "request") return@post
                stopRequested = false
                tracker.stopFailed()
                val recovered = state.copy(stopping = false, progress = tracker.current,
                    status = getString(R.string.stop_retry))
                CaptureStateStore.appendLog("停止请求未提交，可重试：${error.message}", recovered)
                main.removeCallbacks(refresh)
                main.post(refresh)
            } }
        }
    }

    private fun finish(code: Int) {
        if (!CaptureStateStore.state.running) return
        val state = CaptureStateStore.state
        val confirmed = tracker.confirmedExit()
        val result = state.resultAtExit(code, launchError != null, confirmed)
        val status = when (result) {
            "completed" -> getString(R.string.status_done)
            "partial" -> getString(R.string.status_partial)
            "no_data" -> getString(R.string.status_no_data)
            else -> launchError ?: getString(
                if (state.conflictingReports) R.string.status_conflicting_reports else R.string.status_failed
            )
        }
        val finalProgress = if (result == "completed") confirmed else tracker.current
        val terminal = state.copy(running = false, stopping = false, completion = result, status = status,
            completionSuccess = result == "completed", progress = finalProgress)
        val elapsed = SystemClock.elapsedRealtime() - tracker.startedAt
        CaptureStateStore.appendLog("${elapsedStamp(elapsed)} ${runnerExitLabel(code)} · ${terminal.details}", terminal)
        session = null
        // The target's processes end with the run. A process left alive was
        // probed by us; leaving it running would keep whatever the probes did to
        // it in the user's hands after the dump is over. This is fire-and-forget
        // on a worker: the result is already sealed, and a kill must not delay
        // the report or the return to the capture page.
        request?.let { target ->
            thread(name = "target-post-kill") {
                val killed = TargetProcess.kill(target.packageName, target.userId)
                main.post {
                    if (killed) addLog("已结束目标进程")
                }
            }
        }
        main.removeCallbacks(refresh)
        refreshPending = false
        OverlayBallService.stop(this)
        stopSilentAudio()
        stopForeground(STOP_FOREGROUND_REMOVE)
        val open = MainActivity.captureIntent(this)
        val pending = PendingIntent.getActivity(this, 0, open,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID,
            NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(status).setContentText(terminal.details.substringAfter('\n'))
                .setStyle(NotificationCompat.BigTextStyle().bigText(terminal.details))
                .setContentIntent(pending).setAutoCancel(true).setSilent(true).build())
        if (!returnRequested && !state.capturePageVisible) {
            runCatching { startActivity(open) }.onFailure { addLog("自动返回受系统限制，请点击结果通知") }
        }
        stopSelf()
    }

    override fun onDestroy() {
        main.removeCallbacks(refresh)
        if (CaptureStateStore.onPanelStop === panelStop) CaptureStateStore.onPanelStop = null
        generation++ // Ignore late callbacks, including the hand-off of a still-starting runner.
        if (CaptureStateStore.state.running) {
            stopRequested = true
            launchPending = false
            val active = session
            session = null
            val interrupted = CaptureStateStore.state.copy(running = false, stopping = false,
                status = getString(R.string.status_interrupted), progress = null,
                completion = "failed", completionSuccess = false)
            CaptureStateStore.appendLog(interrupted.status, interrupted)
            OverlayBallService.stop(this)
            thread(name = "runner-service-destroy") {
                runCatching {
                    active?.stop()
                    active?.awaitExit(1_500)
                }
            }
        }
        stopSilentAudio()
        super.onDestroy()
    }

    /** Holds a low-priority silent stream; 8 kHz mono is the cheapest profile. */
    private fun startSilentAudio() {
        if (audioRunning) return
        audioRunning = true
        val audioGeneration = generation
        thread(isDaemon = true, name = "silent-keepalive") {
            val sampleRate = 8000
            val frames = 800
            val buffer = ByteArray(frames * 2)
            val minBuffer = AudioTrack.getMinBufferSize(
                sampleRate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(buffer.size)
            val track = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build()
                )
                .setBufferSizeInBytes(minBuffer)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
            audio = track
            runCatching {
                track.setVolume(0f)
                track.play()
                while (audioRunning && generation == audioGeneration) {
                    track.write(buffer, 0, buffer.size)
                }
            }.onFailure { /* audio is a bonus, never a hard requirement */ }
            runCatching {
                track.stop()
                track.release()
            }
            if (audio === track) audio = null
        }
    }

    private fun stopSilentAudio() {
        audioRunning = false
        runCatching { audio?.stop() }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.channel_run),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.channel_run_desc)
            setShowBadge(false)
            enableVibration(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(status: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            MainActivity.captureIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, CaptureService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(status.ifBlank { getString(R.string.status_capturing) })
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(open)
            .apply {
                if (!CaptureStateStore.state.stopping) addAction(0, getString(R.string.stop), stop)
            }
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "capture"
        private const val NOTIFICATION_ID = 1
        private const val ACTION_STOP = "com.aurorix.ebpfdexdumper.STOP"
        private const val ACTION_START = "com.aurorix.ebpfdexdumper.START"

        fun start(context: Context, request: CaptureRequest) {
            val intent = Intent(context, CaptureService::class.java).setAction(ACTION_START)
                .putExtra("package", request.packageName).putExtra("label", request.label)
                .putExtra("uid", request.uid).putExtra("user", request.userId)
                .putExtra("output", request.outputDir).putExtra("mode", request.probeMode)
                .putExtra("trace", request.trace).putExtra("fix", request.autoFix)
                .putExtra("elf", request.nativeElf).putExtra("nativeBuffer", request.nativeBuffer)
                .putExtra("version", request.versionName).putExtra("clone", request.isClone)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun stop(context: Context) {
            context.startService(Intent(context, CaptureService::class.java).setAction(ACTION_STOP))
        }
    }
}
