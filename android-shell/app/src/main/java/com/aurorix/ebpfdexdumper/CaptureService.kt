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
    private val stopReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) { requestStop() }
    }
    private var refreshPending = false
    private val refresh = Runnable {
        refreshPending = false
        val state = CaptureStateStore.state
        if (state.running) {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, buildNotification(state.status))
            OverlayBallService.update(this, state.status, "${state.files} 个文件", -1)
        }
    }

    override fun onCreate() {
        super.onCreate()
        val filter = android.content.IntentFilter(OverlayBallService.ACTION_REQUEST_STOP)
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(stopReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(stopReceiver, filter)
        }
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
            intent.getStringExtra("version"), intent.getBooleanExtra("clone", false))
        val config = request!!
        generation += 1
        val token = generation
        stopRequested = false
        launchError = null
        launchPending = true
        createChannel()
        startForeground(NOTIFICATION_ID, buildNotification(getString(R.string.status_starting)))
        startSilentAudio()
        OverlayBallService.start(this)
        CaptureStateStore.publish(CaptureState(running = true, request = config, status = getString(R.string.status_starting)))
        thread(name = "runner-start") {
            runCatching {
                require(config.uid > 0 && config.uid / 100000 == config.userId) { "所选用户与 UID 不一致，已取消采集" }
                val binary = RunnerSession.materialize(applicationContext)
                val events = java.io.File(filesDir, "runner/events-${java.util.UUID.randomUUID()}.bin")
                val runner = RunnerSession(applicationContext, binary, events)
                // Only this worker starts/stops the runner; main owns UI state.
                session = runner
                runner.start(config.packageName, config.uid, config.outputDir, config.probeMode,
                    config.trace, config.autoFix, config.nativeElf, listener = object : RunnerListener {
                        override fun onEvent(event: RunnerEvent) { main.post { if (generation == token) applyEvent(event) } }
                        override fun onDiagnostic(line: String) { main.post { if (generation == token) addLog(line) } }
                        override fun onExit(code: Int) { main.post { if (generation == token) finish(code) } }
                    })
                if (stopRequested) runner.stop()
            }.onFailure { error -> main.post {
                if (generation == token) { addLog(error.message ?: "采集程序启动失败"); finish(-1) }
            } }
        }
        return START_NOT_STICKY
    }

    private fun addLog(line: String) {
        val state = CaptureStateStore.state
        CaptureStateStore.publish(state.copy(logs = (state.logs + line).takeLast(200)))
    }

    private fun applyEvent(event: RunnerEvent) {
        val old = CaptureStateStore.state
        if (old.runId != null && event.runId != null && old.runId != event.runId) return
        val status = when {
            event.event == "run_finished" -> when (event.status) {
                "completed" -> getString(R.string.status_done)
                "partial" -> getString(R.string.status_partial)
                "no_data" -> getString(R.string.status_no_data)
                else -> getString(R.string.status_failed)
            }
            event.stage == "armed" && event.launchReady == true -> getString(R.string.stage_launch_ready)
            event.stage == "attached" -> getString(R.string.stage_attached)
            event.stage == "draining" -> getString(R.string.stage_draining)
            event.stage == "flush" -> getString(R.string.stage_flush)
            event.stage == "repair" -> getString(R.string.stage_repair)
            event.stage == "report" -> getString(R.string.stage_report)
            else -> event.message ?: old.status
        }
        CaptureStateStore.publish(old.copy(status = status,
            runId = event.runId ?: old.runId,
            runnerPid = if (event.event == "run_started") event.pid else old.runnerPid,
            files = event.files ?: if (event.event == "artifact") old.files + 1 else old.files,
            completion = if (event.event == "run_finished") event.status ?: "failed" else old.completion,
            completionSuccess = if (event.event == "run_finished") event.success else old.completionSuccess))
        val eventText = if (event.event == "run_finished") {
            runFinishedSummary(event.probeMode, event.attachedArt)
                ?: event.message ?: event.stage ?: event.path ?: ""
        } else {
            event.message ?: event.stage ?: event.path ?: ""
        }
        addLog("${eventLabel(event.event)}  $eventText".trim())
        if (!refreshPending) {
            refreshPending = true
            main.postDelayed(refresh, 200)
        }
        // armed is launch readiness, NOT proof that pid-scoped probes are attached.
        if (launchPending && !stopRequested && event.stage == "armed" && event.launchReady == true) {
            launchPending = false
            launchTarget()
        }
    }

    private fun launchTarget() {
        val target = request ?: return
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

    private fun requestStop() {
        if (!CaptureStateStore.state.running || stopRequested) return
        stopRequested = true
        launchPending = false
        CaptureStateStore.publish(CaptureStateStore.state.copy(stopping = true, status = getString(R.string.status_stopping)))
        main.removeCallbacks(refresh)
        main.post(refresh)
        thread(name = "runner-stop") {
            runCatching { session?.stop() }.onFailure { error -> main.post {
                stopRequested = false
                CaptureStateStore.publish(CaptureStateStore.state.copy(stopping = false))
                addLog("停止请求未提交：${error.message}")
            } }
        }
    }

    private fun finish(code: Int) {
        if (!CaptureStateStore.state.running) return
        val state = CaptureStateStore.state
        val statusFromRunner = state.completion
        val result = when {
            launchError != null -> "failed"
            statusFromRunner == "partial" || statusFromRunner == "no_data" -> statusFromRunner
            statusFromRunner == "completed" && state.completionSuccess == true && code == 0 && state.runnerPid != null -> "completed"
            else -> "failed"
        }
        val status = when (result) {
            "completed" -> getString(R.string.status_done)
            "partial" -> getString(R.string.status_partial)
            "no_data" -> getString(R.string.status_no_data)
            else -> launchError ?: getString(R.string.status_failed)
        }
        CaptureStateStore.publish(state.copy(running = false, stopping = false, completion = result, status = status,
            logs = (state.logs + "进程退出，代码 $code").takeLast(200)))
        session = null
        main.removeCallbacks(refresh)
        refreshPending = false
        OverlayBallService.stop(this)
        stopSilentAudio()
        stopForeground(STOP_FOREGROUND_REMOVE)
        // Requested product behaviour: return after the runner and event stream
        // have both ended. Platform background-launch restrictions still apply.
        val open = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
        val pending = PendingIntent.getActivity(this, 0, open,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID,
            NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(getString(R.string.notification_title)).setContentText(status)
                .setContentIntent(pending).setAutoCancel(true).setSilent(true).build())
        runCatching { startActivity(open) }.onFailure { addLog("自动返回受系统限制，请点击结果通知") }
        stopSelf()
    }

    override fun onDestroy() {
        main.removeCallbacks(refresh)
        unregisterReceiver(stopReceiver)
        if (CaptureStateStore.state.running) {
            stopRequested = true
            val active = session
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
            Intent(this, MainActivity::class.java),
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
            .addAction(0, getString(R.string.stop), stop)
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
                .putExtra("trace", request.trace).putExtra("fix", request.autoFix).putExtra("elf", request.nativeElf)
                .putExtra("version", request.versionName).putExtra("clone", request.isClone)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun stop(context: Context) {
            context.startService(Intent(context, CaptureService::class.java).setAction(ACTION_STOP))
        }
    }
}
