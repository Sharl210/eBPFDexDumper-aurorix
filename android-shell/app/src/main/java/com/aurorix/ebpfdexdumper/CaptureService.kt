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
import android.media.AudioManager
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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        createChannel()
        startForeground(NOTIFICATION_ID, buildNotification(intent?.getStringExtra(EXTRA_STATUS).orEmpty()))
        startSilentAudio()
        return START_STICKY
    }

    override fun onDestroy() {
        stopSilentAudio()
        super.onDestroy()
    }

    /** Holds a low-priority silent stream; 8 kHz mono is the cheapest profile. */
    private fun startSilentAudio() {
        if (audioRunning) return
        audioRunning = true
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
                while (audioRunning) {
                    track.write(buffer, 0, buffer.size)
                }
            }.onFailure { /* audio is a bonus, never a hard requirement */ }
            runCatching {
                track.stop()
                track.release()
            }
            audio = null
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
        private const val EXTRA_STATUS = "status"

        fun start(context: Context, status: String) {
            val intent = Intent(context, CaptureService::class.java)
                .putExtra(EXTRA_STATUS, status)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }

        fun stop(context: Context) {
            runCatching { context.stopService(Intent(context, CaptureService::class.java)) }
        }
    }
}