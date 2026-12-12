package com.aurorix.ebpfdexdumper

import android.animation.ValueAnimator
import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Floating ball and panel. The interaction model follows the one the author uses
 * in an earlier app of theirs:
 *
 *  - tap the ball → expand into a panel
 *  - tap anywhere outside the panel → collapse back to the ball
 *  - long-press the ball → hide the overlay
 *  - drag ball or panel → snap to the nearest screen edge on release
 *  - idle for 3 s → slide to the edge so only a third shows, at lower opacity
 *
 * The panel reports what the run is doing (stage, file count) and offers stop,
 * because once the app is backgrounded this is the only place the state stays
 * visible.
 */
class OverlayBallService : Service() {

    private lateinit var windowManager: WindowManager
    private val ui = Handler(Looper.getMainLooper())

    private var root: FrameLayout? = null
    private var ball: LinearLayout? = null
    private var panel: LinearLayout? = null
    private var ballText: TextView? = null
    private var tvTitle: TextView? = null
    private var tvProgress: TextView? = null
    private var tvSub: TextView? = null
    private var barTrack: LinearLayout? = null
    private var barFill: View? = null

    private var lp: WindowManager.LayoutParams? = null

    private var expanded = false
    private var collapsedAway = false

    private var screenW = 0
    private var screenH = 0
    private var ballSize = 0
    private var panelW = 0

    // Last state pushed by the activity; kept so a recreated overlay can redraw.
    private var statusValue = ""
    private var countValue = ""
    private var progressPercent = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val dm = resources.displayMetrics
        screenW = dm.widthPixels
        screenH = dm.heightPixels
        ballSize = Ui.dp(this, 52f)
        panelW = Ui.dp(this, 240f)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SHOW -> show()
            ACTION_UPDATE -> {
                statusValue = intent.getStringExtra(EXTRA_STATUS).orEmpty()
                countValue = intent.getStringExtra(EXTRA_COUNT).orEmpty()
                progressPercent = intent.getIntExtra(EXTRA_PERCENT, 0)
                applyState()
            }
            ACTION_HIDE -> hide()
        }
        return START_STICKY
    }

    private val autoHide = Runnable {
        if (root == null || expanded) return@Runnable
        collapseAway()
    }

    // ---- ball / panel construction -----------------------------------------

    private fun show() {
        if (root != null) return
        val frame = FrameLayout(this)
        buildBall()
        buildPanel()
        ball?.let { frame.addView(it, FrameLayout.LayoutParams(ballSize, ballSize)) }
        panel?.let { frame.addView(it, FrameLayout.LayoutParams(panelW, ViewGroup.LayoutParams.WRAP_CONTENT)) }
        panel?.visibility = View.GONE
        ball?.visibility = View.VISIBLE

        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
        val layout = WindowManager.LayoutParams(
            ballSize,
            ballSize,
            type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = screenW - ballSize - Ui.dp(this@OverlayBallService, 6f)
            y = screenH / 3
        }
        lp = layout

        // A tap on the empty area outside the panel collapses it; this is the
        // window that receives that tap when the panel occupies a few pixels.
        frame.setOnClickListener { if (expanded) collapse() }

        root = frame
        runCatching { windowManager.addView(frame, layout) }
        applyState()
        scheduleHide()
    }

    private fun buildBall() {
        val context = this
        ballText = Ui.text(context, "…", 13f, 0xFFFFFFFF.toInt(), true).apply {
            gravity = Gravity.CENTER
        }
        ball = Ui.col(context).apply {
            gravity = Gravity.CENTER
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFFFFD8C1.toInt(), 0xFFA44B12.toInt()),
            ).apply {
                shape = GradientDrawable.OVAL
                setStroke(Ui.dp(context, 2f), 0x66FFFFFF)
            }
            elevation = Ui.dp(context, 8f).toFloat()
            isClickable = true
            addView(ballText)
            setOnTouchListener(DragTouch(onPanel = false))
        }
    }

    private fun buildPanel() {
        val context = this
        tvTitle = Ui.text(context, "准备中", 13f, Ui.INK, true).apply { isSingleLine = true }
        tvProgress = Ui.text(context, "0 个文件", 20f, Ui.ACCENT, true)
        tvSub = Ui.text(context, "—", 11f, Ui.MUTED, false).apply { isSingleLine = true }
        barFill = View(context).apply { setBackgroundColor(Ui.ACCENT) }
        barTrack = Ui.col(context).apply {
            setBackgroundColor(0xFFF3E4D8.toInt())
            addView(barFill, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT))
        }
        val stop = Ui.text(context, getString(R.string.stop), 13f, 0xFFFFFFFF.toInt(), true).apply {
            gravity = Gravity.CENTER
            setPadding(0, Ui.dp(context, 9f), 0, Ui.dp(context, 9f))
            background = Ui.round(Ui.ACCENT, 16f, context)
            setOnClickListener {
                CaptureService.stop(this@OverlayBallService)
                hide()
            }
        }

        panel = Ui.col(context).apply {
            val pad = Ui.dp(context, 14f)
            setPadding(pad, pad, pad, pad)
            background = Ui.roundStroke(Ui.SHEET, 18f, Ui.LINE, 1f, context)
            elevation = Ui.dp(context, 10f).toFloat()
            addView(tvTitle)
            addView(tvProgress, Ui.lp(-2, -2).apply { topMargin = Ui.dp(context, 6f) })
            addView(barTrack, Ui.lp(-1, Ui.dp(context, 5f)).apply { topMargin = Ui.dp(context, 8f) })
            addView(tvSub, Ui.lp(-2, -2).apply { topMargin = Ui.dp(context, 8f) })
            addView(stop, LinearLayout.LayoutParams(-1, -2).apply { topMargin = Ui.dp(context, 10f) })
            setOnClickListener { /* taps inside the panel must not collapse it */ }
            setOnTouchListener(DragTouch(onPanel = true))
        }
    }

    // ---- touch --------------------------------------------------------------

    private inner class DragTouch(private val onPanel: Boolean) : View.OnTouchListener {
        private var downRawX = 0f
        private var downRawY = 0f
        private var startX = 0
        private var startY = 0
        private var moved = false
        private var longFired = false
        private val longPress = Runnable {
            longFired = true
            hide()
        }

        override fun onTouch(view: View, event: MotionEvent): Boolean {
            val layout = lp ?: return false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downRawX = event.rawX
                    downRawY = event.rawY
                    startX = layout.x
                    startY = layout.y
                    moved = false
                    longFired = false
                    if (!onPanel) ui.postDelayed(longPress, 500)
                    ui.removeCallbacks(autoHide)
                    root?.alpha = 1f
                    return true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = event.rawX - downRawX
                    val dy = event.rawY - downRawY
                    if (kotlin.math.abs(dx) > 8 || kotlin.math.abs(dy) > 8) {
                        moved = true
                        ui.removeCallbacks(longPress)
                    }
                    if (moved) {
                        layout.x = (startX + dx).toInt()
                        layout.y = (startY + dy).toInt()
                        clampInto(layout.x, layout.y)
                        safeUpdate()
                    }
                    return true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    ui.removeCallbacks(longPress)
                    if (longFired) return true
                    if (moved) {
                        snapToEdge()
                    } else if (!onPanel) {
                        expand()
                    }
                    scheduleHide()
                    return true
                }
            }
            return false
        }
    }

    private fun clampInto(x: Int, y: Int) {
        val layout = lp ?: return
        val width = if (expanded) panelW else ballSize
        layout.x = maxOf(-width / 2, minOf(x, screenW - width / 2))
        layout.y = maxOf(0, minOf(layout.y, screenH - Ui.dp(this, 80f)))
    }

    private fun safeUpdate() {
        val frame = root ?: return
        val layout = lp ?: return
        runCatching { windowManager.updateViewLayout(frame, layout) }
    }

    /** Snaps to the nearer edge on release. */
    private fun snapToEdge() {
        val layout = lp ?: return
        val width = if (expanded) panelW else ballSize
        val centerX = layout.x + width / 2
        val target = if (centerX < screenW / 2) 0 else screenW - width
        animateX(layout.x, target)
        collapsedAway = false
        root?.alpha = 1f
    }

    private fun animateX(from: Int, to: Int) {
        val layout = lp ?: return
        ValueAnimator.ofInt(from, to).apply {
            duration = 220
            interpolator = DecelerateInterpolator()
            addUpdateListener {
                layout.x = it.animatedValue as Int
                safeUpdate()
            }
            start()
        }
    }

    // ---- expand / collapse / hide -------------------------------------------

    private fun expand() {
        if (expanded) return
        val frame = root ?: return
        val layout = lp ?: return
        val panelView = panel ?: return
        val ballView = ball ?: return
        expanded = true
        collapsedAway = false
        frame.alpha = 1f
        ballView.visibility = View.GONE
        panelView.visibility = View.VISIBLE

        val leftSide = layout.x + ballSize / 2 < screenW / 2
        // The window grows to the whole screen so a tap outside the panel reaches
        // it; the panel is then positioned inside with margins.
        layout.width = screenW
        layout.height = screenH
        layout.x = 0
        layout.y = 0

        val panelParams = panelView.layoutParams as FrameLayout.LayoutParams
        panelParams.width = panelW
        panelParams.gravity = Gravity.TOP or if (leftSide) Gravity.START else Gravity.END
        panelParams.leftMargin = Ui.dp(this, 12f)
        panelParams.rightMargin = Ui.dp(this, 12f)
        panelParams.topMargin = maxOf(
            Ui.dp(this, 60f),
            minOf(screenH / 3, Ui.dp(this, 120f)),
        )
        panelView.layoutParams = panelParams
        safeUpdate()
    }

    private fun collapse() {
        if (!expanded) return
        val layout = lp ?: return
        val panelView = panel ?: return
        val ballView = ball ?: return
        expanded = false
        collapsedAway = false
        ui.removeCallbacks(autoHide)
        panelView.visibility = View.GONE
        ballView.visibility = View.VISIBLE
        root?.alpha = 1f

        val leftSide = layout.x + panelW / 2 < screenW / 2
        layout.width = ballSize
        layout.height = ballSize
        layout.x = if (leftSide) Ui.dp(this, 6f) else screenW - ballSize - Ui.dp(this, 6f)
        layout.y = maxOf(Ui.dp(this, 40f), minOf(layout.y, screenH - ballSize - Ui.dp(this, 40f)))
        safeUpdate()
        scheduleHide()
    }

    /** Slides to the edge so only a third of the ball shows, at lower opacity. */
    private fun collapseAway() {
        val layout = lp ?: return
        if (root == null || expanded) return
        collapsedAway = true
        val leftSide = layout.x + ballSize / 2 < screenW / 2
        val target = if (leftSide) -ballSize + ballSize / PEEK_DIV else screenW - ballSize / PEEK_DIV
        animateX(layout.x, target)
        ValueAnimator.ofFloat(1f, HIDDEN_ALPHA).apply {
            duration = 220
            addUpdateListener { root?.alpha = it.animatedValue as Float }
            start()
        }
    }

    private fun scheduleHide() {
        ui.removeCallbacks(autoHide)
        if (!expanded) ui.postDelayed(autoHide, HIDE_DELAY.toLong())
    }

    // ---- state --------------------------------------------------------------

    private fun applyState() {
        if (root == null) return
        tvTitle?.text = statusValue.ifBlank { getString(R.string.running) }
        tvProgress?.text = countValue.ifBlank { "—" }
        tvSub?.text = if (progressPercent > 0) "$progressPercent%" else getString(R.string.running)
        ballText?.text = if (progressPercent > 0) "$progressPercent%" else "…"
        barTrack?.let { track ->
            val trackW = maxOf(1, panelW - Ui.dp(this, 28f))
            val fillW = maxOf(2, trackW * progressPercent.coerceIn(0, 100) / 100)
            barFill?.layoutParams = LinearLayout.LayoutParams(fillW, ViewGroup.LayoutParams.MATCH_PARENT)
            track.invalidate()
        }
    }

    private fun hide() {
        ui.removeCallbacks(autoHide)
        root?.let { runCatching { windowManager.removeView(it) } }
        root = null
        ball = null
        panel = null
        stopSelf()
    }

    override fun onDestroy() {
        ui.removeCallbacksAndMessages(null)
        root?.let { runCatching { windowManager.removeView(it) } }
        root = null
        super.onDestroy()
    }

    companion object {
        private const val HIDE_DELAY = 3000
        private const val HIDDEN_ALPHA = 0.35f
        private const val PEEK_DIV = 3

        private const val ACTION_SHOW = "com.aurorix.ebpfdexdumper.OVERLAY_SHOW"
        private const val ACTION_UPDATE = "com.aurorix.ebpfdexdumper.OVERLAY_UPDATE"
        private const val ACTION_HIDE = "com.aurorix.ebpfdexdumper.OVERLAY_HIDE"
        private const val EXTRA_STATUS = "status"
        private const val EXTRA_COUNT = "count"
        private const val EXTRA_PERCENT = "percent"

        fun start(context: Context) {
            if (!android.provider.Settings.canDrawOverlays(context)) return
            val intent = Intent(context, OverlayBallService::class.java).setAction(ACTION_SHOW)
            runCatching { context.startService(intent) }
        }

        fun update(context: Context, status: String, count: String, percent: Int) {
            if (!android.provider.Settings.canDrawOverlays(context)) return
            val intent = Intent(context, OverlayBallService::class.java)
                .setAction(ACTION_UPDATE)
                .putExtra(EXTRA_STATUS, status)
                .putExtra(EXTRA_COUNT, count)
                .putExtra(EXTRA_PERCENT, percent)
            runCatching { context.startService(intent) }
        }

        fun stop(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, OverlayBallService::class.java).setAction(ACTION_HIDE)
                )
            }
        }
    }
}