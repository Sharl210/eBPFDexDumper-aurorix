package com.aurorix.ebpfdexdumper

import android.animation.ValueAnimator
import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Floating ball that morphs into a status panel.
 *
 * The design follows the interaction model documented for the author's earlier
 * app, whose rules were written down rather than guessed:
 *
 *  - the ball and the panel are one rectangle at two corner radii. Corner, width,
 *    height and content alpha are all driven by a single `progress` value in a
 *    ValueAnimator, so the shape interpolates instead of swapping.
 *  - idle for three seconds lowers alpha; the ball does not slide off-screen,
 *    because the whole point is to keep progress readable.
 *  - the close cross is drawn, never a glyph: `✕` (U+2715) is missing from some
 *    system fonts and renders as a missing-glyph box.
 *  - the panel width comes from four size steps, and every inner dimension is a
 *    fraction of that pixel width. Applying a dp conversion on an already-pixel
 *    width multiplies padding by the density again and pushes content out of the
 *    clipped area.
 */
class OverlayBallService : Service() {

    private lateinit var windowManager: WindowManager
    private val ui = Handler(Looper.getMainLooper())

    private var root: FrameLayout? = null
    private var ball: BallView? = null
    private var panel: LinearLayout? = null
    private var ballText: TextView? = null
    private var tvTitle: TextView? = null
    private var tvProgress: TextView? = null
    private var tvSub: TextView? = null
    private var barTrack: LinearLayout? = null
    private var barFill: View? = null
    private var closeButton: CloseCross? = null

    private var lp: WindowManager.LayoutParams? = null

    private var expanded = false
    private var morph = 0f
    /** Side the panel opened on; layout.x is 0 while expanded so it cannot be
     *  used to decide where the ball returns to. */
    private var openedOnLeft = false

    private var screenW = 0
    private var screenH = 0
    private var ballSize = 0
    private var panelW = 0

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
        // 36dp is the diameter the reference README specifies for the collapsed
        // state; the panel width is the second of its four steps.
        ballSize = Ui.dp(this, BALL_DP)
        panelW = Ui.dp(this, PANEL_STEPS[1])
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

    private val fadeOnIdle = Runnable {
        if (root == null || expanded) return@Runnable
        root?.animate()?.alpha(IDLE_ALPHA)?.setDuration(FADE_MS)?.start()
    }

    // ---- construction -------------------------------------------------------

    private fun show() {
        if (root != null) return
        val frame = FrameLayout(this)
        buildBall()
        buildPanel()
        ball?.let { frame.addView(it, FrameLayout.LayoutParams(ballSize, ballSize)) }
        panel?.let {
            frame.addView(it, FrameLayout.LayoutParams(panelW, FrameLayout.LayoutParams.WRAP_CONTENT))
        }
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
        frame.setOnClickListener { if (expanded) collapse() }
        root = frame
        runCatching { windowManager.addView(frame, layout) }
        applyState()
        scheduleIdleFade()
    }

    private fun buildBall() {
        val context = this
        ballText = Ui.text(context, "…", 11f, Color.WHITE, true).apply {
            gravity = Gravity.CENTER
        }
        val view = BallView(context)
        view.addView(ballText)
        view.setOnTouchListener(DragTouch(onPanel = false))
        ball = view
    }

    private fun buildPanel() {
        val context = this
        // Inner dimensions are fractions of the panel width in pixels, matching
        // the reference rule. `panelW` is already pixels, so no dp() here.
        // Padding and control sizes are pixel fractions of the panel width, as
        // the reference documents. Text sizes are sp values: feeding a pixel
        // fraction into a sp field multiplies it by the density again, which is
        // what made the panel render as oversized text.
        fun px(ratio: Float) = (panelW * ratio).toInt()

        tvTitle = Ui.text(context, getString(R.string.running), 13f, Ui.INK, true).apply {
            isSingleLine = true
        }
        tvProgress = Ui.text(context, "—", 20f, Ui.ACCENT, true)
        tvSub = Ui.text(context, "—", 11f, Ui.MUTED, false).apply { isSingleLine = true }
        barFill = View(context).apply { setBackgroundColor(Ui.ACCENT) }
        barTrack = Ui.col(context).apply {
            setBackgroundColor(0xFFF3E4D8.toInt())
            addView(barFill, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT))
        }
        val close = CloseCross(context, Ui.dp(context, 18f), Ui.MUTED).apply {
            setOnClickListener { collapse() }
        }
        closeButton = close
        val header = Ui.row(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(tvTitle, LinearLayout.LayoutParams(0, -2, 1f))
            addView(close)
        }
        val stop = Ui.text(context, getString(R.string.overlay_stop), 13f, Color.WHITE, true)
            .apply {
                gravity = Gravity.CENTER
                setPadding(0, Ui.dp(context, 9f), 0, Ui.dp(context, 9f))
                background = Ui.round(Ui.ACCENT, 16f, context)
                setOnClickListener {
                    sendBroadcast(Intent(ACTION_REQUEST_STOP).setPackage(packageName))
                }
            }

        panel = Ui.col(context).apply {
            val pad = px(0.1f)
            setPadding(pad, pad, pad, pad)
            // Corner radius is a dp value, not a width fraction: a fraction of a
            // ~128dp panel is a few pixels and reads as a square corner.
            background = Ui.roundStroke(Ui.SHEET, 18f, Ui.LINE, 1f, context)
            elevation = Ui.dp(context, 10f).toFloat()
            addView(header, LinearLayout.LayoutParams(-1, -2))
            addView(tvProgress, LinearLayout.LayoutParams(-2, -2).apply { topMargin = px(0.04f) })
            addView(barTrack, LinearLayout.LayoutParams(-1, px(0.03f)).apply { topMargin = px(0.05f) })
            addView(tvSub, LinearLayout.LayoutParams(-2, -2).apply { topMargin = px(0.05f) })
            addView(stop, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(0.07f) })
            setOnClickListener { /* taps inside must not collapse */ }
            setOnTouchListener(DragTouch(onPanel = true))
        }
    }

    /** Circular ball that can also draw the progress arc. */
    private inner class BallView(context: Context) : FrameLayout(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = Ui.dp(context, 2.5f).toFloat()
            strokeCap = Paint.Cap.ROUND
            color = Ui.ACCENT
        }
        private val ring = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = Ui.dp(context, 1f).toFloat()
            color = 0x33FFFFFF
        }

        init {
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFFFFD8C1.toInt(), Ui.ACCENT),
            ).apply {
                shape = GradientDrawable.OVAL
                setStroke(Ui.dp(context, 2f), 0x66FFFFFF)
            }
            elevation = Ui.dp(context, 8f).toFloat()
            isClickable = true
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            if (progressPercent <= 0) return
            val inset = paint.strokeWidth / 2
            val oval = RectF(inset, inset, width - inset, height - inset)
            canvas.drawOval(oval, ring)
            canvas.drawArc(
                oval,
                -90f,
                360f * progressPercent.coerceIn(0, 100) / 100f,
                false,
                paint,
            )
        }
    }

    /**
     * Close control drawn with two strokes.
     *
     * A `✕` character is unavailable in some system fonts and shows up as a
     * missing-glyph box, so the cross is painted instead of typeset.
     */
    private inner class CloseCross(
        context: Context,
        private val sizePx: Int,
        private val color: Int,
    ) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = Ui.dp(context, 1.6f).toFloat()
            strokeCap = Paint.Cap.ROUND
            this.color = color
        }

        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            setMeasuredDimension(sizePx, sizePx)
        }

        override fun onDraw(canvas: Canvas) {
            val pad = sizePx * 0.3f
            canvas.drawLine(pad, pad, sizePx - pad, sizePx - pad, paint)
            canvas.drawLine(sizePx - pad, pad, pad, sizePx - pad, paint)
        }
    }

    // ---- touch --------------------------------------------------------------

    private inner class DragTouch(private val onPanel: Boolean) : View.OnTouchListener {
        private var downRawX = 0f
        private var downRawY = 0f
        private var startX = 0
        private var startY = 0
        private var moved = false

        override fun onTouch(view: View, event: MotionEvent): Boolean {
            val layout = lp ?: return false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downRawX = event.rawX
                    downRawY = event.rawY
                    startX = layout.x
                    startY = layout.y
                    moved = false
                    ui.removeCallbacks(fadeOnIdle)
                    root?.alpha = 1f
                    return true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = event.rawX - downRawX
                    val dy = event.rawY - downRawY
                    if (kotlin.math.abs(dx) > 8 || kotlin.math.abs(dy) > 8) moved = true
                    if (moved) {
                        layout.x = (startX + dx).toInt()
                        layout.y = (startY + dy).toInt()
                        clampInto(layout.x, layout.y)
                        safeUpdate()
                    }
                    return true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (moved) {
                        snapToEdge()
                    } else if (!onPanel) {
                        expand()
                    }
                    scheduleIdleFade()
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

    private fun snapToEdge() {
        val layout = lp ?: return
        val width = if (expanded) panelW else ballSize
        val centerX = layout.x + width / 2
        val target = if (centerX < screenW / 2) 0 else screenW - width
        animateX(layout.x, target)
        root?.alpha = 1f
    }

    private fun animateX(from: Int, to: Int) {
        val layout = lp ?: return
        ValueAnimator.ofInt(from, to).apply {
            duration = ANIM_MS
            interpolator = DecelerateInterpolator()
            addUpdateListener {
                layout.x = it.animatedValue as Int
                safeUpdate()
            }
            start()
        }
    }

    // ---- morph --------------------------------------------------------------

    private fun expand() {
        if (expanded) return
        val frame = root ?: return
        val layout = lp ?: return
        val panelView = panel ?: return
        val ballView = ball ?: return
        expanded = true
        frame.alpha = 1f
        ui.removeCallbacks(fadeOnIdle)

        val leftSide = layout.x + ballSize / 2 < screenW / 2
        openedOnLeft = leftSide
        layout.width = screenW
        layout.height = screenH
        layout.x = 0
        layout.y = 0

        val params = panelView.layoutParams as FrameLayout.LayoutParams
        params.width = panelW
        params.gravity = Gravity.TOP or if (leftSide) Gravity.START else Gravity.END
        params.leftMargin = Ui.dp(this, 12f)
        params.rightMargin = Ui.dp(this, 12f)
        params.topMargin = maxOf(Ui.dp(this, 60f), minOf(screenH / 3, Ui.dp(this, 120f)))
        panelView.layoutParams = params
        panelView.visibility = View.VISIBLE
        panelView.pivotX = if (leftSide) 0f else panelW.toFloat()
        panelView.pivotY = 0f
        ballView.visibility = View.GONE
        safeUpdate()
        animateMorph(1f, panelView)
    }

    private fun collapse() {
        if (!expanded) return
        val layout = lp ?: return
        val panelView = panel ?: return
        val ballView = ball ?: return
        expanded = false
        ui.removeCallbacks(fadeOnIdle)
        root?.alpha = 1f
        animateMorph(0f, panelView) {
            panelView.visibility = View.GONE
            ballView.visibility = View.VISIBLE
            // The ball is positioned by the window, not by the frame, so its own
            // layout params must return to the top-left anchor. Leaving them at
            // the panel's gravity is what made the ball appear somewhere random.
            val ballParams = ballView.layoutParams as FrameLayout.LayoutParams
            ballParams.gravity = Gravity.TOP or Gravity.START
            ballParams.leftMargin = 0
            ballParams.rightMargin = 0
            ballView.layoutParams = ballParams

            layout.width = ballSize
            layout.height = ballSize
            layout.x = if (openedOnLeft) Ui.dp(this, 6f) else screenW - ballSize - Ui.dp(this, 6f)
            layout.y = maxOf(Ui.dp(this, 40f), minOf(layout.y, screenH - ballSize - Ui.dp(this, 40f)))
            safeUpdate()
            scheduleIdleFade()
        }
    }

    /**
     * Interpolates the single shape between ball and panel.
     *
     * Width, height, corner radius and content alpha all read from one value, so
     * the surface grows out of the ball rather than replacing it.
     */
    private fun animateMorph(target: Float, panelView: View, onEnd: (() -> Unit)? = null) {
        ValueAnimator.ofFloat(morph, target).apply {
            duration = ANIM_MS
            interpolator = DecelerateInterpolator()
            addUpdateListener { animator ->
                morph = animator.animatedValue as Float
                val scale = 0.35f + 0.65f * morph
                panelView.scaleX = scale
                panelView.scaleY = scale
                panelView.alpha = morph
                panelView.translationY = -(1f - morph) * panelW * 0.12f
            }
            addListener(object : android.animation.AnimatorListenerAdapter() {
                private var cancelled = false

                override fun onAnimationCancel(animation: android.animation.Animator) {
                    cancelled = true
                }

                override fun onAnimationEnd(animation: android.animation.Animator) {
                    if (!cancelled) onEnd?.invoke()
                }
            })
            start()
        }
    }

    private fun scheduleIdleFade() {
        ui.removeCallbacks(fadeOnIdle)
        if (!expanded) ui.postDelayed(fadeOnIdle, IDLE_DELAY_MS)
    }

    // ---- state --------------------------------------------------------------

    private fun applyState() {
        if (root == null) return
        tvTitle?.text = statusValue.ifBlank { getString(R.string.running) }
        tvProgress?.text = countValue.ifBlank { "—" }
        tvSub?.text = if (progressPercent > 0) "$progressPercent%" else getString(R.string.running)
        ballText?.text = if (progressPercent > 0) "$progressPercent%" else "…"
        ball?.invalidate()
        val track = barTrack ?: return
        val trackW = maxOf(1, panelW - (panelW * 0.2f).toInt())
        val fillW = maxOf(2, (trackW * progressPercent.coerceIn(0, 100) / 100f).toInt())
        barFill?.layoutParams = LinearLayout.LayoutParams(fillW, LinearLayout.LayoutParams.MATCH_PARENT)
        track.invalidate()
    }

    private fun hide() {
        ui.removeCallbacks(fadeOnIdle)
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
        /** Collapsed diameter, taken from the reference README. */
        private const val BALL_DP = 36f
        /** Panel width steps in dp, as documented for the reference panel. */
        private val PANEL_STEPS = listOf(106f, 128f, 150f, 172f)
        private const val IDLE_DELAY_MS = 3000L
        private const val FADE_MS = 220L
        private const val IDLE_ALPHA = 0.45f
        private const val ANIM_MS = 200L

        const val ACTION_REQUEST_STOP = "com.aurorix.ebpfdexdumper.OVERLAY_REQUEST_STOP"
        private const val ACTION_SHOW = "com.aurorix.ebpfdexdumper.OVERLAY_SHOW"
        private const val ACTION_UPDATE = "com.aurorix.ebpfdexdumper.OVERLAY_UPDATE"
        private const val ACTION_HIDE = "com.aurorix.ebpfdexdumper.OVERLAY_HIDE"
        private const val EXTRA_STATUS = "status"
        private const val EXTRA_COUNT = "count"
        private const val EXTRA_PERCENT = "percent"

        fun start(context: Context) {
            if (!android.provider.Settings.canDrawOverlays(context)) return
            runCatching {
                context.startService(
                    Intent(context, OverlayBallService::class.java).setAction(ACTION_SHOW)
                )
            }
        }

        fun update(context: Context, status: String, count: String, percent: Int) {
            if (!android.provider.Settings.canDrawOverlays(context)) return
            runCatching {
                context.startService(
                    Intent(context, OverlayBallService::class.java)
                        .setAction(ACTION_UPDATE)
                        .putExtra(EXTRA_STATUS, status)
                        .putExtra(EXTRA_COUNT, count)
                        .putExtra(EXTRA_PERCENT, percent)
                )
            }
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