package com.aurorix.ebpfdexdumper

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ValueAnimator
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.IBinder
import android.text.TextUtils
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.abs
import kotlin.math.roundToInt

/** 单个窗口、单个背景在球与面板之间形变；位置始终由独立球锚点决定。 */
class OverlayBallService : Service() {
    private lateinit var wm: WindowManager
    private var root: FrameLayout? = null
    private var card: FrameLayout? = null
    private var background: GradientDrawable? = null
    private var ballLayer: FrameLayout? = null
    private var panelLayer: LinearLayout? = null
    private var ballText: TextView? = null
    private var titleText: TextView? = null
    private var countText: TextView? = null
    private var detailText: TextView? = null
    private var track: FrameLayout? = null
    private var fill: View? = null
    private var params: WindowManager.LayoutParams? = null
    private var animator: ValueAnimator? = null
    private var animationGeneration = 0
    private var expanded = false
    private var progress = 0f
    private var screenW = 0
    private var screenH = 0
    private var panelW = 0
    private var panelH = 0
    private var ballSize = 0
    private var cornerPanel = 0f
    private var ballX = 0
    private var ballY = 0
    private var anchorOnLeft = false
    private var dragging = false
    private var stopText: TextView? = null
    private var elapsed: android.widget.Chronometer? = null
    private var rendered: CaptureState? = null
    private val observer: (CaptureState) -> Unit = { state ->
        val old = rendered
        if (old == null || old.progress != state.progress || old.status != state.status ||
            old.files != state.files || old.outputs != state.outputs || old.capturePageVisible != state.capturePageVisible ||
            old.running != state.running || old.stopping != state.stopping) {
            applyState()
        }
    }
    private val edgePad get() = Ui.dp(this, 6f)
    private val minTop get() = Ui.dp(this, 40f).coerceAtMost((screenH - ballSize).coerceAtLeast(0))
    private val bottomGap get() = Ui.dp(this, 56f)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        refreshMetrics()
        CaptureStateStore.observe(observer)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SHOW -> show()
            ACTION_HIDE -> {
                dismiss()
                stopSelf()
            }
            else -> if (root == null) stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun refreshMetrics() {
        val metrics = resources.displayMetrics
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = wm.currentWindowMetrics.bounds
            screenW = bounds.width()
            screenH = bounds.height()
        } else {
            screenW = metrics.widthPixels
            screenH = metrics.heightPixels
        }
        // 最终模板的最小档：106dp 面板，球为该档宽度的 34%，而不是旧版52dp。
        val widthDp = 106f.coerceAtMost(screenW / metrics.density)
        panelW = Ui.dp(this, widthDp).coerceAtLeast(1)
        ballSize = Ui.dp(this, (widthDp * 0.34f).coerceIn(34f, 56f))
            .coerceAtMost(screenW.coerceAtLeast(1))
        cornerPanel = Ui.dp(this, (38f * widthDp / 240f).coerceIn(14f, 26f)).toFloat()
    }

    private fun show() {
        if (root != null) return
        if (!android.provider.Settings.canDrawOverlays(this)) {
            stopSelf()
            return
        }
        refreshMetrics()
        val frame = FrameLayout(this).apply { setBackgroundColor(android.graphics.Color.TRANSPARENT) }
        val surface = FrameLayout(this).apply {
            // The window fits the shape exactly; a cast shadow would be clipped at its rectangular bounds.
            elevation = 0f
            clipToOutline = true
        }
        background = GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            intArrayOf(Ui.SHEET, 0xFFFFEDDF.toInt()),
        ).apply {
            cornerRadius = ballSize / 2f
            setStroke(Ui.dp(this@OverlayBallService, 1f), Ui.LINE)
        }
        surface.background = background
        card = surface
        ballLayer = buildBall()
        panelLayer = buildPanel()
        measurePanel()
        // 叠层属于同一个被裁剪的背景，不产生第二个窗口或全屏触摸遮罩。
        surface.addView(panelLayer, FrameLayout.LayoutParams(panelW, panelH))
        surface.addView(ballLayer, FrameLayout.LayoutParams(ballSize, ballSize))
        frame.addView(surface, FrameLayout.LayoutParams(-1, -1))
        root = frame
        ballX = (screenW - ballSize - edgePad).coerceAtLeast(0)
        ballY = (screenH / 3).coerceIn(minTop, maxBallY())
        anchorOnLeft = false
        expanded = false
        progress = 0f
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
        val layout = WindowManager.LayoutParams(
            ballSize, ballSize, type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.LEFT
            x = ballX
            y = ballY
        }
        params = layout
        try {
            wm.addView(frame, layout)
        } catch (error: RuntimeException) {
            android.util.Log.e(TAG, "无法显示悬浮窗", error)
            dismiss()
            stopSelf()
            return
        }
        applyProgress(0f)
        applyState()
    }

    private fun buildBall(): FrameLayout = FrameLayout(this).apply {
        ballText = Ui.text(this@OverlayBallService, "…", Ui.sp(this@OverlayBallService, ballSize * 0.30f), Ui.ACCENT, true)
            .apply {
                gravity = Gravity.CENTER
                isSingleLine = true
                includeFontPadding = false
                setAutoSizeTextTypeUniformWithConfiguration((ballSize / 6).coerceAtLeast(1),
                    (ballSize / 3).coerceAtLeast(2), 1, android.util.TypedValue.COMPLEX_UNIT_PX)
            }
        addView(ballText, FrameLayout.LayoutParams(-1, -1))
        isClickable = true
        isFocusable = true
        contentDescription = "捕获状态悬浮球，点按展开"
        setOnTouchListener(DragTouch(false))
    }

    private fun buildPanel(): LinearLayout {
        val context = this
        fun px(ratio: Float) = (panelW * ratio).roundToInt()
        fun sp(ratio: Float) = panelW * ratio / resources.displayMetrics.scaledDensity
        return Ui.col(context).apply {
            setPadding(px(0.055f), px(0.045f), px(0.055f), px(0.045f))
            isClickable = true
            val head = Ui.row(context).apply { gravity = Gravity.CENTER_VERTICAL }
            titleText = Ui.text(context, getString(R.string.running), sp(0.103f), Ui.INK, true).apply {
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
            }
            head.addView(titleText, LinearLayout.LayoutParams(0, -2, 1f))
            val close = CloseGlyph(context).apply {
                isClickable = true
                isFocusable = true
                contentDescription = "收成悬浮球"
                setOnClickListener { collapse() }
            }
            head.addView(close, LinearLayout.LayoutParams(px(0.155f), px(0.155f)).apply {
                leftMargin = px(0.035f)
            })
            addView(head, LinearLayout.LayoutParams(-1, -2))
            countText = Ui.text(context, "—", sp(0.118f), Ui.ACCENT, true).apply {
                isSingleLine = true
                setAutoSizeTextTypeUniformWithConfiguration(px(0.09f).coerceAtLeast(1),
                    px(0.12f).coerceAtLeast(2), 1, android.util.TypedValue.COMPLEX_UNIT_PX)
            }
            addView(countText, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(0.035f) })
            track = FrameLayout(context).apply {
                background = Ui.round(Ui.LINE, 40f, context)
                fill = View(context).apply { background = Ui.round(Ui.ACCENT, 40f, context) }
                addView(fill, FrameLayout.LayoutParams(0, -1))
            }
            addView(track, LinearLayout.LayoutParams(-1, px(0.042f).coerceAtLeast(3)).apply { topMargin = px(0.04f) })
            detailText = Ui.text(context, "—", sp(0.085f), Ui.MUTED, false).apply {
                maxLines = 3
                ellipsize = TextUtils.TruncateAt.END
            }
            addView(detailText, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(0.035f) })
            elapsed = android.widget.Chronometer(context).apply {
                format = getString(R.string.elapsed_format)
                setTextColor(Ui.MUTED)
                textSize = sp(0.092f)
            }
            addView(elapsed, LinearLayout.LayoutParams(-1, -2))
            stopText = Ui.text(context, getString(R.string.overlay_stop), sp(0.105f), Ui.SHEET, true).apply {
                gravity = Gravity.CENTER
                setPadding(0, px(0.065f), 0, px(0.065f))
                background = Ui.round(Ui.ACCENT, 40f, context)
                isFocusable = true
                setOnClickListener { CaptureStateStore.onPanelStop?.invoke() }
            }
            addView(stopText, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(0.055f) })
            setOnTouchListener(DragTouch(true))
        }
    }

    private fun measurePanel() {
        panelLayer?.let {
            it.measure(View.MeasureSpec.makeMeasureSpec(panelW, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
            panelH = it.measuredHeight.coerceAtLeast(ballSize)
            it.layoutParams?.let { layout -> layout.width = panelW; layout.height = panelH; it.layoutParams = layout }
        }
    }

    private fun maxBallY() = (screenH - ballSize - bottomGap).coerceAtLeast(minTop)
    private fun panelX() = (if (anchorOnLeft) ballX else ballX + ballSize - panelW)
        .coerceIn(0, (screenW - panelW).coerceAtLeast(0))
    private fun panelY() = ballY.coerceIn(0, (screenH - panelH - bottomGap).coerceAtLeast(0))

    /** 最终模板同一进度同时控制窗口几何、圆角和内容交叉渐变。 */
    private fun applyProgress(value: Float) {
        progress = value.coerceIn(0f, 1f)
        val layout = params ?: return
        val p = progress
        layout.width = (ballSize + (panelW - ballSize) * p).roundToInt()
        layout.height = (ballSize + (panelH - ballSize) * p).roundToInt()
        layout.x = (ballX + (panelX() - ballX) * p).roundToInt()
        layout.y = (ballY + (panelY() - ballY) * p).roundToInt()
        background?.cornerRadius = ballSize / 2f + (cornerPanel - ballSize / 2f) * p
        card?.invalidateOutline()
        card?.invalidate()
        val contentGravity = Gravity.TOP or if (anchorOnLeft) Gravity.LEFT else Gravity.RIGHT
        ballLayer?.apply {
            val layout = layoutParams as FrameLayout.LayoutParams
            if (layout.gravity != contentGravity) {
                layout.gravity = contentGravity
                layoutParams = layout
            }
            alpha = (1f - p * 1.6f).coerceIn(0f, 1f)
            visibility = if (p >= 0.62f) View.GONE else View.VISIBLE
            scaleX = 1f - p * 0.18f
            scaleY = scaleX
        }
        panelLayer?.apply {
            val layout = layoutParams as FrameLayout.LayoutParams
            if (layout.gravity != contentGravity) {
                layout.gravity = contentGravity
                layoutParams = layout
            }
            alpha = ((p - 0.35f) / 0.65f).coerceIn(0f, 1f)
            visibility = if (p <= 0.28f) View.GONE else View.VISIBLE
            scaleX = 0.92f + p * 0.08f
            scaleY = scaleX
            // 固定最终内容布局，只由唯一背景裁剪，避免每帧重排和球/面板分离。
            pivotX = if (anchorOnLeft) 0f else panelW.toFloat()
            pivotY = 0f
        }
        root?.alpha = 1f
        safeUpdate()
    }

    private fun cancelAnimation() {
        ++animationGeneration
        animator?.cancel()
        animator = null
    }

    private fun animateTo(target: Float, duration: Long) {
        cancelAnimation()
        val generation = animationGeneration
        animator = ValueAnimator.ofFloat(progress, target).apply {
            this.duration = duration
            interpolator = DecelerateInterpolator(1.6f)
            addUpdateListener { if (generation == animationGeneration) applyProgress(it.animatedValue as Float) }
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    if (generation != animationGeneration) return
                    applyProgress(target)
                    animator = null
                }
            })
            start()
        }
    }

    private fun expand() {
        if (expanded || root == null) return
        anchorOnLeft = ballX + ballSize / 2 < screenW / 2
        expanded = true
        animateTo(1f, 300L)
    }

    private fun collapse() {
        if (!expanded || root == null) return
        expanded = false
        animateTo(0f, 260L)
    }

    private inner class DragTouch(private val onPanel: Boolean) : View.OnTouchListener {
        private var pointer = MotionEvent.INVALID_POINTER_ID
        private var downX = 0f
        private var downY = 0f
        private var startX = 0
        private var startY = 0
        private var initialWindowX = 0
        private var initialWindowY = 0
        private var startBallX = 0
        private var startBallY = 0
        private var moved = false
        private val slop = ViewConfiguration.get(this@OverlayBallService).scaledTouchSlop

        private fun rawX(event: MotionEvent, index: Int) = event.rawX + event.getX(index) - event.x
        private fun rawY(event: MotionEvent, index: Int) = event.rawY + event.getY(index) - event.y

        override fun onTouch(view: View, event: MotionEvent): Boolean {
            val layout = params ?: return false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    // 点击可逆转正在进行的形变；开始拖动才结束形变，避免轻点造成跳变。
                    pointer = event.getPointerId(0)
                    downX = event.rawX
                    downY = event.rawY
                    startX = layout.x
                    startY = layout.y
                    initialWindowX = layout.x
                    initialWindowY = layout.y
                    startBallX = ballX
                    startBallY = ballY
                    moved = false
                    dragging = false
                    return true
                }
                MotionEvent.ACTION_POINTER_UP -> {
                    if (event.getPointerId(event.actionIndex) == pointer) {
                        val next = if (event.actionIndex == 0) 1 else 0
                        if (next < event.pointerCount) {
                            pointer = event.getPointerId(next)
                            downX = rawX(event, next)
                            downY = rawY(event, next)
                            startX = layout.x
                            startY = layout.y
                        }
                    }
                    return true
                }
                MotionEvent.ACTION_MOVE -> {
                    val index = event.findPointerIndex(pointer)
                    if (index < 0) return true
                    val dx = rawX(event, index) - downX
                    val dy = rawY(event, index) - downY
                    if (!moved && (abs(dx) > slop || abs(dy) > slop)) {
                        moved = true
                        dragging = true
                        cancelAnimation()
                    }
                    if (moved) {
                        layout.x = (startX + dx.roundToInt()).coerceIn(0, (screenW - layout.width).coerceAtLeast(0))
                        layout.y = (startY + dy.roundToInt()).coerceIn(0, (screenH - layout.height).coerceAtLeast(0))
                        safeUpdate()
                    }
                    return true
                }
                MotionEvent.ACTION_UP -> {
                    pointer = MotionEvent.INVALID_POINTER_ID
                    dragging = false
                    if (moved) {
                        // 不贴边：把拖动的位移应用到独立锚点，收回仍回到同一球位置。
                        ballX = (startBallX + layout.x - initialWindowX).coerceIn(0, (screenW - ballSize).coerceAtLeast(0))
                        ballY = (startBallY + layout.y - initialWindowY).coerceIn(minTop, maxBallY())
                        animateTo(if (expanded) 1f else 0f, 120L)
                    } else {
                        view.performClick()
                        if (!onPanel) {
                            if (expanded) collapse() else expand()
                        }
                    }
                    return true
                }
                MotionEvent.ACTION_CANCEL -> {
                    pointer = MotionEvent.INVALID_POINTER_ID
                    dragging = false
                    if (moved) {
                        ballX = startBallX
                        ballY = startBallY
                        animateTo(if (expanded) 1f else 0f, 120L)
                    }
                    moved = false
                    return true
                }
            }
            return false
        }
    }

    private fun safeUpdate() {
        val view = root ?: return
        val layout = params ?: return
        try {
            wm.updateViewLayout(view, layout)
        } catch (error: RuntimeException) {
            android.util.Log.e(TAG, "悬浮窗位置更新失败", error)
        }
    }

    private fun applyState() {
        val frame = root ?: return
        val state = CaptureStateStore.state
        rendered = state
        frame.visibility = if (state.running && !(state.stopping && state.capturePageVisible)) View.VISIBLE else View.GONE
        val run = state.progress ?: return
        val work = run.activeWork
        val percent = run.percent
        titleText?.text = state.status
        countText?.text = when {
            work != null -> "处理 ${work.processed}/${work.total}"
            run.stopping -> run.label.ifBlank { "已请求停止" }
            // "写入" counts every output file; "已完整落盘" counts DEXes only, and
            // a native ELF can make them differ by an honest amount. Naming the
            // unit on each side keeps the two numbers from reading as a conflict.
            else -> "已写入 ${state.files} 个文件"
        }
        detailText?.text = when {
            work != null -> "写入 ${work.written} · 失败 ${work.failed}\n跳过重复 ${work.skipped}"
            run.stopping -> listOfNotNull(stopLabel(run.reason), "原始写入 ${state.files} 个").joinToString("\n")
            else -> listOfNotNull(run.discovered?.takeIf { it > 0 }?.let { total ->
                "已发现 $total 个 DEX" + (run.saved?.let { "\n已完整落盘 ${minOf(it, total)} 个 DEX" } ?: "")
            }, run.rejected?.takeIf { it > 0 }?.let { "非目标 $it 个" },
                run.pending?.takeIf { it > 0 }?.let { "待拼装 $it 项" },
                state.outputs.size).joinToString("\n")
        }
        val unpackTotal = run.discovered?.takeIf { it > 0 }
        ballText?.text = when {
            percent != null -> "$percent%"
            run.stopping -> "收尾"
            unpackTotal != null -> "${minOf(run.saved ?: 0, unpackTotal)}/$unpackTotal"
            state.files > 0 -> "${state.files}个"
            else -> "等待"
        }
        ballLayer?.contentDescription = "${state.description}，点按展开"
        stopText?.apply {
            setText(if (state.stopping) R.string.status_stopping else R.string.overlay_stop)
            isEnabled = !state.stopping
            alpha = if (state.stopping) 0.7f else 1f
        }
        elapsed?.apply {
            if (base != run.sessionStartedAt) base = run.sessionStartedAt
            if (state.running) start() else stop()
        }
        val trackWidth = (panelW - (panelW * 0.055f).roundToInt() * 2).coerceAtLeast(0)
        track?.visibility = if (percent != null) View.VISIBLE else View.GONE
        if (percent != null) fill?.layoutParams = FrameLayout.LayoutParams(trackWidth * percent / 100, -1)
        val previousHeight = panelH
        measurePanel()
        if (panelH != previousHeight && !dragging) applyProgress(progress)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val oldW = screenW
        val oldH = screenH
        cancelAnimation()
        refreshMetrics()
        ballX = if (oldW > 0) (ballX.toLong() * screenW / oldW).toInt() else ballX
        ballY = if (oldH > 0) (ballY.toLong() * screenH / oldH).toInt() else ballY
        ballX = ballX.coerceIn(0, (screenW - ballSize).coerceAtLeast(0))
        ballY = ballY.coerceIn(minTop, maxBallY())
        if (root == null) return
        dragging = false
        val surface = card ?: return
        elapsed?.stop()
        surface.removeAllViews()
        ballLayer = buildBall()
        panelLayer = buildPanel()
        measurePanel()
        surface.addView(panelLayer, FrameLayout.LayoutParams(panelW, panelH))
        surface.addView(ballLayer, FrameLayout.LayoutParams(ballSize, ballSize))
        applyState()
        applyProgress(if (expanded) 1f else 0f)
    }

    private fun dismiss() {
        cancelAnimation()
        root?.let { view ->
            try { wm.removeView(view) } catch (error: RuntimeException) {
                android.util.Log.w(TAG, "悬浮窗已移除", error)
            }
        }
        root = null
        card = null
        ballLayer = null
        panelLayer = null
        ballText = null
        titleText = null
        countText = null
        detailText = null
        stopText = null
        elapsed?.stop()
        elapsed = null
        rendered = null
        track = null
        fill = null
        params = null
        background = null
    }

    override fun onDestroy() {
        CaptureStateStore.remove(observer)
        dismiss()
        super.onDestroy()
    }

    /** 圆底加两条斜线，尺寸与笔宽按模板比例绘制，不依赖字体里的叉号。 */
    private class CloseGlyph(context: Context) : View(context) {
        private val circle = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Ui.LINE }
        private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Ui.MUTED
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
        }
        override fun onDraw(canvas: Canvas) {
            val radius = minOf(width, height) / 2f
            val cx = width / 2f
            val cy = height / 2f
            canvas.drawCircle(cx, cy, radius, circle)
            line.strokeWidth = radius * 0.20f
            val d = radius * 0.40f
            canvas.drawLine(cx - d, cy - d, cx + d, cy + d, line)
            canvas.drawLine(cx + d, cy - d, cx - d, cy + d, line)
        }
    }

    companion object {
        private const val TAG = "CaptureOverlay"
        private const val ACTION_SHOW = "com.aurorix.ebpfdexdumper.OVERLAY_SHOW"
        private const val ACTION_HIDE = "com.aurorix.ebpfdexdumper.OVERLAY_HIDE"

        fun start(context: Context) {
            if (!android.provider.Settings.canDrawOverlays(context)) return
            context.startService(Intent(context, OverlayBallService::class.java).setAction(ACTION_SHOW))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, OverlayBallService::class.java))
        }
    }
}
