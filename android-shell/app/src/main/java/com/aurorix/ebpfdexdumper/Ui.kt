package com.aurorix.ebpfdexdumper

import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Small view helpers for the floating panel.
 *
 * Building a panel in code keeps the overlay independent of the activity's
 * theme: a `WindowManager` overlay inflates no XML, so every style has to be
 * applied explicitly anyway.
 */
object Ui {
    // Matches the app's warm palette so the overlay looks like part of it.
    const val INK = 0xFF63310F.toInt()
    const val MUTED = 0xFF8B603D.toInt()
    const val ACCENT = 0xFFA44B12.toInt()
    const val LINE = 0xFFE7D3C3.toInt()
    const val SHEET = 0xFFFFFCF9.toInt()

    fun dp(context: Context, value: Float): Int =
        Math.round(value * context.resources.displayMetrics.density)

    fun round(color: Int, radius: Float, context: Context): GradientDrawable =
        GradientDrawable().apply {
            cornerRadius = dp(context, radius).toFloat()
            setColor(color)
        }

    fun roundStroke(color: Int, radius: Float, stroke: Int, width: Float, context: Context) =
        GradientDrawable().apply {
            cornerRadius = dp(context, radius).toFloat()
            setColor(color)
            setStroke(dp(context, width), stroke)
        }

    fun text(context: Context, value: String, sp: Float, color: Int, medium: Boolean) =
        TextView(context).apply {
            text = value
            setTextColor(color)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, sp)
            if (medium) {
                typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            }
        }

    /** 将已计算的像素字号换回 sp，避免屏幕密度被重复乘入。 */
    fun sp(context: Context, pixels: Float): Float =
        pixels / context.resources.displayMetrics.scaledDensity

    fun mono(context: Context, value: String, sp: Float, color: Int) =
        text(context, value, sp, color, false).apply { typeface = Typeface.MONOSPACE }

    fun col(context: Context) = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }

    fun row(context: Context) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
    }

    fun lp(width: Int, height: Int) = LinearLayout.LayoutParams(width, height)

    fun spacer(context: Context, height: Float) =
        View(context).apply { layoutParams = lp(1, dp(context, height)) }
}