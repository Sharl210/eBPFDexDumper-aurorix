package com.aurorix.ebpfdexdumper

import android.view.View
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Reserves space for the system bars instead of letting them overlap content.
 *
 * The app draws edge-to-edge, which is the platform default on Android 15+, but
 * the status bar must stay visible and keep its height. Applying the insets as
 * padding on the root view does both: the bar renders over the window background
 * and the content starts below it. Values are read per layout pass because
 * orientation, navigation mode and the keyboard all change them.
 */
fun View.reserveSystemBars() {
    ViewCompat.setOnApplyWindowInsetsListener(this) { target, insets ->
        val bars = insets.getInsets(
            WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
        )
        target.setPadding(bars.left, bars.top, bars.right, bars.bottom)
        insets
    }
    ViewCompat.requestApplyInsets(this)
}
