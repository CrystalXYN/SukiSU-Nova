package com.sukisu.nova.adb

import android.os.Build

/** Small API-level helper used by the ADB wireless/TCP transport. */
object BuildUtils {
    val atLeast29: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    val atLeast30: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

    /** Android 17 / API 37 (Build.VERSION_CODES constant may not exist in older compile SDKs). */
    val atLeast37: Boolean
        get() = Build.VERSION.SDK_INT >= 37
}
