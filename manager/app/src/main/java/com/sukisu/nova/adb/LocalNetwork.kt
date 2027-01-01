package com.sukisu.nova.adb

import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat

/**
 * Android 17 (API 37) gates local network sockets and mDNS behind the
 * ACCESS_LOCAL_NETWORK runtime permission. Apps targeting API 36 and below
 * receive an implicit grant, so the permission is only requested on API 37+.
 *
 * Ported from Stellar (MPL-2.0); see LICENSES/Stellar-MPL-2.0.txt.
 */
object LocalNetwork {
    const val PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"

    fun isRequired(): Boolean = BuildUtils.atLeast37

    fun hasAccess(context: Context): Boolean {
        if (!isRequired()) return true
        return ContextCompat.checkSelfPermission(context, PERMISSION) ==
            PackageManager.PERMISSION_GRANTED
    }
}
