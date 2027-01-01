package com.sukisu.nova.ui.screen.install

import android.content.Context

/**
 * Persists the last successful temporary-root exploit so the install page can
 * recommend it again after a reboot. Records are tied to the exact running
 * kernel release; an OTA that changes `uname -r` won't recommend a stale
 * exploit.
 */
internal object TempRootHistory {
    private const val PrefsName = "temp_root_history"
    private const val KeyExploitIndex = "success_exploit_index"
    private const val KeyKernelRelease = "success_kernel_release"
    private const val KeyTimestamp = "success_timestamp"

    private val validExploitIndices = setOf(
        TEMP_ROOT_EXPLOIT_DIRTYFRAG_INDEX,
        TEMP_ROOT_EXPLOIT_CVE98260_INDEX,
        TEMP_ROOT_EXPLOIT_GHOSTLOCK_INDEX,
        TEMP_ROOT_EXPLOIT_UHIDROOT_INDEX,
        TEMP_ROOT_EXPLOIT_DIRTYWRAP_INDEX,
    )

    fun recordSuccess(context: Context, exploitIndex: Int, kernelRelease: String) {
        if (exploitIndex !in validExploitIndices) return
        val release = kernelRelease.trim()
        if (release.isEmpty()) return
        val prefs = context.applicationContext
            .getSharedPreferences(PrefsName, Context.MODE_PRIVATE)
        prefs.edit()
            .putInt(KeyExploitIndex, exploitIndex)
            .putString(KeyKernelRelease, release)
            .putLong(KeyTimestamp, System.currentTimeMillis())
            .commit()
    }

    /** Exploit index with a success record for [kernelRelease], or 0 when none matches. */
    fun recommendedIndex(context: Context, kernelRelease: String): Int {
        val release = kernelRelease.trim()
        if (release.isEmpty()) return 0
        val prefs = context.applicationContext
            .getSharedPreferences(PrefsName, Context.MODE_PRIVATE)
        val index = prefs.getInt(KeyExploitIndex, 0)
        val savedRelease = prefs.getString(KeyKernelRelease, "").orEmpty().trim()
        return if (index in validExploitIndices && savedRelease == release) index else 0
    }
}
