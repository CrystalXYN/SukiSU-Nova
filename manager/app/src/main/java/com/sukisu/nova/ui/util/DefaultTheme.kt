package com.sukisu.nova.ui.util

import android.content.Context

/**
 * Bundled default theme. It is applied once on the first launch after install (or after this
 * build updates an older install without the marker), then left alone so a theme the user
 * imports or customizes later is never overwritten on every launch.
 */
object DefaultTheme {
    const val ASSET_PATH = "themes/11010-08-v1.sukisu"
    private const val PREFS_NAME = "default_theme"
    private const val KEY_APPLIED_ID = "applied_id"
    // Bumped once so installs that captured only the theme text/colors (before the
    // adaptive image paths were persisted) receive the complete theme again.
    private const val THEME_ID = "11010-08-v1-bgfix"

    fun isApplied(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_APPLIED_ID, "") == THEME_ID

    fun markApplied(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_APPLIED_ID, THEME_ID)
            .commit()
    }
}
