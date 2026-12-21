package com.rustmanager.app.theme

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import com.rustmanager.app.R

enum class AppTheme(val id: String, val label: String, val styleRes: Int, val bgColor: Int) {
    DARK("dark", "Dark", R.style.Theme_RustManager_Dark, Color.parseColor("#121212")),
    GREY("grey", "Grey", R.style.Theme_RustManager_Grey, Color.parseColor("#1E2228")),
    BLACK("black", "Black", R.style.Theme_RustManager_Black, Color.parseColor("#000000")),
    LIGHT("light", "Light", R.style.Theme_RustManager_Light, Color.parseColor("#F1F3F6")),
    YELLOW("yellow", "Yellow", R.style.Theme_RustManager_Yellow, Color.parseColor("#F4ECD8"));

    companion object {
        private const val PREFS = "rust_manager_prefs"
        private const val KEY = "theme_id"

        fun current(ctx: Context): AppTheme {
            val id = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, DARK.id)
            return entries.firstOrNull { it.id == id } ?: DARK
        }

        fun apply(activity: Activity) {
            val t = current(activity)
            activity.setTheme(t.styleRes)
        }

        /** Pre-tints window background before recreate so Dark/Grey/Black/Light/Yellow never flashes black. */
        fun switchTo(activity: Activity, theme: AppTheme) {
            activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY, theme.id).apply()
            activity.window?.setBackgroundDrawable(ColorDrawable(theme.bgColor))
            @Suppress("DEPRECATION")
            activity.overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out)
            activity.recreate()
        }
    }
}
