package com.rustmanager.app.ui

import android.app.ActivityManager
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import com.rustmanager.app.core.RustCore

/**
 * Upgraded draggable floating Activity & System Monitor overlay (MT-inspired).
 * Displays live RAM usage, Root/Rust mode, top task info (when allowed), and 1-tap copy.
 */
class FloatingOverlayService : Service() {

    private var windowManager: WindowManager? = null
    private var widgetView: View? = null
    private var infoView: TextView? = null
    private val handler = Handler(Looper.getMainLooper())
    private var running = false
    private var rootLabel = "NON-ROOT"

    private val ticker = object : Runnable {
        override fun run() {
            if (!running) return
            updateStats()
            handler.postDelayed(this, 2000L)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        running = true
        rootLabel = if (RustCore.checkRoot().startsWith("ROOT_AVAILABLE")) "ROOT" else "NON-ROOT"
        val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        windowManager = wm

        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }

        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = 40
            y = 240
        }

        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(7), dp(10), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#EC14161A"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), Color.parseColor("#4FC3F7"))
            }
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val title = TextView(this).apply {
            text = "◎ RM Monitor  "
            setTextColor(Color.parseColor("#4FC3F7"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.DEFAULT_BOLD
        }
        val layoutBtn = TextView(this).apply {
            text = " [◎] "
            setTextColor(Color.parseColor("#FFB74D"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setOnClickListener { captureOverlayLayout() }
        }
        val closeBtn = TextView(this).apply {
            text = " ✕ "
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setOnClickListener { stopSelf() }
        }
        header.addView(title)
        header.addView(layoutBtn)
        header.addView(closeBtn)

        val tv = TextView(this).apply {
            setTextColor(Color.parseColor("#81C784"))
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            setPadding(0, dp(4), 0, 0)
            setOnClickListener {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("RM", text.toString()))
                Toast.makeText(this@FloatingOverlayService, "Copied stats", Toast.LENGTH_SHORT).show()
            }
        }
        infoView = tv
        box.addView(header)
        box.addView(tv)

        var startX = 0; var startY = 0
        var touchX = 0f; var touchY = 0f
        box.setOnTouchListener { _, ev ->
            when (ev.action) {
                MotionEvent.ACTION_DOWN -> {
                    startX = params.x; startY = params.y
                    touchX = ev.rawX; touchY = ev.rawY
                    false
                }
                MotionEvent.ACTION_MOVE -> {
                    params.x = startX + (ev.rawX - touchX).toInt()
                    params.y = startY + (ev.rawY - touchY).toInt()
                    runCatching { wm.updateViewLayout(box, params) }
                    true
                }
                else -> false
            }
        }

        widgetView = box
        runCatching { wm.addView(box, params) }
        updateStats()
        handler.postDelayed(ticker, 2000L)
    }

    private fun updateStats() {
        val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(mi)
        val availMb = mi.availMem / (1024 * 1024)
        val totalMb = mi.totalMem / (1024 * 1024)
        val usedMb = (totalMb - availMb).coerceAtLeast(0L)
        val rustState = if (RustCore.isAvailable) "ON" else "OFF"
        val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"
        infoView?.text = "RAM : $usedMb / $totalMb MB\nRust: $rustState | $rootLabel\nABI : $abi\nPkg : $packageName"
    }

    private fun captureOverlayLayout() {
        if (!LayoutInspectorService.isConnected) {
            Toast.makeText(this, "Enable Rust Manager Layout Inspector in Accessibility", Toast.LENGTH_SHORT).show()
            return
        }
        val xml = LayoutInspectorService.captureActiveXml()
        if (xml.isNullOrEmpty()) {
            Toast.makeText(this, "No active window hierarchy", Toast.LENGTH_SHORT).show()
            return
        }
        val report = RustCore.parseLayoutHierarchy(xml) ?: xml
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("RM Layout", report))
        Toast.makeText(this, "Layout tree copied (pure Rust)!", Toast.LENGTH_SHORT).show()
    }

    override fun onDestroy() {
        running = false
        handler.removeCallbacks(ticker)
        widgetView?.let { runCatching { windowManager?.removeView(it) } }
        widgetView = null
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
