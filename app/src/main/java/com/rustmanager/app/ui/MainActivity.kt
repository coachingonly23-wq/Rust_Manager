package com.rustmanager.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.rustmanager.app.core.RustCore
import com.rustmanager.app.theme.AppTheme
import java.io.File
import java.text.DecimalFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Rust Manager — MT-inspired Dual-Pane File & APK Manager.
 * ZERO Java source files, ZERO heavy Java libraries; all heavy engines run in pure Rust.
 */
class MainActivity : AppCompatActivity() {

    private val io = Executors.newSingleThreadExecutor()
    private val dateFmt = SimpleDateFormat("MM-dd", Locale.US)

    private var leftDir: File = Environment.getExternalStorageDirectory()
    private var rightDir: File = File(Environment.getExternalStorageDirectory(), "Download").let {
        if (it.isDirectory) it else Environment.getExternalStorageDirectory()
    }
    private var activeSide = 0
    private var filterQuery = ""
    private var compareFileA: File? = null
    private var multiSelect = false
    private val selectedPaths = linkedSetOf<String>()

    private lateinit var filterBar: LinearLayout
    private lateinit var activeSubTitle: TextView
    private lateinit var leftPathView: TextView
    private lateinit var rightPathView: TextView
    private lateinit var leftMetaView: TextView
    private lateinit var rightMetaView: TextView
    private lateinit var leftPane: LinearLayout
    private lateinit var rightPane: LinearLayout
    private lateinit var leftAdapter: FileAdapter
    private lateinit var rightAdapter: FileAdapter

    private var bgColor = 0xFF121212.toInt()
    private var panelColor = 0xFF252526.toInt()
    private var surfaceColor = 0xFF1E1E1E.toInt()
    private var topBarColor = 0xFF181819.toInt()
    private var accentColor = 0xFF4FC3F7.toInt()
    private var borderColor = 0xFF3C3C40.toInt()
    private var fgColor = 0xFFE6E6E6.toInt()
    private var mutedColor = 0xFF9DA0A6.toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        AppTheme.apply(this)
        super.onCreate(savedInstanceState)

        bgColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerLowest, bgColor)
        topBarColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerLow, topBarColor)
        surfaceColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurface, surfaceColor)
        panelColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainer, panelColor)
        accentColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimary, accentColor)
        borderColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOutlineVariant, borderColor)
        fgColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, fgColor)
        mutedColor = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurfaceVariant, mutedColor)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgColor)
        }

        // 1. TOP BAR (48dp — exact HTML .topbar style)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(topBarColor)
            setPadding(dp(6), 0, dp(6), 0)
        }
        topBar.addView(topBtn("☰", fgColor) { promptDrawer() })

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
            }
        }
        val titleRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        titleRow.addView(TextView(this).apply {
            text = "Rust Manager "
            setTextColor(fgColor)
            typeface = Typeface.DEFAULT_BOLD
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        })
        titleRow.addView(TextView(this).apply {
            val rootStatus = if (RustCore.isAvailable) RustCore.checkRoot() else "NO .SO"
            text = when {
                rootStatus.startsWith("ROOT_AVAILABLE") -> "ROOT"
                RustCore.isAvailable -> "RUST"
                else -> "NO .SO"
            }
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(5), dp(1), dp(5), dp(1))
            background = GradientDrawable().apply {
                setColor(Color.parseColor(if (RustCore.isAvailable) "#2E7D32" else "#C62828"))
                cornerRadius = dp(4).toFloat()
            }
            setOnClickListener {
                val shizukuStatus = runCatching {
                    when {
                        !rikka.shizuku.Shizuku.pingBinder() -> "Shizuku: not running"
                        rikka.shizuku.Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED -> "Shizuku: GRANTED"
                        else -> {
                            rikka.shizuku.Shizuku.requestPermission(202)
                            "Shizuku: requesting permission..."
                        }
                    }
                }.getOrDefault("Shizuku: unavailable")
                Toast.makeText(this@MainActivity, "$rootStatus\n$shizukuStatus", Toast.LENGTH_LONG).show()
            }
        })
        activeSubTitle = TextView(this).apply {
            setTextColor(mutedColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.START
        }
        titleCol.addView(titleRow)
        titleCol.addView(activeSubTitle)
        topBar.addView(titleCol)

        topBar.addView(topBtn("⌕", fgColor) { toggleFilterBar() })
        topBar.addView(topBtn("◐", fgColor) { promptTheme() })
        val toolsPill = Button(this).apply {
            text = "Tools"
            isAllCaps = false
            setTextColor(Color.parseColor("#111111"))
            typeface = Typeface.DEFAULT_BOLD
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            minWidth = 0; minimumWidth = 0
            minHeight = 0; minimumHeight = 0
            setPadding(dp(10), dp(5), dp(10), dp(5))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FF9800"))
                cornerRadius = dp(6).toFloat()
            }
            setOnClickListener { promptTools() }
        }
        topBar.addView(toolsPill, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(30)).apply {
            marginStart = dp(4)
        })
        root.addView(topBar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(48)))
        root.addView(divider(borderColor))

        // 2. COLLAPSIBLE QUICK FILTER BAR (exact HTML .filter-bar)
        filterBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(surfaceColor)
            setPadding(dp(8), dp(4), dp(8), dp(4))
            visibility = View.GONE
        }
        val filterInput = EditText(this).apply {
            hint = "Filter files in active pane..."
            setTextColor(fgColor)
            setSingleLine(true)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, st: Int, c: Int, a: Int) {}
                override fun onTextChanged(s: CharSequence?, st: Int, b: Int, c: Int) {
                    filterQuery = s?.toString().orEmpty().lowercase(Locale.ROOT)
                    refreshBoth()
                }
                override fun afterTextChanged(s: Editable?) {}
            })
        }
        filterBar.addView(filterInput)
        filterBar.addView(topBtn("Deep", accentColor) { promptSearch() })
        filterBar.addView(topBtn("✕", mutedColor) {
            filterInput.setText("")
            filterBar.visibility = View.GONE
        })
        root.addView(filterBar)

        // 3. DUAL-PANE EXPLORER (2dp active accent border — exact HTML .pane.active)
        val panes = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(borderColor)
            setPadding(dp(1), dp(1), dp(1), dp(1))
        }
        leftAdapter = FileAdapter(0)
        rightAdapter = FileAdapter(1)
        leftPathView = pathHeaderView(0)
        rightPathView = pathHeaderView(1)
        leftMetaView = metaView()
        rightMetaView = metaView()
        leftPane = buildPane(0, leftPathView, leftMetaView, leftAdapter)
        rightPane = buildPane(1, rightPathView, rightMetaView, rightAdapter)

        panes.addView(leftPane, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f).apply {
            marginEnd = dp(2)
        })
        panes.addView(rightPane, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f))
        root.addView(panes, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        // 4. BOTTOM TOOLBAR (48dp — exact HTML .bottombar)
        root.addView(divider(borderColor))
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundColor(surfaceColor)
        }
        bottomBar.addView(bottomBtn("＋", "Add") { promptNewItem() }, weight1())
        bottomBar.addView(bottomBtn("☑", "Select") { toggleMultiSelect() }, weight1())
        bottomBar.addView(bottomBtn("★", "Marks") { promptBookmarks() }, weight1())
        bottomBar.addView(bottomBtn("⇄", "Sync") {
            if (activeSide == 0) rightDir = leftDir else leftDir = rightDir
            refreshBoth()
        }, weight1())
        bottomBar.addView(bottomBtn("◫", "Apps") { promptInstalledApps() }, weight1())
        bottomBar.addView(bottomBtn("›_", "Term") { promptTerminal() }, weight1())
        bottomBar.addView(bottomBtn("↑", "Up") { goUp(activeSide) }, weight1())
        root.addView(bottomBar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(48)))

        setContentView(root)
        ensureStoragePermission()
        updateActiveHighlight()
        refreshBoth()
    }

    private fun buildPane(side: Int, pathView: TextView, metaView: TextView, adapter: FileAdapter): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val head = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundColor(surfaceColor)
                setPadding(dp(6), dp(5), dp(6), dp(5))
                addView(pathView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                addView(metaView)
                setOnClickListener { setActive(side) }
            }
            addView(head)
            addView(divider(borderColor))
            val rv = RecyclerView(this@MainActivity).apply {
                layoutManager = LinearLayoutManager(this@MainActivity)
                this.adapter = adapter
                setBackgroundColor(panelColor)
            }
            addView(rv, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
            setOnClickListener { setActive(side) }
        }

    private fun pathHeaderView(side: Int) = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
        typeface = Typeface.MONOSPACE
        setTextColor(fgColor)
        setSingleLine(true)
        ellipsize = TextUtils.TruncateAt.START
        setOnClickListener { setActive(side) }
    }

    private fun metaView() = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
        setTextColor(mutedColor)
        setPadding(dp(6), 0, 0, 0)
    }

    private fun setActive(side: Int) {
        activeSide = side
        updateActiveHighlight()
    }

    private fun updateActiveHighlight() {
        leftPane.background = paneBorder(activeSide == 0)
        rightPane.background = paneBorder(activeSide == 1)
        leftPathView.setTextColor(if (activeSide == 0) accentColor else mutedColor)
        rightPathView.setTextColor(if (activeSide == 1) accentColor else mutedColor)
        activeSubTitle.text = activeDir().absolutePath
    }

    private fun paneBorder(active: Boolean) = GradientDrawable().apply {
        setColor(panelColor)
        setStroke(dp(if (active) 2 else 1), if (active) accentColor else borderColor)
    }

    private fun toggleMultiSelect() {
        if (multiSelect && selectedPaths.isNotEmpty()) {
            val count = selectedPaths.size
            val otherDir = if (activeSide == 0) rightDir else leftDir
            AlertDialog.Builder(this)
                .setTitle("$count selected")
                .setItems(arrayOf(
                    "Copy selected → ${otherDir.name}",
                    "Delete selected",
                    "Clear & exit Select mode"
                )) { _, which ->
                    val files = selectedPaths.map { File(it) }
                    when (which) {
                        0 -> io.execute {
                            files.forEach { runCatching { it.copyRecursively(File(otherDir, it.name), overwrite = true) } }
                            runOnUiThread {
                                selectedPaths.clear(); multiSelect = false; refreshBoth()
                                Toast.makeText(this, "Copied $count items", Toast.LENGTH_SHORT).show()
                            }
                        }
                        1 -> AlertDialog.Builder(this)
                            .setTitle("Delete $count items?")
                            .setPositiveButton("Delete") { _, _ ->
                                io.execute {
                                    files.forEach { it.deleteRecursively() }
                                    runOnUiThread { selectedPaths.clear(); multiSelect = false; refreshBoth() }
                                }
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                        2 -> { selectedPaths.clear(); multiSelect = false; refreshBoth() }
                    }
                }
                .setNegativeButton("Keep selecting", null)
                .show()
            return
        }
        multiSelect = !multiSelect
        if (!multiSelect) selectedPaths.clear()
        Toast.makeText(this, if (multiSelect) "Multi-select ON (tap files, tap Select again for actions)" else "Multi-select OFF", Toast.LENGTH_SHORT).show()
        refreshBoth()
    }

    private fun promptBookmarks() {
        val prefs = getSharedPreferences("rust_manager_prefs", MODE_PRIVATE)
        val saved = (prefs.getStringSet("bookmarks", null) ?: emptySet()).toMutableSet()
        val list = saved.sorted().toMutableList()
        val items = mutableListOf("+ Bookmark active folder (${activeDir().name})")
        items.addAll(list)
        AlertDialog.Builder(this)
            .setTitle("Bookmarks (★)")
            .setItems(items.toTypedArray()) { _, i ->
                if (i == 0) {
                    saved.add(activeDir().absolutePath)
                    prefs.edit().putStringSet("bookmarks", saved).apply()
                    Toast.makeText(this, "Bookmarked ${activeDir().name}", Toast.LENGTH_SHORT).show()
                } else {
                    val target = File(list[i - 1])
                    if (target.isDirectory) navigateTo(target)
                    else Toast.makeText(this, "Folder not found", Toast.LENGTH_SHORT).show()
                }
            }
            .setNeutralButton("Clear All") { _, _ ->
                prefs.edit().remove("bookmarks").apply()
                Toast.makeText(this, "Bookmarks cleared", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showImagePreview(f: File) {
        val iv = android.widget.ImageView(this).apply {
            adjustViewBounds = true
            setPadding(dp(8), dp(8), dp(8), dp(8))
            runCatching {
                val opts = android.graphics.BitmapFactory.Options().apply { inSampleSize = 2 }
                setImageBitmap(android.graphics.BitmapFactory.decodeFile(f.absolutePath, opts))
            }
        }
        AlertDialog.Builder(this)
            .setTitle(f.name)
            .setView(iv)
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showFontPreview(f: File) {
        val tv = TextView(this).apply {
            setPadding(dp(16), dp(16), dp(16), dp(16))
            textSize = 18f
            text = "AaBbCcDdEeFf 0123456789\nThe quick brown fox jumps over the lazy dog.\nRust Manager Font Preview"
            runCatching { typeface = Typeface.createFromFile(f) }
        }
        AlertDialog.Builder(this)
            .setTitle("Font: ${f.name}")
            .setView(tv)
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showMediaPlayer(f: File) {
        val vv = android.widget.VideoView(this).apply {
            setVideoURI(Uri.fromFile(f))
            val mc = android.widget.MediaController(this@MainActivity)
            mc.setAnchorView(this)
            setMediaController(mc)
            setOnPreparedListener { start() }
        }
        AlertDialog.Builder(this)
            .setTitle(f.name)
            .setView(vv)
            .setNegativeButton("Close") { _, _ -> runCatching { vv.stopPlayback() } }
            .setOnDismissListener { runCatching { vv.stopPlayback() } }
            .show()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        val cur = activeDir()
        if (cur.parentFile != null && cur.absolutePath != Environment.getExternalStorageDirectory().absolutePath && cur.absolutePath != "/") {
            goUp(activeSide)
            return
        }
        @Suppress("DEPRECATION")
        super.onBackPressed()
    }

    private fun toggleFilterBar() {
        filterBar.visibility = if (filterBar.visibility == View.VISIBLE) View.GONE else View.VISIBLE
    }

    private fun activeDir(): File = if (activeSide == 0) leftDir else rightDir

    private fun goUp(side: Int) {
        val d = if (side == 0) leftDir else rightDir
        val p = d.parentFile ?: return
        if (side == 0) leftDir = p else rightDir = p
        refreshPane(side)
        updateActiveHighlight()
    }

    private fun refreshBoth() {
        refreshPane(0)
        refreshPane(1)
        activeSubTitle.text = activeDir().absolutePath
    }

    private fun refreshPane(side: Int) {
        val dir = if (side == 0) leftDir else rightDir
        val pathView = if (side == 0) leftPathView else rightPathView
        val meta = if (side == 0) leftMetaView else rightMetaView
        val adapter = if (side == 0) leftAdapter else rightAdapter
        pathView.text = dir.absolutePath
        io.execute {
            val raw = dir.listFiles()?.toList().orEmpty()
                .filter { filterQuery.isEmpty() || it.name.lowercase(Locale.ROOT).contains(filterQuery) }
            val sorted = raw.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
            val items = mutableListOf<File>()
            if (dir.parentFile != null) items.add(File(dir, ".."))
            items.addAll(sorted)
            runOnUiThread {
                meta.text = "${sorted.size}"
                adapter.submit(items)
            }
        }
    }

    private fun promptDrawer() {
        val ext = Environment.getExternalStorageDirectory()
        val items = arrayOf(
            "Internal Storage (${ext.absolutePath})",
            "Downloads",
            "Root ( / )",
            "/system",
            "Extract Installed Apps (APK)",
            "Compare Folders (Left vs Right)",
            "Find Duplicate Files (Rust)",
            "Batch Rename Files (Rust)",
            "Color Picker (ARGB / XML)",
            "Floating Activity Overlay",
            "Terminal / Shell Runner",
            "Switch Theme (5 Modes)"
        )
        AlertDialog.Builder(this)
            .setTitle("Rust Manager Menu")
            .setItems(items) { _, i ->
                when (i) {
                    0 -> navigateTo(ext)
                    1 -> navigateTo(File(ext, "Download"))
                    2 -> navigateTo(File("/"))
                    3 -> navigateTo(File("/system"))
                    4 -> promptInstalledApps()
                    5 -> compareFolders()
                    6 -> runAsync("Duplicates: ${activeDir().name}") { RustCore.findDuplicates(activeDir(), 200) ?: "Failed" }
                    7 -> promptBatchRename(activeDir())
                    8 -> promptColorPicker()
                    9 -> toggleFloatingOverlay()
                    10 -> promptTerminal()
                    11 -> promptTheme()
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun navigateTo(dir: File) {
        if (!dir.exists()) return
        if (activeSide == 0) leftDir = dir else rightDir = dir
        refreshPane(activeSide)
        updateActiveHighlight()
    }

    private fun promptTools() {
        val dir = activeDir()
        val items = arrayOf(
            "Layout Inspector (Pure Rust)",
            "Deep Search Inside Files (Rust SIMD)",
            "Compare Folders (Left vs Right)",
            "Find Duplicate Files (Rust)",
            "Batch Rename Files (Rust)",
            "Folder Size (Rust)",
            "Compress Active Folder → ZIP (Rust)",
            "Color Picker (ARGB → XML)",
            "Terminal / Shell Runner"
        )
        AlertDialog.Builder(this)
            .setTitle("Rust Tools (${dir.name})")
            .setItems(items) { _, i ->
                when (i) {
                    0 -> promptLayoutInspector()
                    1 -> promptSearch()
                    2 -> compareFolders()
                    3 -> runAsync("Duplicates: ${dir.name}") { RustCore.findDuplicates(dir, 200) ?: "Failed" }
                    4 -> promptBatchRename(dir)
                    5 -> showActiveDirSize()
                    6 -> {
                        val out = File(dir.parentFile ?: dir, dir.name + ".zip")
                        runAsync("ZIP: ${out.name}") { RustCore.createZip(dir, out) ?: "Failed" }
                    }
                    7 -> promptColorPicker()
                    8 -> promptTerminal()
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun compareFolders() {
        io.execute {
            val l = leftDir.listFiles()?.map { it.name }?.toSet().orEmpty()
            val r = rightDir.listFiles()?.map { it.name }?.toSet().orEmpty()
            val all = (l + r).sorted()
            val sb = StringBuilder("=== Compare ===\nL: ${leftDir.absolutePath}\nR: ${rightDir.absolutePath}\n\n")
            for (n in all) {
                val tag = when {
                    n in l && n in r -> "BOTH      "
                    n in l -> "ONLY LEFT "
                    else -> "ONLY RIGHT"
                }
                sb.append("[$tag] $n\n")
            }
            runOnUiThread { showReport("Folder Compare", sb.toString()) }
        }
    }

    private fun promptInstalledApps() {
        AlertDialog.Builder(this)
            .setTitle("Extract Installed App APK")
            .setItems(arrayOf("User Apps", "System Apps")) { _, which ->
                val wantSys = which == 1
                io.execute {
                    val pm = packageManager
                    val apps = pm.getInstalledApplications(0)
                        .filter { ((it.flags and ApplicationInfo.FLAG_SYSTEM) != 0) == wantSys }
                        .sortedBy { pm.getApplicationLabel(it).toString().lowercase(Locale.ROOT) }
                    val labels = apps.map { "${pm.getApplicationLabel(it)} (${it.packageName})" }.toTypedArray()
                    runOnUiThread {
                        AlertDialog.Builder(this)
                            .setTitle(if (wantSys) "System Apps (${apps.size})" else "User Apps (${apps.size})")
                            .setItems(labels) { _, i ->
                                val info = apps[i]
                                val srcApk = File(info.sourceDir)
                                val dst = File(activeDir(), "${info.packageName}.apk")
                                io.execute {
                                    val ok = runCatching { srcApk.copyTo(dst, overwrite = true) }.isSuccess
                                    runOnUiThread {
                                        refreshBoth()
                                        Toast.makeText(this, if (ok) "Extracted ${dst.name}" else "Extract failed", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            }
                            .setNegativeButton("Close", null)
                            .show()
                    }
                }
            }
            .show()
    }

    private fun promptColorPicker() {
        val inp = EditText(this).apply {
            hint = "Hex e.g. #FF4FC3F7 or #4FC3F7"
            setText("#FF4FC3F7")
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Color Picker / Android XML")
            .setView(inp)
            .setPositiveButton("Convert") { _, _ ->
                val raw = inp.text.toString().trim().removePrefix("#").uppercase(Locale.ROOT)
                val argb = if (raw.length == 6) "FF$raw" else raw.padStart(8, '0').take(8)
                val rgb = argb.substring(2)
                showReport("Color Values", "ARGB: #$argb\nRGB : #$rgb\nXML : <color name=\"custom\">#$argb</color>\nKt  : Color.parseColor(\"#$argb\")")
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptTerminal() {
        val inp = EditText(this).apply {
            hint = "Command e.g. ls -la, pwd, uname -a"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Terminal (${activeDir().name})")
            .setView(inp)
            .setPositiveButton("Run") { _, _ ->
                val cmd = inp.text.toString().trim()
                if (cmd.isEmpty()) return@setPositiveButton
                runAsync("$ $cmd") {
                    runCatching {
                        val proc = ProcessBuilder("sh", "-c", cmd)
                            .directory(activeDir())
                            .redirectErrorStream(true)
                            .start()
                        val out = proc.inputStream.bufferedReader().readText()
                        val code = proc.waitFor()
                        "$out\n[exit=$code]"
                    }.getOrElse { "Error: ${it.message}" }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptPropsChmod(f: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val infoTv = TextView(this).apply {
            text = "Path: ${f.absolutePath}\nSize: ${formatSize(f.length())} (${f.length()} B)\n"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            typeface = Typeface.MONOSPACE
        }
        val cbR = CheckBox(this).apply { text = "Readable"; isChecked = f.canRead() }
        val cbW = CheckBox(this).apply { text = "Writable"; isChecked = f.canWrite() }
        val cbX = CheckBox(this).apply { text = "Executable"; isChecked = f.canExecute() }
        box.addView(infoTv); box.addView(cbR); box.addView(cbW); box.addView(cbX)
        AlertDialog.Builder(this)
            .setTitle("Properties: ${f.name}")
            .setView(box)
            .setPositiveButton("Apply") { _, _ ->
                f.setReadable(cbR.isChecked, false)
                f.setWritable(cbW.isChecked, false)
                f.setExecutable(cbX.isChecked, false)
                Toast.makeText(this, "Permissions updated", Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton("Hashes (Rust)") { _, _ ->
                if (f.isFile) runAsync("Hash: ${f.name}") { RustCore.hashAll(f) ?: "Failed" }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptSignApk(apk: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val keyInp = EditText(this).apply { hint = "Optional: PKCS#8 key (.der) path"; setSingleLine(true) }
        val certInp = EditText(this).apply { hint = "Optional: X.509 cert (.der) path"; setSingleLine(true) }
        box.addView(keyInp); box.addView(certInp)
        AlertDialog.Builder(this)
            .setTitle("Sign APK V1+V2+V3 (Pure Rust)")
            .setView(box)
            .setPositiveButton("1-Click Auto-Sign") { _, _ ->
                val out = File(apk.parentFile, apk.nameWithoutExtension + "_signed.apk")
                runAsync("Auto-Sign: ${apk.name}") {
                    val r = RustCore.signApkAuto(apk, out) ?: "Signing failed"
                    runOnUiThread { refreshBoth() }
                    "$r\nOutput: ${out.absolutePath}"
                }
            }
            .setNeutralButton("Use Custom .der") { _, _ ->
                val kf = File(keyInp.text.toString().trim())
                val cf = File(certInp.text.toString().trim())
                val out = File(apk.parentFile, apk.nameWithoutExtension + "_signed.apk")
                runAsync("Sign: ${apk.name}") {
                    if (!kf.isFile || !cf.isFile) {
                        "Key or certificate .der file not found."
                    } else if (RustCore.isAvailable) {
                        val r = RustCore.nativeSignApkV123(apk.absolutePath, kf.absolutePath, cf.absolutePath, out.absolutePath)
                            ?: "Signing failed"
                        runOnUiThread { refreshBoth() }
                        r
                    } else "Rust core unavailable"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptBatchRename(dir: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val find = EditText(this).apply { hint = "Find text (optional)"; setSingleLine(true) }
        val repl = EditText(this).apply { hint = "Replace with"; setSingleLine(true) }
        val pre = EditText(this).apply { hint = "Prefix (optional)"; setSingleLine(true) }
        val suf = EditText(this).apply { hint = "Suffix (optional)"; setSingleLine(true) }
        box.addView(find); box.addView(repl); box.addView(pre); box.addView(suf)
        AlertDialog.Builder(this)
            .setTitle("Batch Rename (${dir.name})")
            .setView(box)
            .setPositiveButton("Apply") { _, _ ->
                runAsync("Batch Rename") {
                    val res = RustCore.batchRename(dir, find.text.toString(), repl.text.toString(),
                        pre.text.toString(), suf.text.toString()) ?: "Failed"
                    runOnUiThread { refreshBoth() }
                    res
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptNewItem() {
        val input = EditText(this).apply { hint = "Name..."; setSingleLine(true) }
        AlertDialog.Builder(this)
            .setTitle("Create in ${activeDir().name}")
            .setView(input)
            .setPositiveButton("Folder") { _, _ ->
                val n = input.text.toString().trim()
                if (n.isNotEmpty()) { File(activeDir(), n).mkdirs(); refreshBoth() }
            }
            .setNeutralButton("File") { _, _ ->
                val n = input.text.toString().trim()
                if (n.isNotEmpty()) { runCatching { File(activeDir(), n).createNewFile() }; refreshBoth() }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun onFileClick(side: Int, f: File) {
        setActive(side)
        if (multiSelect && f.name != "..") {
            val p = f.absolutePath
            if (!selectedPaths.add(p)) selectedPaths.remove(p)
            refreshPane(side)
            return
        }
        if (f.name == "..") { goUp(side); return }
        if (f.isDirectory) {
            if (side == 0) leftDir = f else rightDir = f
            refreshPane(side)
            updateActiveHighlight()
            return
        }
        val lower = f.name.lowercase(Locale.ROOT)
        when {
            lower.endsWith(".apk") || lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm") -> showApkMenu(f)
            lower.endsWith(".so") -> showSoMenu(f)
            lower.endsWith(".dex") -> showDexClasses(f)
            lower.endsWith(".arsc") -> showArscMenu(f)
            lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".webp") || lower.endsWith(".gif") -> showImagePreview(f)
            lower.endsWith(".mp4") || lower.endsWith(".mkv") || lower.endsWith(".webm") || lower.endsWith(".3gp")
                || lower.endsWith(".mp3") || lower.endsWith(".wav") || lower.endsWith(".m4a") || lower.endsWith(".ogg") -> showMediaPlayer(f)
            lower.endsWith(".ttf") || lower.endsWith(".otf") -> showFontPreview(f)
            lower.endsWith(".xml") -> openEditor(f, isAxml = lower.endsWith("androidmanifest.xml"))
            else -> openEditor(f, isAxml = false)
        }
    }

    private fun onFileLongClick(side: Int, f: File): Boolean {
        if (f.name == "..") return false
        setActive(side)
        val otherDir = if (side == 0) rightDir else leftDir
        val cmpLabel = if (compareFileA == null) "Mark for Diff Compare (Rust)" else "Diff vs ${compareFileA?.name} (Rust)"
        val opts = arrayOf(
            "Open",
            "Hex View (Rust)",
            "Properties & Chmod",
            cmpLabel,
            "Copy to ${otherDir.name}",
            "Move to ${otherDir.name}",
            "Rename",
            "Delete",
            "Extract ZIP (Rust)",
            "Compress → ZIP (Rust)"
        )
        AlertDialog.Builder(this)
            .setTitle(f.name)
            .setItems(opts) { _, idx ->
                when (idx) {
                    0 -> onFileClick(side, f)
                    1 -> if (f.isFile) runAsync("Hex: ${f.name}") { RustCore.hexDump(f, 0L, 16384) ?: "Empty/failed" }
                    2 -> promptPropsChmod(f)
                    3 -> if (f.isFile) {
                        val first = compareFileA
                        if (first == null) {
                            compareFileA = f
                            Toast.makeText(this, "Marked ${f.name} — long-press 2nd file to compare!", Toast.LENGTH_SHORT).show()
                        } else {
                            compareFileA = null
                            runAsync("Diff: ${first.name} vs ${f.name}") {
                                RustCore.diffFiles(first, f) ?: "Diff failed"
                            }
                        }
                    }
                    4 -> io.execute {
                        runCatching { f.copyRecursively(File(otherDir, f.name), overwrite = true) }
                        runOnUiThread { refreshBoth(); Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show() }
                    }
                    5 -> io.execute {
                        val dst = File(otherDir, f.name)
                        if (!f.renameTo(dst)) runCatching { f.copyRecursively(dst, overwrite = true); f.deleteRecursively() }
                        runOnUiThread { refreshBoth(); Toast.makeText(this, "Moved", Toast.LENGTH_SHORT).show() }
                    }
                    6 -> {
                        val inp = EditText(this).apply { setText(f.name); setSingleLine(true) }
                        AlertDialog.Builder(this)
                            .setTitle("Rename")
                            .setView(inp)
                            .setPositiveButton("OK") { _, _ ->
                                val n = inp.text.toString().trim()
                                if (n.isNotEmpty()) { f.renameTo(File(f.parentFile, n)); refreshBoth() }
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                    7 -> AlertDialog.Builder(this)
                        .setTitle("Delete ${f.name}?")
                        .setPositiveButton("Delete") { _, _ ->
                            io.execute { f.deleteRecursively(); runOnUiThread { refreshBoth() } }
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                    8 -> if (f.isFile) {
                        val outDir = File(f.parentFile, f.nameWithoutExtension)
                        val lower = f.name.lowercase(Locale.ROOT)
                        val isExtra = lower.endsWith(".tar") || lower.endsWith(".tgz") || lower.endsWith(".tar.gz")
                            || lower.endsWith(".tar.xz") || lower.endsWith(".txz") || lower.endsWith(".xz") || lower.endsWith(".gz")
                            || lower.endsWith(".7z") || lower.endsWith(".zst") || lower.endsWith(".zstd") || lower.endsWith(".rar")
                        runAsync("Extract: ${f.name}") {
                            if (isExtra) RustCore.extractExtraArchive(f, outDir) ?: "Failed"
                            else RustCore.extractZip(f, outDir) ?: "Failed"
                        }
                    }
                    9 -> {
                        val outZip = File(f.parentFile, f.nameWithoutExtension + ".zip")
                        runAsync("ZIP: ${outZip.name}") { RustCore.createZip(f, outZip) ?: "Failed" }
                    }
                }
            }
            .setNegativeButton("Close", null)
            .show()
        return true
    }

    private fun showSoMenu(so: File) {
        AlertDialog.Builder(this)
            .setTitle(so.name)
            .setItems(arrayOf(
                "Inspect ELF Symbols / Sections / Strings (Rust)",
                "ARM64 Disassembly (Pure Rust)",
                "ARM32 Disassembly (Pure Rust)",
                "Patch Hex Bytes in .so (Pure Rust)",
                "Hex View (Rust)"
            )) { _, which ->
                when (which) {
                    0 -> runAsync(so.name) { RustCore.inspectElf(so) ?: "ELF inspect failed." }
                    1 -> promptArmDisasm(so, isArm64 = true)
                    2 -> promptArmDisasm(so, isArm64 = false)
                    3 -> promptPatchBytes(so)
                    4 -> runAsync("Hex: ${so.name}") { RustCore.hexDump(so, 0L, 16384) ?: "Empty/failed" }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptArmDisasm(so: File, isArm64: Boolean) {
        val label = if (isArm64) "ARM64" else "ARM32"
        val inp = EditText(this).apply { hint = "Start offset hex (e.g. 0x1000 or 0)"; setText("0x0"); setSingleLine(true) }
        AlertDialog.Builder(this)
            .setTitle("$label Disasm: ${so.name}")
            .setView(inp)
            .setPositiveButton("Disassemble") { _, _ ->
                val raw = inp.text.toString().trim().removePrefix("0x").removePrefix("0X")
                val off = raw.toLongOrNull(16) ?: 0L
                runAsync("$label @ 0x${off.toString(16).uppercase()}") {
                    (if (isArm64) RustCore.disasmArm64(so, off, 256) else RustCore.disasmArm32(so, off, 256)) ?: "Failed"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptPatchBytes(file: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val offInp = EditText(this).apply { hint = "Hex offset e.g. 0x12A400"; setSingleLine(true) }
        val hexInp = EditText(this).apply { hint = "Hex bytes e.g. 20 00 80 52 C0 03 5F D6"; setSingleLine(true) }
        box.addView(offInp); box.addView(hexInp)
        AlertDialog.Builder(this)
            .setTitle("Patch Bytes: ${file.name}")
            .setView(box)
            .setPositiveButton("Patch") { _, _ ->
                val rawOff = offInp.text.toString().trim().removePrefix("0x").removePrefix("0X")
                val off = rawOff.toLongOrNull(16) ?: return@setPositiveButton
                val hex = hexInp.text.toString().trim()
                runAsync("Patch: ${file.name}") {
                    RustCore.patchBytes(file, off, hex) ?: "Patch failed"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showApkMenu(apk: File) {
        val lower = apk.name.lowercase(Locale.ROOT)
        val isBundle = lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm")
        val actions = mutableListOf(
            "Quick Manifest (Rust)",
            "PairIP / Split Protection Audit (Rust)",
            "Sanitize Split & Stamp Flags (Rust)",
            "Verify Signature V1/V2/V3 (Rust)",
            "Sign APK V1+V2+V3 (Rust)",
            "Clone APK / Rename Package (Rust)",
            "ZipAlign 16KB / 4B (Rust)",
            "16KB ELF Alignment Audit (Rust)",
            "Scan DEX Summary (Rust)",
            "Index DEX Classes (Rust)",
            "ARSC Summary (Rust)",
            "Detect Game Engines (Rust)",
            "Hash MD5/SHA1/SHA256/CRC32 (Rust)"
        )
        if (isBundle) actions.add(0, "AntiSplit → Single APK (Pure Rust)")

        AlertDialog.Builder(this)
            .setTitle(apk.name)
            .setItems(actions.toTypedArray()) { _, idx ->
                val c = actions[idx]
                when {
                    c.startsWith("AntiSplit") -> runAntiSplit(apk)
                    c.startsWith("Quick Manifest") -> runAsync(apk.name) { RustCore.readManifest(apk) ?: "Unavailable" }
                    c.startsWith("PairIP / Split") -> runAsync("Protection Audit: ${apk.name}") {
                        RustCore.auditApkProtection(apk) ?: "Audit failed"
                    }
                    c.startsWith("Sanitize Split") -> {
                        val out = File(apk.parentFile, apk.nameWithoutExtension + "_clean.apk")
                        runAsync("Sanitize: ${apk.name}") {
                            val r = RustCore.cleanProtectedSplit(apk, out) ?: "Sanitize failed"
                            runOnUiThread { refreshBoth() }
                            "$r\nOutput: ${out.absolutePath}\nNext: Run 1-Click Auto-Sign before installing."
                        }
                    }
                    c.startsWith("Verify Signature") -> runAsync(apk.name) { RustCore.verifyApk(apk) ?: "Unavailable" }
                    c.startsWith("Sign APK") -> promptSignApk(apk)
                    c.startsWith("Clone APK") -> promptCloneApk(apk)
                    c.startsWith("ZipAlign") -> {
                        val out = File(apk.parentFile, apk.nameWithoutExtension + "_aligned.apk")
                        runAsync("ZipAlign") { RustCore.zipAlign(apk, out) ?: "Failed" }
                    }
                    c.startsWith("16KB ELF") -> runAsync("16KB Audit") { RustCore.audit16Kb(apk) ?: "No issues / unavailable" }
                    c.startsWith("Scan DEX") -> runAsync("DEX Summary") { RustCore.scanDex(apk) ?: "Unavailable" }
                    c.startsWith("Index DEX") -> runAsync("DEX Classes") { RustCore.indexDexClasses(apk, 2000) ?: "Unavailable" }
                    c.startsWith("ARSC Summary") -> runAsync("ARSC") { RustCore.arscSummary(apk) ?: "Unavailable" }
                    c.startsWith("Detect Game") -> runAsync("Engine Scan") { RustCore.scanEngines(apk) ?: "No engines detected." }
                    c.startsWith("Hash") -> runAsync("Hashes") { RustCore.hashAll(apk) ?: "Unavailable" }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun toggleFloatingOverlay() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(this)) {
            Toast.makeText(this, "Grant 'Display over other apps' permission", Toast.LENGTH_LONG).show()
            runCatching {
                startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
            }
            return
        }
        startService(Intent(this, FloatingOverlayService::class.java))
        Toast.makeText(this, "Floating Overlay started", Toast.LENGTH_SHORT).show()
    }

    private fun promptLayoutInspector() {
        val status = if (LayoutInspectorService.isConnected) "ON" else "OFF"
        val items = arrayOf(
            "Capture Active Screen (Service: $status)",
            "Enable Accessibility Service",
            "Inspect XML / Layout File in Active Folder",
            "Hit-Test Last Capture at (X, Y) (Rust)",
            "Class & Resource Stats (Last Capture)"
        )
        AlertDialog.Builder(this)
            .setTitle("Advanced Layout Inspector (Rust)")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        if (!LayoutInspectorService.isConnected) {
                            Toast.makeText(this, "Enable Rust Manager Layout Inspector in Accessibility first", Toast.LENGTH_LONG).show()
                            runCatching { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                            return@setItems
                        }
                        runAsync("Layout Hierarchy (Rust)") {
                            val xml = LayoutInspectorService.captureActiveXml()
                                ?: return@runAsync "Could not capture active window."
                            lastLayoutXml = xml
                            RustCore.parseLayoutHierarchy(xml) ?: "Rust parser unavailable."
                        }
                    }
                    1 -> runCatching { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                    2 -> {
                        val xmlFiles = activeDir().listFiles()
                            ?.filter { it.isFile && it.name.lowercase(Locale.ROOT).endsWith(".xml") }
                            ?.sortedBy { it.name.lowercase(Locale.ROOT) }
                            .orEmpty()
                        if (xmlFiles.isEmpty()) {
                            Toast.makeText(this, "No .xml files in ${activeDir().name}", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        AlertDialog.Builder(this)
                            .setTitle("Select Layout XML")
                            .setItems(xmlFiles.map { it.name }.toTypedArray()) { _, idx ->
                                val f = xmlFiles[idx]
                                runAsync("Layout: ${f.name}") {
                                    val xml = RustCore.decodeAxml(f) ?: runCatching { f.readText() }.getOrDefault("")
                                    lastLayoutXml = xml
                                    RustCore.parseLayoutHierarchy(xml) ?: "Failed to parse XML."
                                }
                            }
                            .setNegativeButton("Close", null)
                            .show()
                    }
                    3 -> {
                        val xml = lastLayoutXml
                        if (xml.isNullOrEmpty()) {
                            Toast.makeText(this, "Capture a screen or load an XML first", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        val box = LinearLayout(this).apply {
                            orientation = LinearLayout.VERTICAL
                            setPadding(dp(16), dp(8), dp(16), dp(8))
                        }
                        val xInp = EditText(this).apply { hint = "X coordinate (px)"; setText("540"); setSingleLine(true) }
                        val yInp = EditText(this).apply { hint = "Y coordinate (px)"; setText("960"); setSingleLine(true) }
                        box.addView(xInp); box.addView(yInp)
                        AlertDialog.Builder(this)
                            .setTitle("Hit-Test (X, Y)")
                            .setView(box)
                            .setPositiveButton("Find Node") { _, _ ->
                                val x = xInp.text.toString().trim().toIntOrNull() ?: 0
                                val y = yInp.text.toString().trim().toIntOrNull() ?: 0
                                runAsync("Hit-Test ($x, $y)") {
                                    RustCore.findLayoutNodeAt(xml, x, y) ?: "Node lookup failed."
                                }
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                    4 -> {
                        val xml = lastLayoutXml
                        if (xml.isNullOrEmpty()) {
                            Toast.makeText(this, "Capture a screen or load an XML first", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        runAsync("Layout Stats (Rust)") {
                            RustCore.layoutStats(xml) ?: "Stats failed."
                        }
                    }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private var lastLayoutXml: String? = null

    private fun promptCloneApk(apk: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val oldInp = EditText(this).apply { hint = "Original package (e.g. com.example.app)"; setSingleLine(true) }
        val newInp = EditText(this).apply { hint = "New package (e.g. com.example.app2)"; setSingleLine(true) }
        box.addView(oldInp); box.addView(newInp)
        AlertDialog.Builder(this)
            .setTitle("Clone APK (Pure Rust)")
            .setView(box)
            .setPositiveButton("Clone") { _, _ ->
                val oldPkg = oldInp.text.toString().trim()
                val newPkg = newInp.text.toString().trim()
                val outApk = File(apk.parentFile, apk.nameWithoutExtension + "_clone.apk")
                runAsync("Clone: ${apk.name}") {
                    RustCore.cloneApk(apk, oldPkg, newPkg, outApk) ?: "Clone failed"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun runAntiSplit(bundle: File) {
        Toast.makeText(this, "AntiSplit running in pure Rust...", Toast.LENGTH_SHORT).show()
        io.execute {
            val tmp = File(cacheDir, "rs_merge_${System.nanoTime()}")
            tmp.mkdirs()
            val ext = RustCore.extractZip(bundle, tmp)
            val apks = tmp.walkTopDown().filter { it.isFile && it.name.lowercase(Locale.ROOT).endsWith(".apk") }.toMutableList()
            val baseIdx = apks.indexOfFirst { it.name.equals("base.apk", ignoreCase = true) }
                .takeIf { it >= 0 }
                ?: apks.indexOfFirst {
                    val n = it.name.lowercase(Locale.ROOT)
                    !n.startsWith("config.") && !n.startsWith("split_config.")
                }
            if (baseIdx > 0) {
                val b = apks.removeAt(baseIdx)
                apks.add(0, b)
            }
            val outApk = File(bundle.parentFile, bundle.nameWithoutExtension + "_rust_merged.apk")
            val res = if (apks.size >= 2) RustCore.mergeSplits(apks, outApk) else "No split APKs found ($ext)"
            tmp.deleteRecursively()
            runOnUiThread { refreshBoth(); showReport("AntiSplit Result", "$res\nOutput: ${outApk.absolutePath}") }
        }
    }

    private fun showDexClasses(dex: File) {
        io.execute {
            val raw = RustCore.indexDexClasses(dex, 500) ?: "No classes."
            val lines = raw.lineSequence().filter { it.isNotBlank() }.take(200).toList()
            runOnUiThread {
                AlertDialog.Builder(this)
                    .setTitle("${dex.name} (${lines.size})")
                    .setItems(lines.toTypedArray()) { _, i ->
                        val desc = lines[i].split('\t').getOrNull(1) ?: return@setItems
                        startActivity(Intent(this, EditorActivity::class.java).apply {
                            putExtra(EditorActivity.EXTRA_PATH, dex.absolutePath)
                            putExtra(EditorActivity.EXTRA_TITLE, desc.substringAfterLast('/').removeSuffix(";"))
                            putExtra(EditorActivity.EXTRA_CLASS_DESC, desc)
                        })
                    }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }

    private fun showArscMenu(arsc: File) {
        AlertDialog.Builder(this)
            .setTitle(arsc.name)
            .setItems(arrayOf("Browse ARSC Tree (Rust)", "Read ARSC Details (Rust)", "Replace String & Rebuild (Rust)")) { _, which ->
                if (which == 0) {
                    io.execute {
                        val raw = RustCore.arscDetails(arsc) ?: "Failed to parse ARSC"
                        val nodes = raw.lineSequence().filter { it.isNotBlank() }.toList().toTypedArray()
                        runOnUiThread {
                            AlertDialog.Builder(this)
                                .setTitle("ARSC Tree: ${arsc.name}")
                                .setItems(nodes) { _, _ ->
                                    promptArscReplace(arsc)
                                }
                                .setNegativeButton("Close", null)
                                .show()
                        }
                    }
                } else if (which == 1) {
                    runAsync(arsc.name) { RustCore.arscDetails(arsc) ?: "Failed" }
                } else {
                    promptArscReplace(arsc)
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptArscReplace(arsc: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val find = EditText(this).apply { hint = "Find text" }
        val repl = EditText(this).apply { hint = "Replace with" }
        box.addView(find); box.addView(repl)
        AlertDialog.Builder(this)
            .setTitle("Replace ARSC String")
            .setView(box)
            .setPositiveButton("Rebuild") { _, _ ->
                val out = File(arsc.parentFile, arsc.nameWithoutExtension + "_patched.arsc")
                runAsync("ARSC Rebuild") {
                    RustCore.replaceArsc(arsc, find.text.toString(), repl.text.toString(), out) ?: "Failed"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptSearch() {
        val input = EditText(this).apply { hint = "Fast Rust SIMD search inside files..."; setSingleLine(true) }
        AlertDialog.Builder(this)
            .setTitle("Rust Deep Search (${activeDir().name})")
            .setView(input)
            .setPositiveButton("Search") { _, _ ->
                val q = input.text.toString()
                if (q.isEmpty()) return@setPositiveButton
                val dir = activeDir()
                runAsync("Search: $q") {
                    RustCore.searchDir(dir, q, true, false, 300)?.ifEmpty { "No matches found." } ?: "Search unavailable."
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptTheme() {
        val themes = AppTheme.entries.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Choose Theme (5 Modes)")
            .setItems(themes.map { it.label }.toTypedArray()) { _, i ->
                AppTheme.switchTo(this, themes[i])
            }
            .show()
    }

    private fun showActiveDirSize() {
        val dir = activeDir()
        io.execute {
            val bytes = RustCore.dirSize(dir)
            val txt = if (bytes >= 0) "${dir.name}: ${formatSize(bytes)} ($bytes B)" else "Unavailable"
            runOnUiThread { Toast.makeText(this, txt, Toast.LENGTH_LONG).show() }
        }
    }

    private fun openEditor(file: File, isAxml: Boolean) {
        startActivity(Intent(this, EditorActivity::class.java).apply {
            putExtra(EditorActivity.EXTRA_PATH, file.absolutePath)
            putExtra(EditorActivity.EXTRA_TITLE, file.name)
            putExtra(EditorActivity.EXTRA_IS_AXML, isAxml)
        })
    }

    private fun runAsync(title: String, block: () -> String) {
        Toast.makeText(this, "$title...", Toast.LENGTH_SHORT).show()
        io.execute {
            val out = block()
            runOnUiThread { showReport(title, out) }
        }
    }

    private fun showReport(title: String, text: String) {
        startActivity(Intent(this, EditorActivity::class.java).apply {
            putExtra(EditorActivity.EXTRA_TITLE, title)
            putExtra(EditorActivity.EXTRA_TEXT, text)
        })
    }

    private fun ensureStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (!Environment.isExternalStorageManager()) {
                runCatching {
                    startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:$packageName")))
                }
            }
        } else if (ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE)
            != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 101)
        }
    }

    private fun topBtn(label: String, color: Int, onClick: () -> Unit): Button =
        Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(color)
            setBackgroundColor(0)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            minWidth = 0; minimumWidth = 0
            setPadding(dp(8), 0, dp(8), 0)
            setOnClickListener { onClick() }
        }

    private fun bottomBtn(icon: String, label: String, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(TextView(this@MainActivity).apply {
                text = icon
                setTextColor(mutedColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                gravity = Gravity.CENTER
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                setTextColor(mutedColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                gravity = Gravity.CENTER
            })
            setOnClickListener { onClick() }
        }

    private fun divider(color: Int) = View(this).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
    }

    private fun weight1() = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return DecimalFormat("0.#").format(kb) + " KB"
        val mb = kb / 1024.0
        if (mb < 1024) return DecimalFormat("0.#").format(mb) + " MB"
        return DecimalFormat("0.##").format(mb / 1024.0) + " GB"
    }

    override fun onDestroy() {
        io.shutdownNow()
        super.onDestroy()
    }

    private inner class FileAdapter(private val side: Int) : RecyclerView.Adapter<FileVH>() {
        private var items: List<File> = emptyList()
        fun submit(list: List<File>) { items = list; notifyDataSetChanged() }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): FileVH {
            val row = LinearLayout(parent.context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(7), dp(6), dp(6), dp(6))
                layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
            val badge = TextView(parent.context).apply {
                gravity = Gravity.CENTER
                setTextColor(Color.WHITE)
                typeface = Typeface.DEFAULT_BOLD
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
                layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply { marginEnd = dp(8) }
            }
            val col = LinearLayout(parent.context).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val name = TextView(parent.context).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setSingleLine(true)
                ellipsize = TextUtils.TruncateAt.MIDDLE
            }
            val meta = TextView(parent.context).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                typeface = Typeface.MONOSPACE
                setTextColor(mutedColor)
            }
            col.addView(name); col.addView(meta)
            row.addView(badge); row.addView(col)
            return FileVH(row, badge, name, meta)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: FileVH, position: Int) {
            val f = items[position]
            val lower = f.name.lowercase(Locale.ROOT)
            val (tag, colHex) = when {
                f.name == ".." -> ".." to "#546E7A"
                f.isDirectory -> "DIR" to "#FFB74D"
                lower.endsWith(".apk") || lower.endsWith(".apks") || lower.endsWith(".xapk") -> "APK" to "#4CAF50"
                lower.endsWith(".dex") -> "DEX" to "#29B6F6"
                lower.endsWith(".arsc") -> "ARS" to "#AB47BC"
                lower.endsWith(".xml") -> "XML" to "#FF7043"
                lower.endsWith(".so") -> "SO" to "#EF5350"
                lower.endsWith(".zip") || lower.endsWith(".7z") || lower.endsWith(".rar") -> "ZIP" to "#26C6DA"
                lower.endsWith(".sh") -> "SH" to "#66BB6A"
                else -> "TXT" to "#607D8B"
            }
            holder.badge.text = tag
            holder.badge.background = GradientDrawable().apply {
                setColor(Color.parseColor(colHex))
                cornerRadius = dp(6).toFloat()
            }
            holder.name.text = if (f.name == "..") ".." else f.name
            holder.name.setTextColor(if (f.name == "..") mutedColor else fgColor)
            holder.meta.text = if (f.name == "..") {
                "Parent directory"
            } else if (f.isDirectory) {
                dateFmt.format(Date(f.lastModified()))
            } else {
                "${formatSize(f.length())}  ${dateFmt.format(Date(f.lastModified()))}"
            }
            val isSel = selectedPaths.contains(f.absolutePath)
            holder.itemView.setBackgroundColor(if (isSel) Color.parseColor("#334FC3F7") else Color.TRANSPARENT)
            holder.itemView.setOnClickListener { onFileClick(side, f) }
            holder.itemView.setOnLongClickListener { onFileLongClick(side, f) }
        }
    }

    private class FileVH(v: View, val badge: TextView, val name: TextView, val meta: TextView) : RecyclerView.ViewHolder(v)
}
