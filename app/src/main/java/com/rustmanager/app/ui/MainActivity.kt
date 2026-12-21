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
import android.widget.ImageView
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
    private lateinit var activeTitleView: TextView
    private lateinit var activeSubTitle: TextView
    private lateinit var leftPathView: TextView
    private lateinit var rightPathView: TextView
    private lateinit var leftChip: LinearLayout
    private lateinit var rightChip: LinearLayout
    private lateinit var leftChipIcon: ImageView
    private lateinit var rightChipIcon: ImageView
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

        // 1. TOP BAR + DUAL-PANE PATH CHIP STRIP (AP Manager activity_main.xml style)
        val topContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(topBarColor)
        }
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(6), dp(2), dp(6), dp(2))
        }
        topBar.addView(iconActionBtn(com.rustmanager.app.R.drawable.ic_mt_menu, fgColor, "Menu") { promptDrawer() })

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(6)
                marginEnd = dp(4)
            }
            setOnClickListener {
                val rootStatus = if (RustCore.isAvailable) RustCore.checkRoot() else "NO .SO"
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
        }
        activeTitleView = TextView(this).apply {
            text = activeDir().name.ifEmpty { "Rust Manager" }
            setTextColor(fgColor)
            typeface = Typeface.DEFAULT_BOLD
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f)
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
        }
        activeSubTitle = TextView(this).apply {
            setTextColor(mutedColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.START
        }
        titleCol.addView(activeTitleView)
        titleCol.addView(activeSubTitle)
        topBar.addView(titleCol)

        topBar.addView(iconActionBtn(com.rustmanager.app.R.drawable.ic_mt_search, fgColor, "Search") { toggleFilterBar() })
        topBar.addView(iconActionBtn(com.rustmanager.app.R.drawable.ic_mt_theme, fgColor, "Theme") { promptTheme() })
        topBar.addView(iconActionBtn(com.rustmanager.app.R.drawable.ic_mt_more, fgColor, "Tools") { promptTools() })
        topContainer.addView(topBar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(48)))

        // Dual-pane path chip strip (28dp tall, AP Manager style)
        val chipRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(6), 0, dp(6), dp(6))
        }
        leftChipIcon = ImageView(this).apply {
            setImageResource(com.rustmanager.app.R.drawable.ic_mt_folder)
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14))
        }
        rightChipIcon = ImageView(this).apply {
            setImageResource(com.rustmanager.app.R.drawable.ic_mt_folder)
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14))
        }
        leftPathView = pathHeaderView(0)
        rightPathView = pathHeaderView(1)
        leftMetaView = metaView()
        rightMetaView = metaView()
        leftChip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), 0, dp(6), 0)
            addView(leftChipIcon)
            addView(leftPathView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(6) })
            addView(leftMetaView)
            setOnClickListener { setActive(0) }
        }
        rightChip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), 0, dp(6), 0)
            addView(rightChipIcon)
            addView(rightPathView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(6) })
            addView(rightMetaView)
            setOnClickListener { setActive(1) }
        }
        chipRow.addView(leftChip, LinearLayout.LayoutParams(0, dp(28), 1f).apply { marginEnd = dp(3) })
        chipRow.addView(rightChip, LinearLayout.LayoutParams(0, dp(28), 1f).apply { marginStart = dp(3) })
        topContainer.addView(chipRow)
        root.addView(topContainer)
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

        // 3. DUAL-PANE EXPLORER (Clean MT Manager / AP Manager split with 1dp center divider)
        val panes = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(surfaceColor)
        }
        leftAdapter = FileAdapter(0)
        rightAdapter = FileAdapter(1)
        leftPane = buildPane(0, leftAdapter)
        rightPane = buildPane(1, rightAdapter)

        panes.addView(leftPane, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f))
        panes.addView(View(this).apply {
            setBackgroundColor(borderColor)
        }, LinearLayout.LayoutParams(dp(1), LinearLayout.LayoutParams.MATCH_PARENT))
        panes.addView(rightPane, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f))
        root.addView(panes, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        // 4. BOTTOM TOOLBAR (48dp — exact HTML .bottombar)
        root.addView(divider(borderColor))
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundColor(topBarColor)
        }
        bottomBar.addView(bottomBtn("+", "New") { promptNewItem() }, weight1())
        bottomBar.addView(bottomBtn("✓", "Select") { toggleMultiSelect() }, weight1())
        bottomBar.addView(bottomBtn("★", "Marks") { promptBookmarks() }, weight1())
        bottomBar.addView(bottomBtn("⇄", "Sync") {
            if (activeSide == 0) rightDir = leftDir else leftDir = rightDir
            refreshBoth()
        }, weight1())
        bottomBar.addView(bottomBtn("⊞", "Apps") { promptInstalledApps() }, weight1())
        bottomBar.addView(bottomBtn(">_", "Term") { promptTerminal() }, weight1())
        bottomBar.addView(bottomBtn("↑", "Up") { goUp(activeSide) }, weight1())
        root.addView(bottomBar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(50)))

        setContentView(root)
        ensureStoragePermission()
        updateActiveHighlight()
        refreshBoth()
    }

    private fun buildPane(side: Int, adapter: FileAdapter): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val rv = RecyclerView(this@MainActivity).apply {
                layoutManager = LinearLayoutManager(this@MainActivity)
                this.adapter = adapter
                setBackgroundColor(surfaceColor)
                addItemDecoration(androidx.recyclerview.widget.DividerItemDecoration(this@MainActivity, LinearLayout.VERTICAL))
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
        val leftAct = activeSide == 0
        leftChip.background = chipBg(leftAct)
        rightChip.background = chipBg(!leftAct)
        leftChipIcon.setColorFilter(if (leftAct) accentColor else mutedColor)
        rightChipIcon.setColorFilter(if (!leftAct) accentColor else mutedColor)
        leftPathView.setTextColor(if (leftAct) fgColor else mutedColor)
        rightPathView.setTextColor(if (!leftAct) fgColor else mutedColor)
        leftPathView.typeface = if (leftAct) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        rightPathView.typeface = if (!leftAct) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        activeTitleView.text = activeDir().name.ifEmpty { "Rust Manager" }
        activeSubTitle.text = activeDir().absolutePath
    }

    private fun chipBg(active: Boolean) = GradientDrawable().apply {
        setColor(if (active) panelColor else Color.TRANSPARENT)
        cornerRadius = dp(6).toFloat()
        setStroke(dp(1), if (active) accentColor else borderColor)
    }

    private fun iconActionBtn(resId: Int, tint: Int, desc: String, onClick: () -> Unit): ImageView =
        ImageView(this).apply {
            setImageResource(resId)
            setColorFilter(tint)
            contentDescription = desc
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            setPadding(dp(9), dp(9), dp(9), dp(9))
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
            val tv = TypedValue()
            if (theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, tv, true)) {
                setBackgroundResource(tv.resourceId)
            }
            setOnClickListener { onClick() }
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
            isArchiveFile(lower) -> showArchiveMenu(f)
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

    private fun isArchiveFile(lower: String): Boolean =
        lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".tar")
            || lower.endsWith(".tgz") || lower.endsWith(".tar.gz") || lower.endsWith(".tar.xz")
            || lower.endsWith(".txz") || lower.endsWith(".xz") || lower.endsWith(".gz")
            || lower.endsWith(".7z") || lower.endsWith(".zst") || lower.endsWith(".zstd")
            || lower.endsWith(".rar")

    private fun isExtraArchive(lower: String): Boolean =
        lower.endsWith(".tar") || lower.endsWith(".tgz") || lower.endsWith(".tar.gz")
            || lower.endsWith(".tar.xz") || lower.endsWith(".txz") || lower.endsWith(".xz")
            || lower.endsWith(".gz") || lower.endsWith(".7z") || lower.endsWith(".zst")
            || lower.endsWith(".zstd") || lower.endsWith(".rar")

    private fun viewArchiveInPane(archive: File) {
        Toast.makeText(this, "Opening ${archive.name}...", Toast.LENGTH_SHORT).show()
        io.execute {
            val safeName = archive.name.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val viewDir = File(cacheDir, "rm_view_$safeName")
            viewDir.deleteRecursively()
            viewDir.mkdirs()
            val lower = archive.name.lowercase(Locale.ROOT)
            val res = if (isExtraArchive(lower)) {
                RustCore.extractExtraArchive(archive, viewDir)
            } else {
                RustCore.extractZip(archive, viewDir)
            }
            runOnUiThread {
                if (viewDir.listFiles().isNullOrEmpty()) {
                    Toast.makeText(this, "Could not open ${archive.name}: ${res ?: "empty"}", Toast.LENGTH_LONG).show()
                } else {
                    navigateTo(viewDir)
                    Toast.makeText(this, "Viewing ${archive.name} (tap Back/Up to return)", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun showArchiveMenu(archive: File) {
        AlertDialog.Builder(this)
            .setTitle(archive.name)
            .setItems(arrayOf(
                "View (Browse Contents in Pane)",
                "Extract Here (Pure Rust)",
                "Search Inside Archive (Rust)",
                "Hex View (Rust)"
            )) { _, which ->
                when (which) {
                    0 -> viewArchiveInPane(archive)
                    1 -> {
                        val outDir = File(archive.parentFile, archive.nameWithoutExtension)
                        val lower = archive.name.lowercase(Locale.ROOT)
                        runAsync("Extract: ${archive.name}") {
                            val r = if (isExtraArchive(lower)) RustCore.extractExtraArchive(archive, outDir)
                            else RustCore.extractZip(archive, outDir)
                            runOnUiThread { refreshBoth() }
                            "${r ?: "Extract failed"}\nOutput: ${outDir.absolutePath}"
                        }
                    }
                    2 -> {
                        val inp = EditText(this).apply { hint = "Search text inside archive..."; setSingleLine(true) }
                        AlertDialog.Builder(this)
                            .setTitle("Search: ${archive.name}")
                            .setView(inp)
                            .setPositiveButton("Search") { _, _ ->
                                val q = inp.text.toString()
                                if (q.isNotEmpty()) runAsync("Search: $q") {
                                    RustCore.searchArchive(archive, q, 300)?.ifEmpty { "No matches." } ?: "Search failed"
                                }
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                    3 -> runAsync("Hex: ${archive.name}") { RustCore.hexDump(archive, 0L, 16384) ?: "Empty/failed" }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun onFileLongClick(side: Int, f: File): Boolean {
        if (f.name == "..") return false
        setActive(side)
        val otherDir = if (side == 0) rightDir else leftDir
        val cmpLabel = if (compareFileA == null) "Mark for Diff Compare (Rust)" else "Diff vs ${compareFileA?.name} (Rust)"
        val opts = mutableListOf(
            "Open",
            "Hex View (Rust)",
            "Properties & Chmod",
            cmpLabel,
            "Copy to ${otherDir.name}",
            "Move to ${otherDir.name}",
            "Rename",
            "Delete",
            "Extract Archive (Rust)",
            "Compress → ZIP (Rust)"
        )
        if (f.isDirectory) {
            opts.add("Build Folder → APK (Pure Rust)")
            opts.add("Build Smali Folder → DEX (Pure Rust)")
        }
        AlertDialog.Builder(this)
            .setTitle(f.name)
            .setItems(opts.toTypedArray()) { _, idx ->
                when (idx) {
                    0 -> onFileClick(side, f)
                    1 -> if (f.isFile) runAsync("Hex: ${f.name}") { RustCore.hexDump(f, 0L, 16384) ?: "Empty/failed" }
                         else Toast.makeText(this, "Hex View works on files only", Toast.LENGTH_SHORT).show()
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
                    } else Toast.makeText(this, "Use Tools → Compare Folders for directories", Toast.LENGTH_SHORT).show()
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
                        runAsync("Extract: ${f.name}") {
                            val r = if (isExtraArchive(lower)) RustCore.extractExtraArchive(f, outDir)
                            else RustCore.extractZip(f, outDir)
                            runOnUiThread { refreshBoth() }
                            "${r ?: "Failed"}\nOutput: ${outDir.absolutePath}"
                        }
                    }
                    9 -> {
                        val outZip = File(f.parentFile, f.nameWithoutExtension + ".zip")
                        runAsync("ZIP: ${outZip.name}") { RustCore.createZip(f, outZip) ?: "Failed" }
                    }
                    10 -> if (f.isDirectory) {
                        val outApk = File(f.parentFile, f.name + "_rebuilt.apk")
                        runAsync("Build APK: ${f.name}") {
                            val r = if (RustCore.isAvailable) RustCore.nativeBuildApkFromDir(f.absolutePath, outApk.absolutePath) else null
                            runOnUiThread { refreshBoth() }
                            "${r ?: "Build failed"}\nOutput: ${outApk.absolutePath}\nNext: Auto-Sign before installing."
                        }
                    }
                    11 -> if (f.isDirectory) {
                        val outDex = File(f.parentFile, f.name + ".dex")
                        runAsync("Build DEX: ${f.name}") {
                            val r = if (RustCore.isAvailable) RustCore.nativeBuildDexFromSmaliDir(f.absolutePath, outDex.absolutePath) else null
                            runOnUiThread { refreshBoth() }
                            "${r ?: "Build failed"}\nOutput: ${outDex.absolutePath}"
                        }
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

        // Load real APK icon/label/version via PackageManager (instant, non-blocking for bundles)
        val pkgInfo = if (!isBundle) {
            runCatching { packageManager.getPackageArchiveInfo(apk.absolutePath, 0) }.getOrNull()
        } else null
        val appInfo = pkgInfo?.applicationInfo?.apply {
            sourceDir = apk.absolutePath
            publicSourceDir = apk.absolutePath
        }
        val appLabel = appInfo?.let { runCatching { packageManager.getApplicationLabel(it).toString() }.getOrNull() }
            ?.takeIf { it.isNotBlank() } ?: apk.nameWithoutExtension
        val appIcon = appInfo?.let { runCatching { packageManager.getApplicationIcon(it) }.getOrNull() }
        val verText = if (isBundle) {
            "Split Bundle  ·  ${formatSize(apk.length())}"
        } else if (pkgInfo != null) {
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode else @Suppress("DEPRECATION") pkgInfo.versionCode.toLong()
            "v${pkgInfo.versionName ?: "?"} ($code)  ·  ${formatSize(apk.length())}"
        } else {
            "APK  ·  ${formatSize(apk.length())}"
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(10))
            setBackgroundColor(surfaceColor)
        }

        // Hero Card (AP Manager apk_display.xml style)
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = GradientDrawable().apply {
                setColor(panelColor)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), borderColor)
            }
        }
        val iconView = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            if (appIcon != null) setImageDrawable(appIcon)
            else setImageResource(com.rustmanager.app.R.drawable.ic_mt_apk)
            layoutParams = LinearLayout.LayoutParams(dp(52), dp(52))
        }
        val heroText = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(12) }
        }
        heroText.addView(TextView(this).apply {
            text = appLabel
            setTextColor(fgColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = Typeface.DEFAULT_BOLD
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        })
        heroText.addView(TextView(this).apply {
            text = verText
            setTextColor(accentColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(3), 0, 0)
        })
        hero.addView(iconView)
        hero.addView(heroText)
        container.addView(hero)

        // Metadata Card
        val metaCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = GradientDrawable().apply {
                setColor(panelColor)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), borderColor)
            }
        }
        fun addMetaRow(k: String, v: String): TextView {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, dp(4), 0, dp(4))
            }
            row.addView(TextView(this).apply {
                text = k
                setTextColor(mutedColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            })
            val vv = TextView(this).apply {
                text = v
                setTextColor(fgColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                typeface = Typeface.MONOSPACE
                gravity = Gravity.END
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.MIDDLE
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(10) }
            }
            row.addView(vv)
            metaCard.addView(row)
            return vv
        }
        addMetaRow("File", apk.name)
        val pkgVal = addMetaRow("Package", pkgInfo?.packageName ?: if (isBundle) "Split APK Archive" else "Reading...")
        val sdkVal = if (pkgInfo?.applicationInfo != null) {
            val min = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) pkgInfo.applicationInfo!!.minSdkVersion.toString() else "?"
            addMetaRow("SDK", "min $min  /  target ${pkgInfo.applicationInfo!!.targetSdkVersion}")
        } else null
        val protVal = addMetaRow("Status", "Scanning in Rust...")

        container.addView(metaCard, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(10)
        })

        // Async Rust quick scan (non-blocking)
        io.execute {
            val manifest = if (!isBundle && pkgInfo == null) RustCore.readManifest(apk) else null
            val audit = RustCore.auditApkProtection(apk)
            val statusLine = audit?.lineSequence()?.firstOrNull { it.startsWith("STATUS:") }?.removePrefix("STATUS:")?.trim()
                ?: if (isBundle) "READY_TO_MERGE" else "OK"
            val pkgFromRust = manifest?.lineSequence()?.firstOrNull { it.startsWith("Package", true) }?.substringAfter(":")?.trim()
            runOnUiThread {
                if (!pkgFromRust.isNullOrEmpty()) pkgVal.text = pkgFromRust
                protVal.text = statusLine
                protVal.setTextColor(
                    if (statusLine.contains("PAIRIP") || statusLine.contains("PACKER")) Color.parseColor("#FFB74D")
                    else Color.parseColor("#66BB6A")
                )
                sdkVal?.visibility = View.VISIBLE
            }
        }

        // Action Bar:
        //  - APK    -> View | Install | More
        //  - Bundle -> AntiSplit | View | Install | More
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, dp(12), 0, dp(2))
        }
        val dialog = AlertDialog.Builder(this).setView(container).create()

        fun actionChip(label: String, primary: Boolean, onClick: () -> Unit): Button =
            Button(this).apply {
                text = label
                isAllCaps = false
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (primary) Color.WHITE else fgColor)
                minWidth = 0; minimumWidth = 0
                minHeight = 0; minimumHeight = 0
                setPadding(dp(6), dp(8), dp(6), dp(8))
                background = GradientDrawable().apply {
                    setColor(if (primary) accentColor else panelColor)
                    cornerRadius = dp(7).toFloat()
                    if (!primary) setStroke(dp(1), borderColor)
                }
                setOnClickListener {
                    dialog.dismiss()
                    onClick()
                }
            }

        val lpBtn = { LinearLayout.LayoutParams(0, dp(38), 1f).apply { marginStart = dp(3); marginEnd = dp(3) } }
        if (isBundle) {
            btnRow.addView(actionChip("View", false) { viewArchiveInPane(apk) }, lpBtn())
            btnRow.addView(actionChip("AntiSplit", true) { runAntiSplit(apk, autoInstall = false) }, lpBtn())
            btnRow.addView(actionChip("Install", false) { runAntiSplit(apk, autoInstall = true) }, lpBtn())
            btnRow.addView(actionChip("More", false) { showApkMoreMenu(apk, true) }, lpBtn())
        } else {
            btnRow.addView(actionChip("View", false) { viewArchiveInPane(apk) }, lpBtn())
            btnRow.addView(actionChip("Install", true) { installApk(apk) }, lpBtn())
            btnRow.addView(actionChip("More", false) { showApkMoreMenu(apk, false) }, lpBtn())
        }
        container.addView(btnRow)
        dialog.show()
    }

    private fun installApk(apk: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            Toast.makeText(this, "Allow 'Install unknown apps' for Rust Manager", Toast.LENGTH_LONG).show()
            runCatching {
                startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
            }
            return
        }
        runCatching {
            val uri = androidx.core.content.FileProvider.getUriForFile(this, "$packageName.fileprovider", apk)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        }.onFailure {
            Toast.makeText(this, "Install failed: ${it.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun showApkMoreMenu(apk: File, isBundle: Boolean) {
        val actions = mutableListOf(
            // 1. Browse & Extract
            "View (Browse APK Contents in Pane)",
            "Extract APK Here (Pure Rust)",
            // 2. DEX & Code
            "Browse DEX Classes (Smali / Java / C / Py)",
            "Search All DEX (Class/Method/String)",
            "Scan DEX Summary (Rust)",
            // 3. Manifest & Resources
            "Quick Manifest (Rust)",
            "Edit AndroidManifest.xml (Rust)",
            "Browse / Filter ARSC Strings (Rust)",
            "ARSC Summary (Rust)",
            // 4. Clone, Sign & Align
            "Clone APK / Rename Package (Rust)",
            "Sign APK V1+V2+V3 (Rust)",
            "Verify Signature V1/V2/V3 (Rust)",
            "ZipAlign 16KB / 4B (Rust)",
            // 5. Protection & Audits
            "PairIP / Split Protection Audit (Rust)",
            "Sanitize Split & Stamp Flags (Rust)",
            "16KB ELF Alignment Audit (Rust)",
            // 6. Engines & Hash
            "Detect Game Engines (Rust)",
            "Dump Engine Assets (Rust)",
            "Hash MD5/SHA1/SHA256/CRC32 (Rust)"
        )
        if (isBundle) actions.add(0, "AntiSplit → Single APK (Pure Rust)")

        AlertDialog.Builder(this)
            .setTitle("More: ${apk.name}")
            .setItems(actions.toTypedArray()) { _, idx ->
                val c = actions[idx]
                when {
                    c.startsWith("AntiSplit") -> runAntiSplit(apk, autoInstall = false)
                    c.startsWith("View (Browse") -> viewArchiveInPane(apk)
                    c.startsWith("Extract APK") -> {
                        val outDir = File(apk.parentFile, apk.nameWithoutExtension)
                        runAsync("Extract: ${apk.name}") {
                            val r = RustCore.extractZip(apk, outDir) ?: "Extract failed"
                            runOnUiThread { refreshBoth() }
                            "$r\nOutput: ${outDir.absolutePath}"
                        }
                    }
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
                    c.startsWith("Search All DEX") -> promptApkDexSearch(apk)
                    c.startsWith("Browse DEX Classes") -> browseApkDexFiles(apk)
                    c.startsWith("Edit AndroidManifest") -> openApkManifestEditor(apk)
                    c.startsWith("Browse / Filter ARSC") -> promptApkArscSearch(apk)
                    c.startsWith("Verify Signature") -> runAsync(apk.name) { RustCore.verifyApk(apk) ?: "Unavailable" }
                    c.startsWith("Sign APK") -> promptSignApk(apk)
                    c.startsWith("Clone APK") -> promptCloneApk(apk)
                    c.startsWith("ZipAlign") -> {
                        val out = File(apk.parentFile, apk.nameWithoutExtension + "_aligned.apk")
                        runAsync("ZipAlign") {
                            val r = RustCore.zipAlign(apk, out) ?: "Failed"
                            runOnUiThread { refreshBoth() }
                            "$r\nOutput: ${out.absolutePath}"
                        }
                    }
                    c.startsWith("16KB ELF") -> runAsync("16KB Audit") { RustCore.audit16Kb(apk) ?: "No issues / unavailable" }
                    c.startsWith("Scan DEX") -> runAsync("DEX Summary") { RustCore.scanDex(apk) ?: "Unavailable" }
                    c.startsWith("ARSC Summary") -> runAsync("ARSC") { RustCore.arscSummary(apk) ?: "Unavailable" }
                    c.startsWith("Detect Game") -> runAsync("Engine Scan") { RustCore.scanEngines(apk) ?: "No engines detected." }
                    c.startsWith("Dump Engine") -> {
                        val engineInp = EditText(this).apply {
                            hint = "Engine ID (e.g. unity, unreal, godot, cocos)"
                            setText("unity")
                            setSingleLine(true)
                        }
                        AlertDialog.Builder(this)
                            .setTitle("Dump Engine Assets: ${apk.name}")
                            .setView(engineInp)
                            .setPositiveButton("Dump") { _, _ ->
                                val eid = engineInp.text.toString().trim().ifEmpty { "unity" }
                                val outDir = File(apk.parentFile, "${apk.nameWithoutExtension}_${eid}_dump")
                                runAsync("Dump $eid") {
                                    val r = RustCore.dumpEngine(apk, eid, outDir) ?: "Dump failed"
                                    runOnUiThread { refreshBoth() }
                                    "$r\nOutput: ${outDir.absolutePath}"
                                }
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }
                    c.startsWith("Hash") -> runAsync("Hashes") { RustCore.hashAll(apk) ?: "Unavailable" }
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun browseApkDexFiles(apk: File) {
        Toast.makeText(this, "Extracting DEX list...", Toast.LENGTH_SHORT).show()
        io.execute {
            val safeName = apk.name.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val tmp = File(cacheDir, "rm_dex_$safeName")
            tmp.deleteRecursively()
            tmp.mkdirs()
            RustCore.extractZip(apk, tmp)
            val dexFiles = tmp.listFiles()
                ?.filter { it.isFile && it.name.lowercase(Locale.ROOT).endsWith(".dex") }
                ?.sortedBy { it.name.lowercase(Locale.ROOT) }
                .orEmpty()
            runOnUiThread {
                if (dexFiles.isEmpty()) {
                    Toast.makeText(this, "No classes*.dex found in APK", Toast.LENGTH_SHORT).show()
                } else if (dexFiles.size == 1) {
                    showDexClasses(dexFiles[0])
                } else {
                    AlertDialog.Builder(this)
                        .setTitle("Select DEX (${dexFiles.size})")
                        .setItems(dexFiles.map { "${it.name} (${formatSize(it.length())})" }.toTypedArray()) { _, i ->
                            showDexClasses(dexFiles[i])
                        }
                        .setNegativeButton("Close", null)
                        .show()
                }
            }
        }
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

    private fun promptApkDexSearch(apk: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val queryInp = EditText(this).apply {
            hint = "Search class / method / string across ALL DEX..."
            setSingleLine(true)
        }
        val modeGroup = arrayOf("All (Class + Method + String)", "Strings Only", "Classes Only")
        var selectedMode = 0
        box.addView(queryInp)
        AlertDialog.Builder(this)
            .setTitle("Multi-DEX Fast Search: ${apk.name}")
            .setSingleChoiceItems(modeGroup, 0) { _, which -> selectedMode = which }
            .setView(box)
            .setPositiveButton("Search") { _, _ ->
                val q = queryInp.text.toString().trim()
                if (q.isEmpty()) return@setPositiveButton
                runAsync("DEX Search: $q") {
                    if (!RustCore.isAvailable) return@runAsync "Rust core unavailable"
                    val res = RustCore.nativeSearchApkDexFast(apk.absolutePath, q, selectedMode, false, 300)
                    res?.ifBlank { "No matches for '$q' across DEX files." } ?: "Search failed"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun openApkManifestEditor(apk: File) {
        Toast.makeText(this, "Extracting AndroidManifest.xml...", Toast.LENGTH_SHORT).show()
        io.execute {
            val tmp = File(cacheDir, "rm_xml_${System.nanoTime()}").apply { mkdirs() }
            RustCore.extractZip(apk, tmp)
            val manifest = File(tmp, "AndroidManifest.xml")
            runOnUiThread {
                if (manifest.isFile) {
                    openEditor(manifest, isAxml = true)
                } else {
                    Toast.makeText(this, "AndroidManifest.xml not found in APK", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun promptApkArscSearch(apk: File) {
        val filterInp = EditText(this).apply {
            hint = "Optional filter (leave blank for summary)"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("ARSC Browser: ${apk.name}")
            .setView(filterInp)
            .setPositiveButton("Scan") { _, _ ->
                val filter = filterInp.text.toString().trim().lowercase(Locale.ROOT)
                runAsync("ARSC: ${apk.name}") {
                    val tmp = File(cacheDir, "rm_arsc_${System.nanoTime()}").apply { mkdirs() }
                    RustCore.extractZip(apk, tmp)
                    val arsc = File(tmp, "resources.arsc")
                    val out = if (arsc.isFile) {
                        val raw = RustCore.arscDetails(arsc) ?: RustCore.arscSummary(arsc) ?: "ARSC parse failed"
                        if (filter.isEmpty()) raw else raw.lineSequence()
                            .filter { it.lowercase(Locale.ROOT).contains(filter) }
                            .take(400)
                            .joinToString("\n")
                            .ifEmpty { "No ARSC entries matching '$filter'." }
                    } else {
                        "resources.arsc not found in APK."
                    }
                    tmp.deleteRecursively()
                    out
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptCloneApk(apk: File) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val detectedPkg = RustCore.readManifest(apk)
            ?.lineSequence()
            ?.firstOrNull { it.startsWith("Package", ignoreCase = true) }
            ?.substringAfter(":")
            ?.trim()
            .orEmpty()
        val oldInp = EditText(this).apply {
            hint = "Original package (e.g. com.example.app)"
            setText(detectedPkg)
            setSingleLine(true)
        }
        val newInp = EditText(this).apply {
            hint = "New package (e.g. com.example.app2)"
            if (detectedPkg.isNotEmpty()) setText("${detectedPkg}.clone")
            setSingleLine(true)
        }
        val autoSignCb = CheckBox(this).apply {
            text = "Auto-Sign V1+V2+V3 after clone (ready to install)"
            isChecked = true
        }
        box.addView(oldInp); box.addView(newInp); box.addView(autoSignCb)
        AlertDialog.Builder(this)
            .setTitle("Clone APK (Pure Rust)")
            .setView(box)
            .setPositiveButton("Clone") { _, _ ->
                val oldPkg = oldInp.text.toString().trim()
                val newPkg = newInp.text.toString().trim()
                val outApk = File(apk.parentFile, apk.nameWithoutExtension + "_clone.apk")
                val signedApk = File(apk.parentFile, apk.nameWithoutExtension + "_clone_signed.apk")
                runAsync("Clone: ${apk.name}") {
                    val cloneRes = RustCore.cloneApk(apk, oldPkg, newPkg, outApk) ?: return@runAsync "Clone failed"
                    val finalReport = if (autoSignCb.isChecked && outApk.isFile && !cloneRes.startsWith("ERROR")) {
                        val signRes = RustCore.signApkAuto(outApk, signedApk) ?: "Auto-sign failed"
                        "$cloneRes\n$signRes\nReady APK: ${signedApk.absolutePath}"
                    } else {
                        "$cloneRes\nOutput: ${outApk.absolutePath}"
                    }
                    runOnUiThread { refreshBoth() }
                    finalReport
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun runAntiSplit(bundle: File, autoInstall: Boolean = false) {
        val executeMerge: (Boolean) -> Unit = { doSign ->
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
                val signedApk = File(bundle.parentFile, bundle.nameWithoutExtension + "_rust_merged_signed.apk")
                val res = if (apks.size >= 2) RustCore.mergeSplits(apks, outApk) else "No split APKs found ($ext)"
                val signedOk = doSign && outApk.isFile && res?.startsWith("OK") == true
                val sRes = if (signedOk) RustCore.signApkAuto(outApk, signedApk) else null
                tmp.deleteRecursively()
                runOnUiThread {
                    refreshBoth()
                    if (autoInstall && sRes?.startsWith("ERROR") == false && signedApk.isFile) {
                        installApk(signedApk)
                    } else {
                        val msg = if (sRes != null) "$res\n$sRes\nReady APK: ${signedApk.absolutePath}" else "$res\nOutput: ${outApk.absolutePath}"
                        showReport("AntiSplit Result", msg)
                    }
                }
            }
        }
        if (autoInstall) {
            executeMerge(true)
            return
        }
        val autoSignCb = CheckBox(this).apply {
            text = "Auto-Sign V1+V2+V3 right after merge (1-click installable APK)"
            isChecked = true
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        AlertDialog.Builder(this)
            .setTitle("AntiSplit: ${bundle.name}")
            .setView(autoSignCb)
            .setPositiveButton("Merge") { _, _ -> executeMerge(autoSignCb.isChecked) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showDexClasses(dex: File) {
        Toast.makeText(this, "Indexing ${dex.name}...", Toast.LENGTH_SHORT).show()
        io.execute {
            val raw = RustCore.indexDexClasses(dex, 2000)
            val entries = raw.orEmpty()
                .lineSequence()
                .filter { it.contains('\t') }
                .map { line ->
                    val parts = line.split('\t')
                    val desc = parts.getOrNull(1).orEmpty()
                    val label = desc.removePrefix("L").removeSuffix(";")
                    label to desc
                }
                .filter { it.second.isNotEmpty() }
                .toList()
            runOnUiThread {
                if (entries.isEmpty()) {
                    Toast.makeText(this, "No classes found in ${dex.name}", Toast.LENGTH_LONG).show()
                    return@runOnUiThread
                }
                AlertDialog.Builder(this)
                    .setTitle("${dex.name} (${entries.size} classes)")
                    .setItems(entries.map { it.first }.toTypedArray()) { _, i ->
                        val desc = entries[i].second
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
                setPadding(dp(8), dp(8), dp(6), dp(8))
                layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                val tv = TypedValue()
                if (parent.context.theme.resolveAttribute(android.R.attr.selectableItemBackground, tv, true)) {
                    setBackgroundResource(tv.resourceId)
                }
            }
            val icon = ImageView(parent.context).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(dp(24), dp(24)).apply { marginEnd = dp(9) }
            }
            val col = LinearLayout(parent.context).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val name = TextView(parent.context).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setSingleLine(true)
                ellipsize = TextUtils.TruncateAt.MIDDLE
            }
            val meta = TextView(parent.context).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                setTextColor(mutedColor)
            }
            col.addView(name); col.addView(meta)
            row.addView(icon); row.addView(col)
            return FileVH(row, icon, name, meta)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: FileVH, position: Int) {
            val f = items[position]
            val lower = f.name.lowercase(Locale.ROOT)
            val iconRes = when {
                f.name == ".." -> com.rustmanager.app.R.drawable.ic_mt_up
                f.isDirectory -> com.rustmanager.app.R.drawable.ic_mt_folder
                lower.endsWith(".apk") || lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm") ->
                    com.rustmanager.app.R.drawable.ic_mt_apk
                lower.endsWith(".zip") || lower.endsWith(".7z") || lower.endsWith(".rar")
                    || lower.endsWith(".tar") || lower.endsWith(".gz") || lower.endsWith(".xz") || lower.endsWith(".zst") ->
                    com.rustmanager.app.R.drawable.ic_mt_zip
                lower.endsWith(".dex") || lower.endsWith(".xml") || lower.endsWith(".smali")
                    || lower.endsWith(".java") || lower.endsWith(".kt") || lower.endsWith(".json")
                    || lower.endsWith(".sh") || lower.endsWith(".py") || lower.endsWith(".c") || lower.endsWith(".rs") ->
                    com.rustmanager.app.R.drawable.ic_mt_code
                lower.endsWith(".so") || lower.endsWith(".arsc") || lower.endsWith(".bin") ->
                    com.rustmanager.app.R.drawable.ic_mt_binary
                else -> com.rustmanager.app.R.drawable.ic_mt_file
            }
            holder.icon.setImageResource(iconRes)
            holder.name.text = if (f.name == "..") ".." else f.name
            holder.name.setTextColor(if (f.name == "..") mutedColor else fgColor)
            holder.meta.text = if (f.name == "..") {
                "Parent directory"
            } else if (f.isDirectory) {
                dateFmt.format(Date(f.lastModified()))
            } else {
                "${formatSize(f.length())}  ·  ${dateFmt.format(Date(f.lastModified()))}"
            }
            val isSel = selectedPaths.contains(f.absolutePath)
            if (isSel) {
                holder.itemView.setBackgroundColor(Color.parseColor("#334FC3F7"))
            } else {
                val tv = TypedValue()
                if (holder.itemView.context.theme.resolveAttribute(android.R.attr.selectableItemBackground, tv, true)) {
                    holder.itemView.setBackgroundResource(tv.resourceId)
                } else {
                    holder.itemView.setBackgroundColor(Color.TRANSPARENT)
                }
            }
            holder.itemView.setOnClickListener { onFileClick(side, f) }
            holder.itemView.setOnLongClickListener { onFileLongClick(side, f) }
        }
    }

    private class FileVH(v: View, val icon: ImageView, val name: TextView, val meta: TextView) : RecyclerView.ViewHolder(v)
}
