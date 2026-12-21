package com.rustmanager.app.ui

import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.color.MaterialColors
import com.rustmanager.app.core.RustCore
import com.rustmanager.app.theme.AppTheme
import java.io.File
import java.util.concurrent.Executors

/**
 * MT-inspired compact code / AXML / Smali / Java editor backed directly by pure Rust (rv-tools).
 */
class EditorActivity : AppCompatActivity() {

    private val io = Executors.newSingleThreadExecutor()
    private lateinit var editor: EditText
    private lateinit var lineNums: TextView
    private lateinit var findBar: LinearLayout
    private lateinit var statusBar: TextView
    private var targetFile: File? = null
    private var isAxml = false
    private var classDesc: String? = null
    private var currentDexMode = "smali"
    private var wrapOn = false
    private val undoStack = ArrayDeque<String>()
    private val redoStack = ArrayDeque<String>()
    private var lastSnapshot = ""
    private var suppressHistory = false

    override fun onCreate(savedInstanceState: Bundle?) {
        AppTheme.apply(this)
        super.onCreate(savedInstanceState)

        val path = intent.getStringExtra(EXTRA_PATH)
        val rawText = intent.getStringExtra(EXTRA_TEXT)
        val titleText = intent.getStringExtra(EXTRA_TITLE) ?: path?.substringAfterLast('/') ?: "Editor"
        classDesc = intent.getStringExtra(EXTRA_CLASS_DESC)
        targetFile = path?.let { File(it) }
        isAxml = intent.getBooleanExtra(EXTRA_IS_AXML, false)

        val bg = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerLowest, 0xFF1A1A1C.toInt())
        val surface = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurface, 0xFF252526.toInt())
        val bar = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerLow, 0xFF181819.toInt())
        val fg = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, 0xFFD4D4D4.toInt())
        val accent = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimary, 0xFF4FC3F7.toInt())
        val border = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOutlineVariant, 0xFF3C3C40.toInt())

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
        }

        // Top Header (46dp)
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(bar)
            setPadding(dp(6), dp(4), dp(6), dp(4))
        }
        header.addView(makeBarBtn("←", fg) { finish() })
        val title = TextView(this).apply {
            text = titleText
            setTextColor(fg)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            typeface = Typeface.DEFAULT_BOLD
            setSingleLine(true)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        header.addView(title)

        if (classDesc != null && targetFile != null) {
            header.addView(makeBarBtn("Smali", accent) { loadDexMode("smali") })
            header.addView(makeBarBtn("Java", accent) { loadDexMode("java") })
            header.addView(makeBarBtn("C", accent) { loadDexMode("c") })
            header.addView(makeBarBtn("Py", accent) { loadDexMode("python") })
            header.addView(makeBarBtn("CFG", accent) { showSmaliCfg() })
        }
        header.addView(makeBarBtn("↶", fg) { performUndo() })
        header.addView(makeBarBtn("↷", fg) { performRedo() })
        header.addView(makeBarBtn("Go", fg) { promptGotoLine() })
        header.addView(makeBarBtn("Find", fg) {
            findBar.visibility = if (findBar.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        })
        header.addView(makeBarBtn("Wrap", fg) {
            wrapOn = !wrapOn
            editor.setHorizontallyScrolling(!wrapOn)
            updateStatusBar()
        })
        if (targetFile != null && rawText == null) {
            header.addView(makeBarBtn("Save", accent) { saveFile() })
        }
        root.addView(header, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(46)))
        root.addView(divider(border))

        // Collapsible Find & Replace Bar (exact HTML style)
        findBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(surface)
            setPadding(dp(8), dp(4), dp(8), dp(4))
            visibility = View.GONE
        }
        val findInput = EditText(this).apply {
            hint = "Find..."
            setSingleLine(true)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(fg)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val replInput = EditText(this).apply {
            hint = "Replace..."
            setSingleLine(true)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(fg)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        findBar.addView(findInput)
        findBar.addView(replInput)
        findBar.addView(makeBarBtn("All", accent) {
            val f = findInput.text.toString()
            if (f.isNotEmpty()) {
                val cur = editor.text.toString()
                val next = cur.replace(f, replInput.text.toString())
                editor.setText(next)
                Toast.makeText(this, if (next != cur) "Replaced all" else "No matches", Toast.LENGTH_SHORT).show()
            }
        })
        root.addView(findBar)

        // Editor area with synced line-number gutter (matching MT HTML .code-wrap / .line-nums)
        val codeScroll = android.widget.ScrollView(this).apply {
            setBackgroundColor(bg)
        }
        val codeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(bg)
        }
        lineNums = TextView(this).apply {
            setBackgroundColor(Color.parseColor("#151517"))
            setTextColor(Color.parseColor("#6F7681"))
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            gravity = Gravity.END
            setPadding(dp(6), dp(8), dp(6), dp(8))
            minWidth = dp(38)
            text = "1"
        }
        editor = EditText(this).apply {
            setBackgroundColor(bg)
            setTextColor(fg)
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            gravity = Gravity.TOP or Gravity.START
            setHorizontallyScrolling(true)
            setPadding(dp(8), dp(8), dp(10), dp(8))
            addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, st: Int, c: Int, a: Int) {}
                override fun onTextChanged(s: CharSequence?, st: Int, b: Int, c: Int) {}
                override fun afterTextChanged(s: android.text.Editable?) {
                    updateLineNumbers()
                    if (!suppressHistory) {
                        val cur = s?.toString().orEmpty()
                        if (cur != lastSnapshot && cur.length <= 120_000) {
                            if (lastSnapshot.isNotEmpty()) {
                                undoStack.addLast(lastSnapshot)
                                while (undoStack.size > 40) undoStack.removeFirst()
                                redoStack.clear()
                            }
                            lastSnapshot = cur
                        }
                    }
                    updateStatusBar()
                }
            })
        }
        codeRow.addView(lineNums, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.MATCH_PARENT))
        codeRow.addView(divider(border).apply {
            layoutParams = LinearLayout.LayoutParams(dp(1), LinearLayout.LayoutParams.MATCH_PARENT)
        })
        codeRow.addView(editor, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        codeScroll.addView(codeRow, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        root.addView(codeScroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        // Smali / Code Quick-Symbol Bar (from HTML .sym-bar)
        val showSymbols = classDesc != null || (path?.endsWith(".smali", true) == true) || isAxml
        if (showSymbols) {
            root.addView(divider(border))
            val scroll = HorizontalScrollView(this).apply {
                setBackgroundColor(surface)
                isHorizontalScrollBarEnabled = false
            }
            val symRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(dp(6), dp(4), dp(6), dp(4))
            }
            val syms = if (isAxml) {
                listOf("    ", "<", ">", "/>", "android:", "=\"", "\"", "true", "false")
            } else {
                listOf("    ", "->", ".", "(", ")", ";", ":", "Ljava/lang/String;", "v0", "p0", "const/4", "return-void")
            }
            for (s in syms) {
                val b = Button(this).apply {
                    text = s
                    isAllCaps = false
                    typeface = Typeface.MONOSPACE
                    setTextColor(fg)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    minWidth = 0; minimumWidth = 0
                    minHeight = 0; minimumHeight = 0
                    setPadding(dp(10), dp(4), dp(10), dp(4))
                    background = GradientDrawable().apply {
                        setColor(Color.parseColor("#333337"))
                        cornerRadius = dp(4).toFloat()
                        setStroke(dp(1), border)
                    }
                    setOnClickListener { insertSymbol(s) }
                }
                symRow.addView(b, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = dp(4)
                })
            }
            scroll.addView(symRow)
            root.addView(scroll)
        }

        root.addView(divider(border))
        statusBar = TextView(this).apply {
            setBackgroundColor(bar)
            setTextColor(fg)
            alpha = 0.8f
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            setPadding(dp(10), dp(3), dp(10), dp(3))
            text = "Ready"
        }
        root.addView(statusBar)

        setContentView(root)

        if (rawText != null) {
            setEditorTextQuiet(rawText)
            highlightSyntax()
        } else if (classDesc != null) {
            loadDexMode("smali")
        } else {
            loadFile()
        }
    }

    private fun setEditorTextQuiet(text: String) {
        suppressHistory = true
        editor.setText(text)
        lastSnapshot = text
        undoStack.clear()
        redoStack.clear()
        suppressHistory = false
        updateLineNumbers()
        updateStatusBar()
    }

    private fun performUndo() {
        if (undoStack.isEmpty()) {
            Toast.makeText(this, "Nothing to undo", Toast.LENGTH_SHORT).show()
            return
        }
        val prev = undoStack.removeLast()
        redoStack.addLast(editor.text.toString())
        suppressHistory = true
        editor.setText(prev)
        editor.setSelection(prev.length)
        lastSnapshot = prev
        suppressHistory = false
        updateStatusBar()
    }

    private fun performRedo() {
        if (redoStack.isEmpty()) {
            Toast.makeText(this, "Nothing to redo", Toast.LENGTH_SHORT).show()
            return
        }
        val next = redoStack.removeLast()
        undoStack.addLast(editor.text.toString())
        suppressHistory = true
        editor.setText(next)
        editor.setSelection(next.length)
        lastSnapshot = next
        suppressHistory = false
        updateStatusBar()
    }

    private fun promptGotoLine() {
        val inp = EditText(this).apply {
            hint = "Line number (1..)"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
        }
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Go to Line")
            .setView(inp)
            .setPositiveButton("Jump") { _, _ ->
                val target = (inp.text.toString().trim().toIntOrNull() ?: 1).coerceAtLeast(1)
                val text = editor.text.toString()
                var line = 1
                var pos = 0
                while (pos < text.length && line < target) {
                    if (text[pos] == '\n') line++
                    pos++
                }
                editor.requestFocus()
                editor.setSelection(pos.coerceAtMost(text.length))
                Toast.makeText(this, "Line $line", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun updateStatusBar() {
        if (!::statusBar.isInitialized || !::editor.isInitialized) return
        val txt = editor.text?.toString().orEmpty()
        var lines = 1
        for (ch in txt) if (ch == '\n') lines++
        val mode = when {
            isAxml -> "AXML"
            classDesc != null -> currentDexMode.uppercase()
            else -> targetFile?.extension?.uppercase()?.ifEmpty { "TEXT" } ?: "VIEW"
        }
        val wrap = if (wrapOn) "WRAP" else "NOWRAP"
        statusBar.text = "$mode | Lines: $lines | Chars: ${txt.length} | $wrap | Undo: ${undoStack.size}"
    }

    private fun updateLineNumbers() {
        val text = editor.text ?: return
        var lines = 1
        val len = text.length
        for (i in 0 until len) {
            if (text[i] == '\n') {
                lines++
                if (lines > 3000) break
            }
        }
        val sb = StringBuilder(lines * 4)
        for (i in 1..lines) {
            if (i > 1) sb.append('\n')
            sb.append(i)
        }
        lineNums.text = sb.toString()
    }

    private fun highlightSyntax() {
        val sp = editor.text ?: return
        val s = sp.toString()
        if (s.length > 60_000) return // Keep huge files ultra-fast
        // Clear old foreground spans
        sp.getSpans(0, sp.length, android.text.style.ForegroundColorSpan::class.java)
            .forEach { sp.removeSpan(it) }
        val rules = listOf(
            Regex("""(//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/)""") to Color.parseColor("#6A9955"), // comments
            Regex(""""([^"\\]|\\.)*"""") to Color.parseColor("#CE9178"),                  // strings
            Regex("""\b(class|public|private|static|void|return|def|self|if|else|for|while|const|invoke-virtual|invoke-static|invoke-direct|return-void|bool|int32_t|int64_t)\b""") to Color.parseColor("#569CD6"),
            Regex("""\b0x[0-9a-fA-F]+\b""") to Color.parseColor("#B5CEA8")                // hex literals
        )
        for ((rx, col) in rules) {
            for (m in rx.findAll(s)) {
                sp.setSpan(
                    android.text.style.ForegroundColorSpan(col),
                    m.range.first,
                    m.range.last + 1,
                    android.text.Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }
        }
    }

    private fun insertSymbol(s: String) {
        val start = editor.selectionStart.coerceAtLeast(0)
        val end = editor.selectionEnd.coerceAtLeast(start)
        editor.text.replace(start, end, s)
    }

    private fun makeBarBtn(label: String, color: Int, onClick: () -> Unit): Button =
        Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(color)
            setBackgroundColor(0)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            minWidth = 0; minimumWidth = 0
            setPadding(dp(8), 0, dp(8), 0)
            setOnClickListener { onClick() }
        }

    private fun divider(color: Int) = View(this).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
    }

    private fun loadFile() {
        val f = targetFile ?: return
        editor.setText("Loading via Rust...")
        io.execute {
            val content = if (isAxml) {
                RustCore.decodeAxml(f) ?: runCatching { f.readText() }.getOrDefault("Failed to decode AXML.")
            } else {
                runCatching { f.readText() }.getOrDefault("Unable to read file.")
            }
            runOnUiThread { setEditorTextQuiet(content); highlightSyntax() }
        }
    }

    private fun loadDexMode(mode: String) {
        val f = targetFile ?: return
        val desc = classDesc ?: return
        currentDexMode = mode
        editor.setText("Loading $mode via Rust...")
        io.execute {
            val content = when (mode) {
                "smali" -> RustCore.disassembleSmali(f, desc)
                "java" -> RustCore.decompileJava(f, desc)
                "c", "python" -> {
                    val sm = RustCore.disassembleSmali(f, desc)
                    if (sm != null) RustCore.transpileSmali(sm, mode) else null
                }
                else -> RustCore.disassembleSmali(f, desc)
            }
            runOnUiThread {
                setEditorTextQuiet(content ?: "// Rust returned no output for $desc ($mode)")
                highlightSyntax()
            }
        }
    }

    private fun showSmaliCfg() {
        val raw = editor.text?.toString().orEmpty()
        if (raw.isBlank() || !RustCore.isAvailable) {
            Toast.makeText(this, "Load Smali first", Toast.LENGTH_SHORT).show()
            return
        }
        val methodInp = EditText(this).apply {
            hint = "Method name (e.g. onCreate)"
            setSingleLine(true)
        }
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Smali Control Flow Graph (Rust)")
            .setView(methodInp)
            .setPositiveButton("Build DOT") { _, _ ->
                val m = methodInp.text.toString().trim()
                io.execute {
                    val dot = RustCore.nativeBuildSmaliFlowDot(null, raw, m) ?: "No CFG generated for '$m'."
                    runOnUiThread {
                        androidx.appcompat.app.AlertDialog.Builder(this)
                            .setTitle("CFG DOT: $m")
                            .setMessage(dot.take(4000))
                            .setPositiveButton("Close", null)
                            .show()
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun saveFile() {
        val f = targetFile ?: return
        val content = editor.text.toString()
        io.execute {
            val msg = when {
                isAxml -> RustCore.encodeAxml(content, f) ?: "AXML encode failed"
                classDesc != null && content.trimStart().startsWith(".class") -> {
                    val outDex = File(f.parentFile, f.nameWithoutExtension + "_patched.dex")
                    RustCore.assembleSmali(content, outDex) ?: "Smali assemble failed"
                }
                classDesc != null -> {
                    val ext = when (currentDexMode) {
                        "java" -> "java"
                        "c" -> "c"
                        "python" -> "py"
                        else -> "smali"
                    }
                    val simple = classDesc!!.substringAfterLast('/').removeSuffix(";").ifEmpty { "output" }
                    val outFile = File(f.parentFile, "${simple}.$ext")
                    runCatching {
                        outFile.writeText(content)
                        "Saved ${outFile.name}"
                    }.getOrElse { "Error: ${it.message}" }
                }
                else -> runCatching {
                    f.writeText(content)
                    "Saved ${f.name}"
                }.getOrElse { "Error: ${it.message}" }
            }
            runOnUiThread { Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() }
        }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    override fun onDestroy() {
        io.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_PATH = "path"
        const val EXTRA_TEXT = "text"
        const val EXTRA_TITLE = "title"
        const val EXTRA_IS_AXML = "is_axml"
        const val EXTRA_CLASS_DESC = "class_desc"
    }
}
