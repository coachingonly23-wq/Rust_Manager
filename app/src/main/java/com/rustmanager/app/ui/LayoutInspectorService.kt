package com.rustmanager.app.ui

import android.accessibilityservice.AccessibilityService
import android.graphics.Rect
import android.util.Xml
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import java.io.StringWriter

/**
 * Clean-room on-demand AccessibilityService for Rust Manager's Layout Inspector.
 * Captures the active window view hierarchy as UIAutomator-compatible XML only when requested.
 * All tree analysis, a11y auditing, stats, and (x, y) hit-testing run in pure Rust (layout_inspector.rs).
 */
class LayoutInspectorService : AccessibilityService() {

    companion object {
        @Volatile
        private var instance: LayoutInspectorService? = null

        val isConnected: Boolean
            get() = instance != null

        fun captureActiveXml(): String? {
            val svc = instance ?: return null
            val root = svc.rootInActiveWindow ?: return null
            return try {
                serializeHierarchy(root)
            } finally {
                @Suppress("DEPRECATION")
                runCatching { root.recycle() }
            }
        }

        private fun serializeHierarchy(root: AccessibilityNodeInfo): String {
            val serializer = Xml.newSerializer()
            val writer = StringWriter(16 * 1024)
            serializer.setOutput(writer)
            serializer.startDocument("UTF-8", true)
            serializer.startTag("", "hierarchy")
            serializer.attribute("", "rotation", "0")
            val rect = Rect()
            dumpNode(root, 0, serializer, rect, 0)
            serializer.endTag("", "hierarchy")
            serializer.endDocument()
            return writer.toString()
        }

        private fun dumpNode(
            node: AccessibilityNodeInfo,
            index: Int,
            s: org.xmlpull.v1.XmlSerializer,
            rect: Rect,
            depth: Int
        ) {
            if (depth > 48) return
            s.startTag("", "node")
            s.attribute("", "index", index.toString())
            s.attribute("", "text", node.text?.toString() ?: "")
            s.attribute("", "resource-id", node.viewIdResourceName ?: "")
            s.attribute("", "class", node.className?.toString() ?: "")
            s.attribute("", "package", node.packageName?.toString() ?: "")
            s.attribute("", "content-desc", node.contentDescription?.toString() ?: "")
            s.attribute("", "checkable", node.isCheckable.toString())
            s.attribute("", "checked", node.isChecked.toString())
            s.attribute("", "clickable", node.isClickable.toString())
            s.attribute("", "enabled", node.isEnabled.toString())
            s.attribute("", "focusable", node.isFocusable.toString())
            s.attribute("", "focused", node.isFocused.toString())
            s.attribute("", "scrollable", node.isScrollable.toString())
            s.attribute("", "long-clickable", node.isLongClickable.toString())
            s.attribute("", "password", node.isPassword.toString())
            s.attribute("", "selected", node.isSelected.toString())
            node.getBoundsInScreen(rect)
            s.attribute("", "bounds", "[${rect.left},${rect.top}][${rect.right},${rect.bottom}]")

            val count = node.childCount
            for (i in 0 until count) {
                val child = node.getChild(i) ?: continue
                try {
                    dumpNode(child, i, s, rect, depth + 1)
                } finally {
                    @Suppress("DEPRECATION")
                    runCatching { child.recycle() }
                }
            }
            s.endTag("", "node")
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Deliberately on-demand only to keep CPU & battery overhead at zero.
    }

    override fun onInterrupt() {
        // No-op
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }
}
