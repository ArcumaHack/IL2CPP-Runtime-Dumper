package com.ggnative.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.os.SystemClock
import android.view.View



class TraceHud(context: Context) : View(context) {

    private class Entry(val name: String) {
        var n = 0L
        var hitAt = 0L
    }

    private val entries = LinkedHashMap<String, Entry>()
    private val density = resources.displayMetrics.density
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = 13f * density
        typeface = Typeface.MONOSPACE
    }
    private val back = Paint().apply { color = Color.argb(100, 0, 0, 0) }
    private val maxLines = 14

    fun add(rva: String, name: String) { entries.getOrPut(rva) { Entry(name) } }

    fun remove(rva: String) { entries.remove(rva); invalidate() }

    fun clear() { entries.clear(); invalidate() }

    fun hit(rva: String, n: Long) {
        val e = entries[rva] ?: return
        e.n = n
        e.hitAt = SystemClock.uptimeMillis()
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val lineH = text.fontSpacing
        setMeasuredDimension(
            (resources.displayMetrics.widthPixels * 0.8f).toInt(),
            (lineH * maxLines + 8 * density).toInt()
        )
    }

    override fun onDraw(canvas: Canvas) {
        val now = SystemClock.uptimeMillis()
        val shown = entries.values.filter { it.hitAt > 0 && now - it.hitAt < 3000 }.sortedByDescending { it.hitAt }.take(maxLines)
        if (shown.isEmpty()) return
        val lineH = text.fontSpacing
        var y = 0f
        for (e in shown) {
            val age = now - e.hitAt
            val flash = (1f - age / 1000f).coerceIn(0f, 1f) 
            val alpha = if (age > 2000) (1f - (age - 2000) / 1000f).coerceIn(0f, 1f) else 1f
            val r = (255 * (1f - flash)).toInt()
            val b = (255 * (1f - flash)).toInt()
            text.color = Color.argb((255 * alpha).toInt(), r, 255, b) 
            val label = "${e.name} (${e.n}x)"
            val w = text.measureText(label)
            back.alpha = (100 * alpha).toInt()
            canvas.drawRect(0f, y, w, y + lineH, back)
            canvas.drawText(label, 0f, y - text.ascent(), text)
            y += lineH
        }
        postInvalidateOnAnimation() 
    }
}
