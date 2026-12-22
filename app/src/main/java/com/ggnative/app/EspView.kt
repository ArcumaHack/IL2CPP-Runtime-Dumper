package com.ggnative.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.view.View



class EspView(context: Context) : View(context) {

    private class Mark(val addr: String, val x: Float, val y: Float, val z: Float)

    private var camW = 0f
    private var camH = 0f
    private var marks = emptyList<Mark>()
    private var names: Map<String, String> = emptyMap()
    private var lastUpdate = 0L
    private val d = resources.displayMetrics.density
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.argb(200, 0, 255, 100); strokeWidth = 1.5f * d; style = Paint.Style.STROKE }
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE; textSize = 12f * d; setShadowLayer(3f, 0f, 0f, Color.BLACK) }

    fun setNames(m: Map<String, String>) { names = m }

    fun update(raw: String) {
        lastUpdate = android.os.SystemClock.uptimeMillis()
        val t = raw.split(' ')
        if (t.size < 2) return
        camW = t[0].toFloatOrNull() ?: 0f
        camH = t[1].toFloatOrNull() ?: 0f
        marks = t.drop(2).mapNotNull {
            val p = it.split(':')
            if (p.size != 4) return@mapNotNull null
            val x = p[1].toFloatOrNull() ?: return@mapNotNull null
            val y = p[2].toFloatOrNull() ?: return@mapNotNull null
            val z = p[3].toFloatOrNull() ?: return@mapNotNull null
            Mark(p[0], x, y, z)
        }
        postInvalidateOnAnimation()
    }

    override fun onDraw(canvas: Canvas) {
        
        if (android.os.SystemClock.uptimeMillis() - lastUpdate > 500) return
        val w = width.toFloat()
        val h = height.toFloat()
        val sx = if (camW > 0f) w / camW else 1f
        val sy = if (camH > 0f) h / camH else 1f
        for (m in marks) {
            if (m.z <= 0f) continue
            val px = m.x * sx
            val py = h - m.y * sy
            canvas.drawLine(w / 2f, h, px, py, line)
            canvas.drawText("${names[m.addr] ?: "0x${m.addr}"}  ${"%.0f".format(m.z)}m", px + 6f * d, py - 6f * d, text)
        }
    }
}
