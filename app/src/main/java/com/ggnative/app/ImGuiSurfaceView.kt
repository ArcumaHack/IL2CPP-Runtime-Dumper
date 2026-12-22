package com.ggnative.app

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.PixelFormat
import android.opengl.GLSurfaceView
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import javax.microedition.khronos.egl.EGLConfig
import javax.microedition.khronos.opengles.GL10






@SuppressLint("ViewConstructor")
class ImGuiSurfaceView(context: Context, private val listener: Listener) : GLSurfaceView(context) {

    interface Listener {
        fun onAction(action: String)
        fun onWantsTextInput(wants: Boolean)
        fun onDragStart(rawX: Float, rawY: Float)
        fun onDragMove(rawX: Float, rawY: Float)
        fun onResizeStart(rawX: Float, rawY: Float)
        fun onResizeMove(rawX: Float, rawY: Float)
    }

    private val gripPx = 30f * resources.displayMetrics.density
    private var resizingWindow = false

    private val main = Handler(Looper.getMainLooper())
    @Volatile private var framesLeft = 0
    @Volatile private var headerH = 0f
    @Volatile private var headerButtonsW = 0f
    private var lastWantsText = false
    private var draggingWindow = false

    init {
        setEGLContextClientVersion(3)
        setEGLConfigChooser(8, 8, 8, 8, 0, 0)
        holder.setFormat(PixelFormat.TRANSLUCENT)
        setZOrderOnTop(true)
        setRenderer(object : Renderer {
            override fun onSurfaceCreated(gl: GL10?, config: EGLConfig?) {
                ImGuiBridge.nativeSurfaceCreated(resources.displayMetrics.density)
            }
            override fun onSurfaceChanged(gl: GL10?, width: Int, height: Int) {
                ImGuiBridge.nativeSurfaceChanged(width, height)
                framesLeft = 6
            }
            override fun onDrawFrame(gl: GL10?) {
                ImGuiBridge.nativeRender()
                val h = ImGuiBridge.nativeHeaderInfo()
                headerH = h[0]; headerButtonsW = h[1]
                while (true) {
                    val a = ImGuiBridge.nativePollAction() ?: break
                    main.post { listener.onAction(a) }
                    framesLeft = maxOf(framesLeft, 4)
                }
                val wants = ImGuiBridge.nativeWantsTextInput()
                if (wants != lastWantsText) {
                    lastWantsText = wants
                    main.post { listener.onWantsTextInput(wants) }
                }
                if (framesLeft > 0) { framesLeft--; requestRender() }
            }
        })
        renderMode = RENDERMODE_WHEN_DIRTY
        isFocusable = true
        isFocusableInTouchMode = true
    }

     
    fun kick() {
        framesLeft = maxOf(framesLeft, 4)
        requestRender()
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(e: MotionEvent): Boolean {
        val x = e.x; val y = e.y
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                resizingWindow = x > width - gripPx && y > height - gripPx
                draggingWindow = !resizingWindow && y < headerH && x < width - headerButtonsW
                when {
                    resizingWindow -> listener.onResizeStart(e.rawX, e.rawY)
                    draggingWindow -> listener.onDragStart(e.rawX, e.rawY)
                    else -> queueEvent { ImGuiBridge.nativeTouch(0, x, y) }
                }
            }
            MotionEvent.ACTION_MOVE -> {
                when {
                    resizingWindow -> listener.onResizeMove(e.rawX, e.rawY)
                    draggingWindow -> listener.onDragMove(e.rawX, e.rawY)
                    else -> queueEvent { ImGuiBridge.nativeTouch(1, x, y) }
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (!draggingWindow && !resizingWindow) queueEvent { ImGuiBridge.nativeTouch(2, x, y) }
                draggingWindow = false
                resizingWindow = false
            }
        }
        kick()
        return true
    }

    

    private fun sendChars(text: CharSequence) {
        val s = text.toString()
        queueEvent {
            var i = 0
            while (i < s.length) {
                val cp = s.codePointAt(i)
                if (cp == '\n'.code) ImGuiBridge.nativeKey(1) else ImGuiBridge.nativeChar(cp)
                i += Character.charCount(cp)
            }
        }
        kick()
    }

    private fun sendBackspaces(n: Int) {
        if (n <= 0) return
        queueEvent { repeat(n) { ImGuiBridge.nativeKey(0) } }
        kick()
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_EXTRACT_UI or
            EditorInfo.IME_FLAG_NO_FULLSCREEN
        return object : BaseInputConnection(this, false) {
            
            
            private var composingLen = 0

            override fun setComposingText(text: CharSequence, newCursorPosition: Int): Boolean {
                sendBackspaces(composingLen)
                sendChars(text)
                composingLen = text.length
                return true
            }
            override fun finishComposingText(): Boolean { composingLen = 0; return true }
            override fun commitText(text: CharSequence, newCursorPosition: Int): Boolean {
                sendBackspaces(composingLen)
                composingLen = 0
                sendChars(text)
                return true
            }
            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                sendBackspaces(maxOf(1, beforeLength))
                return true
            }
            override fun performEditorAction(actionCode: Int): Boolean {
                queueEvent { ImGuiBridge.nativeKey(1) }
                kick()
                return true
            }
            override fun sendKeyEvent(event: KeyEvent): Boolean {
                if (event.action == KeyEvent.ACTION_DOWN) handleKey(event)
                return true
            }
        }
    }

    private fun handleKey(event: KeyEvent): Boolean {
        when (event.keyCode) {
            KeyEvent.KEYCODE_DEL -> sendBackspaces(1)
            KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> { queueEvent { ImGuiBridge.nativeKey(1) }; kick() }
            else -> {
                val cp = event.unicodeChar
                if (cp == 0) return false
                queueEvent { ImGuiBridge.nativeChar(cp) }
                kick()
            }
        }
        return true
    }

    
    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean =
        handleKey(event) || super.onKeyDown(keyCode, event)
}
