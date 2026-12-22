package com.ggnative.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.PixelFormat
import android.os.Build
import android.os.IBinder
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import androidx.core.app.NotificationCompat
import com.ggnative.app.databinding.OverlayCollapsedBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull






class OverlayService : Service(), ImGuiSurfaceView.Listener {

    private lateinit var windowManager: WindowManager
    private var collapsedView: View? = null
    private var glView: ImGuiSurfaceView? = null
    private var glParams: WindowManager.LayoutParams? = null
    private var hud: TraceHud? = null
    private var espView: EspView? = null
    private val scope = CoroutineScope(Dispatchers.Main + Job())
    private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())

    private val prefs by lazy { getSharedPreferences("ggnative", Context.MODE_PRIVATE) }
    private var savedLaunchPackage: String = ""
    private var hideGameInLog = false
    private var savedPanelWidthPx = 0
    private var savedPanelHeightPx = 0
    private var savedPanelX = 0
    private var savedPanelY = 120
    private var cachedGames: List<GameCatalog.Game>? = null
    private var menuScale = 1f

    private var savedClassIndex: List<IndexedClass>? = null
    private var classIndexBuilding = false
    private var busy = false
    private var status = ""
    private var lastDumpText = ""

    private val savedLogText = StringBuilder()
    private val timeFmt = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.getDefault())

    
    
    private val kClipChunk = 12000
    private var clipSource = ""
    private var clipSnapshot: String? = null
    private var clipPart = 0
    private var clipParts = 0
    private var clipLenAfterNotice = -1

    data class IndexedClass(val addr: String, val namespace: String, val name: String, val image: String)

    

    private fun log(text: String) {
        val pkg = savedLaunchPackage
        val label = cachedGames?.firstOrNull { it.packageName == pkg }?.label
            ?: if (pkg.isNotEmpty()) GameCatalog.loadLabel(this, pkg)?.first else null
        var shown = text
        if (hideGameInLog) {
            if (!label.isNullOrEmpty() && label != pkg) shown = shown.replace(label, "[игра]")
            if (pkg.isNotEmpty()) shown = shown.replace(pkg, "[пакет]")
        }
        val ts = timeFmt.format(java.util.Date())
        for (line in shown.split("\n")) savedLogText.append("[$ts] ").append(line).append("\n")
        if (savedLogText.length > 49152) savedLogText.delete(0, savedLogText.length - 32768)
        ImGuiBridge.nativeSetLog(savedLogText.toString())
        glView?.kick()
    }

    private suspend fun reportRecentCrash(showMissing: Boolean = false) {
        val crash = withContext(Dispatchers.IO) { RootShell.readRecentCrash(this@OverlayService) }
        if (crash == null) {
            if (showMissing) log("Android crash log не содержит записи для GGNative или ggcore")
            return
        }
        val fingerprint = crash.hashCode().toString()
        if (prefs.getString(PREF_LAST_CRASH, "") != fingerprint) {
            prefs.edit().putString(PREF_LAST_CRASH, fingerprint).apply()
            log("--- Android crash log ---\n$crash")
        }
    }

    private fun pushStatus(newBusy: Boolean = busy, newStatus: String = status) {
        busy = newBusy; status = newStatus
        ImGuiBridge.nativeSetStatus(busy, status)
        glView?.kick()
    }

    private fun pushClassIndex() {
        val idx = savedClassIndex
        val state = when { classIndexBuilding -> 1; idx != null -> 2; else -> 0 }
        val lines = idx?.joinToString("\n") { "${it.addr}|${it.namespace}|${it.name}|${it.image}" } ?: ""
        ImGuiBridge.nativeSetClassIndex(state, lines)
        glView?.kick()
    }

    private fun pushSelectedGame() {
        val pkg = savedLaunchPackage
        val info = if (pkg.isEmpty()) null else GameCatalog.loadLabel(this, pkg)
        ImGuiBridge.nativeSetSelectedGame(info?.first ?: pkg, pkg)
        info?.second?.let { pushIcon(pkg, it) }
        glView?.kick()
    }

    
    private fun pushIcon(pkg: String, icon: android.graphics.drawable.Drawable) {
        runCatching {
            val size = 64
            val bmp = android.graphics.Bitmap.createBitmap(size, size, android.graphics.Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bmp)
            icon.setBounds(0, 0, size, size)
            icon.draw(canvas)
            val px = IntArray(size * size)
            bmp.getPixels(px, 0, size, 0, 0, size, size)
            bmp.recycle()
            ImGuiBridge.nativeSetGameIcon(pkg, size, size, px)
        }
    }

    

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        running = this
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        startForeground(NOTIFICATION_ID, buildNotification())
        savedLaunchPackage = prefs.getString(PREF_LAUNCH_PACKAGE, "") ?: ""
        hideGameInLog = prefs.getBoolean(PREF_HIDE_GAME_LOG, false)
        ImGuiBridge.nativeSetHideGameInLog(hideGameInLog)
        menuScale = prefs.getFloat(PREF_SCALE, 1f)
        ImGuiBridge.nativeSetScale(menuScale)
        ImGuiBridge.nativeSetTabs(prefs.getInt(PREF_TABS, 0x3F))
        ImGuiBridge.nativeSetAgentEnabled(prefs.getBoolean(PREF_AGENT, true))
        ImGuiBridge.nativeSetDumpPath(prefs.getString(PREF_DUMP_PATH, "") ?: "")
        runCatching { getExternalFilesDir(null) } 
        pushSelectedGame()
        pushClassIndex()
        showCollapsed()
        
        scope.launch {
            val result = withContext(Dispatchers.IO) { RootShell.ensureDaemonRunning(this@OverlayService) }
            log("--- Start daemon (auto, on overlay startup) ---\n$result")
            RootShell.lastAbnormalAppExit(this@OverlayService)?.let { (at, message) ->
                if (prefs.getLong(PREF_LAST_EXIT, 0L) != at) {
                    prefs.edit().putLong(PREF_LAST_EXIT, at).apply()
                    log(message)
                }
            }
            reportRecentCrash()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        super.onDestroy()
        AgentRunner.stop()
        if (running === this) running = null
        collapsedView?.let { runCatching { windowManager.removeView(it) } }
        glView?.let { runCatching { windowManager.removeView(it) } }
        removeHud()
        removeEsp()
        scope.cancel()
    }

    private fun buildNotification(): Notification {
        val channelId = "ggnative_overlay"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(channelId, "GGNative overlay", NotificationManager.IMPORTANCE_MIN)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val openAppIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, channelId)
            .setContentTitle("GGNative running")
            .setContentText("Tap to open, or use the floating bubble")
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentIntent(openAppIntent)
            .setOngoing(true)
            .build()
    }

    private fun overlayType(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        else @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE

    

    private fun ensureHud(): TraceHud {
        hud?.let { return it }
        val v = TraceHud(this)
        val dm = resources.displayMetrics
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT, WindowManager.LayoutParams.WRAP_CONTENT, overlayType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START; x = (8 * dm.density).toInt(); y = (64 * dm.density).toInt() }
        windowManager.addView(v, params)
        hud = v
        return v
    }

    private fun ensureEsp(): EspView {
        espView?.let { return it }
        val v = EspView(this)
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT, overlayType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START; x = 0; y = 0 }
        windowManager.addView(v, params)
        espView = v
        return v
    }

    private fun removeEsp() {
        espView?.let { runCatching { windowManager.removeView(it) } }
        espView = null
    }

    private fun removeHud() {
        hud?.let { runCatching { windowManager.removeView(it) } }
        hud = null
    }

    

    private fun showCollapsed() {
        glView?.let { v ->
            hideKeyboard(v)
            runCatching { windowManager.removeView(v) }
        }
        glView = null
        glParams = null

        val binding = OverlayCollapsedBinding.inflate(LayoutInflater.from(this))
        collapsedView = binding.root
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT, WindowManager.LayoutParams.WRAP_CONTENT,
            overlayType(), WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE, PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START; x = 0; y = 200 }

        var downX = 0f; var downY = 0f; var startX = 0; var startY = 0; var moved = false
        binding.root.setOnTouchListener { _, event ->
            when (event.action) {
                MotionEvent.ACTION_DOWN -> {
                    downX = event.rawX; downY = event.rawY; startX = params.x; startY = params.y; moved = false
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (event.rawX - downX).toInt(); val dy = (event.rawY - downY).toInt()
                    if (kotlin.math.abs(dx) > 8 || kotlin.math.abs(dy) > 8) moved = true
                    params.x = startX + dx; params.y = startY + dy
                    runCatching { windowManager.updateViewLayout(binding.root, params) }
                    true
                }
                MotionEvent.ACTION_UP -> { if (!moved) showExpanded(); true }
                else -> false
            }
        }
        windowManager.addView(binding.root, params)
    }

    

    private fun showExpanded() {
        collapsedView?.let { runCatching { windowManager.removeView(it) } }
        collapsedView = null

        val dm = resources.displayMetrics
        if (savedPanelWidthPx <= 0) {
            savedPanelWidthPx = minOf(dm.widthPixels, (440 * dm.density * menuScale).toInt())
            savedPanelHeightPx = minOf((dm.heightPixels * 0.9f).toInt(), (560 * dm.density * menuScale).toInt())
        }
        val params = WindowManager.LayoutParams(
            savedPanelWidthPx, savedPanelHeightPx, overlayType(),
            
            
            
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START; x = savedPanelX; y = savedPanelY }

        val view = ImGuiSurfaceView(this, this)
        glView = view
        glParams = params
        windowManager.addView(view, params)
        view.kick()
    }

    private fun hideKeyboard(v: View) {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(v.windowToken, 0)
    }

    override fun onWantsTextInput(wants: Boolean) {
        val v = glView ?: return
        val p = glParams ?: return
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        if (wants) {
            p.flags = 0 
            runCatching { windowManager.updateViewLayout(v, p) }
            v.requestFocus()
            v.postDelayed({ imm.restartInput(v); imm.showSoftInput(v, InputMethodManager.SHOW_IMPLICIT) }, 60)
        } else {
            imm.hideSoftInputFromWindow(v.windowToken, 0)
            p.flags = WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
            runCatching { windowManager.updateViewLayout(v, p) }
        }
    }

    private var dragDownX = 0f; private var dragDownY = 0f
    private var dragStartX = 0; private var dragStartY = 0
    private var dragStartW = 0; private var dragStartH = 0

    override fun onDragStart(rawX: Float, rawY: Float) {
        val p = glParams ?: return
        dragDownX = rawX; dragDownY = rawY; dragStartX = p.x; dragStartY = p.y
    }

    override fun onDragMove(rawX: Float, rawY: Float) {
        val v = glView ?: return
        val p = glParams ?: return
        p.x = dragStartX + (rawX - dragDownX).toInt()
        p.y = dragStartY + (rawY - dragDownY).toInt()
        savedPanelX = p.x; savedPanelY = p.y
        runCatching { windowManager.updateViewLayout(v, p) }
    }

    override fun onResizeStart(rawX: Float, rawY: Float) {
        val p = glParams ?: return
        dragDownX = rawX; dragDownY = rawY; dragStartW = p.width; dragStartH = p.height
    }

    override fun onResizeMove(rawX: Float, rawY: Float) {
        val v = glView ?: return
        val p = glParams ?: return
        val d = resources.displayMetrics.density
        p.width = (dragStartW + (rawX - dragDownX).toInt()).coerceIn((280 * d).toInt(), (1000 * d).toInt())
        p.height = (dragStartH + (rawY - dragDownY).toInt()).coerceIn((220 * d).toInt(), (1000 * d).toInt())
        savedPanelWidthPx = p.width; savedPanelHeightPx = p.height
        runCatching { windowManager.updateViewLayout(v, p) }
        v.kick()
    }

    

    override fun onAction(action: String) {
        val arg = action.substringAfter(':', "")
        when (action.substringBefore(':')) {
            "collapse" -> showCollapsed()
            "quit" -> scope.launch {
                withContext(Dispatchers.IO) { RootShell.stopDaemon(this@OverlayService) }
                stopSelf()
            }
            "loadGames" -> loadGames()
            "pickGame" -> {
                savedLaunchPackage = arg
                prefs.edit().putString(PREF_LAUNCH_PACKAGE, arg).apply()
                pushSelectedGame()
                val label = cachedGames?.firstOrNull { it.packageName == arg }?.label ?: arg
                log("Выбрана игра: $label ($arg) — жми ЗАПУСК")
            }
            "launch" -> launch()
            "rebuildIndex" -> startClassIndexBuild(rebuild = true)
            "loadGameData" -> loadGameData()
            "dumpAll" -> {
                prefs.edit().putString(PREF_DUMP_PATH, arg).apply()
                dumpAll(arg)
            }
            "pickDumpFolder" -> {
                
                
                val i = Intent(this, FolderPickerActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                try {
                    startActivity(i)
                } catch (e: Exception) {
                    log("Не удалось открыть выбор папки: ${e.message}")
                }
            }
            "setTabs" -> arg.toIntOrNull()?.let { prefs.edit().putInt(PREF_TABS, it).apply() }
            "hideGameLog" -> {
                hideGameInLog = arg == "1"
                prefs.edit().putBoolean(PREF_HIDE_GAME_LOG, hideGameInLog).apply()
            }
            "setScale" -> arg.toFloatOrNull()?.let { newScale ->
                
                val old = menuScale
                menuScale = newScale
                prefs.edit().putFloat(PREF_SCALE, newScale).apply()
                ImGuiBridge.nativeSetScale(newScale)
                val dm = resources.displayMetrics
                if (savedPanelWidthPx > 0 && old > 0f) {
                    savedPanelWidthPx = (savedPanelWidthPx * newScale / old).toInt().coerceAtMost(dm.widthPixels)
                    savedPanelHeightPx = (savedPanelHeightPx * newScale / old).toInt().coerceAtMost(dm.heightPixels)
                }
                val v = glView; val p = glParams
                if (v != null && p != null) {
                    p.width = savedPanelWidthPx; p.height = savedPanelHeightPx
                    runCatching { windowManager.updateViewLayout(v, p) }
                    v.kick()
                }
            }
            "resetWindow" -> {
                savedPanelWidthPx = 0
                showCollapsed(); showExpanded()
            }
            "openLink" -> runCatching {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(arg)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                showCollapsed()
            }
            "classDetails" -> scope.launch {
                val text = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeDumpClass(arg) }.getOrDefault("") }
                text.lineSequence().filter { it.startsWith("[DIAG]") || it.startsWith("ERROR") }.forEach { log(it) }
                ImGuiBridge.nativeSetClassDetails(arg, text)
                glView?.kick()
            }
            "searchMembers" -> {
                
                val p = arg.split("|", limit = 4)
                if (p.size == 4) scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { NativeBridge.nativeSearchMembers(p[0] == "m", p[1] == "1", p[2], p[3]) }.getOrDefault("")
                    }
                    if (res.startsWith("ERROR")) log("Поиск: $res")
                    ImGuiBridge.nativeSetMemberResults(if (res.startsWith("ERROR")) "" else res)
                    glView?.kick()
                }
            }
            "dump" -> {
                val addr = arg.substringBefore('|')
                val title = arg.substringAfter('|', addr)
                scope.launch {
                    log("--- $title @ 0x$addr ---")
                    dumpClassAt(addr, title)
                }
            }
            "setAgent" -> {
                val on = arg == "1"
                prefs.edit().putBoolean(PREF_AGENT, on).apply()
                log(if (on) "Агент хуков: включён, ЗАПУСК сам поставит его в игру."
                else "Агент хуков: выключен, ЗАПУСК вернёт игре её оригинальный libmain.so.")
            }
            "hookThis" -> {
                thisCurrent = arg
                ImGuiBridge.nativeSetTesterInstances((thisSeen[arg] ?: emptyList<String>()).joinToString("\n"))
                AgentRunner.send("HOOKTHIS $arg")
                glView?.kick()
            }
            "readStr" -> scope.launch {
                val res = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("HK_READSTR $arg") }.getOrDefault("ERROR") }
                if (!res.startsWith("ERROR")) { ImGuiBridge.nativeSetStr("$arg $res"); glView?.kick() }
            }
            "writeStr" -> {
                val p = arg.split("|", limit = 2)
                val text = p.getOrElse(1) { "" }
                scope.launch {
                    
                    val res = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("HK_WRITESTR ${p[0]} $text") }.getOrDefault("ERROR") }
                    ImGuiBridge.nativeSetTesterStatus(
                        if (res.startsWith("ERROR")) "Строка не записана: ${res.removePrefix("ERROR: ")}" else "Строка записана в 0x${p[0]}"
                    )
                    delay(250)
                    if (testInst.isNotEmpty()) testReadNow() else glView?.kick()
                }
            }
            "espStart" -> espStart(arg)
            "espToggle" -> {
                if (!espSelected.remove(arg)) espSelected.add(arg)
                espAll = false
                if (espHookMode) AgentRunner.send("ESPTOG $arg")
                espPushState(); espSend()
            }
            "espAll" -> {
                espAll = arg == "1"
                if (espAll) espSelected.addAll(espFound) else espSelected.clear()
                if (espHookMode) AgentRunner.send("ESPALL $arg")
                espPushState(); espSend()
            }
            "agentInject" -> {
                val pkg = savedLaunchPackage
                if (pkg.isEmpty()) { log("Сначала выбери игру"); return }
                scope.launch {
                    log("--- Внедряю агент в идущую игру $pkg ---")
                    
                    withContext(Dispatchers.IO) { AgentRunner.prepare(pkg) }
                    
                    
                    
                    
                    agentLoaded = false
                    thisSeen.clear()
                    AgentRunner.onLine = { l -> onAgentLine(l) }
                    AgentRunner.start()
                    val res = withContext(Dispatchers.IO) {
                        runCatching { AgentRunner.inject(this@OverlayService, pkg) }.getOrElse { "ERROR: ${it.message}" }
                    }
                    res.lineSequence().filter { it.isNotBlank() }.forEach { log("Агент: $it") }
                    
                    delay(1500)
                    val boot = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("HK_BOOTLOG") }.getOrDefault("") }
                    boot.lineSequence().filter { it.isNotBlank() }.forEach { log("Агент(старт): $it") }
                    if (res.startsWith("ERROR")) {
                        AgentRunner.stop()
                    } else if (!agentLoaded) {
                        
                        ImGuiBridge.nativeSetTesterRun(1)
                    }
                    glView?.kick()
                }
            }
            "apiScan" -> { apiFns.clear(); pushApiFns(1); AgentRunner.send("APISCAN") }
            "apiTest" -> {
                val a = arg.split("|")
                AgentRunner.send("APITEST ${a.getOrElse(0){""}} ${a.getOrElse(1){""}}")
                
                AgentRunner.send("NAMEAPI " + a.joinToString(" ").trim())
                
                AgentRunner.send("APIDUMP " + a.joinToString(" ").trim())
            }
            "sceneCfg" -> sceneCfg = arg
            "espAuto" -> AgentRunner.send("ESPALL $arg")
            "hud" -> { if (arg == "0") removeHud() }
            "sceneLoad" -> {
                val c = sceneCfg
                if (c == null) {
                    log("Сцена: не нашёл методы Unity (GameObject / Transform) в этой игре")
                    ImGuiBridge.nativeSetScene("", 2)
                } else {
                    sceneObjs.clear()
                    AgentRunner.send("SCENE $c")
                }
            }
            "espRescan" -> espForceFull = true
            "espStop" -> espStop()
            "setField" -> AgentRunner.send("SETFIELD " + arg.split("|").joinToString(" "))
            "setFieldOff" -> {
                
                val p = arg.split("|", limit = 2)
                AgentRunner.send("SETFIELDOFF ${p[0]}")
                p.getOrNull(1)?.split(";")?.forEach { one ->
                    val q = one.split(",")
                    if (q.size == 2 && q[0].isNotEmpty()) AgentRunner.send("SETFIELD ${p[0]} ${q[0]} ${q[1]}")
                }
            }
            "unhookCall" -> AgentRunner.send("UNHOOKCALL $arg")
            "watchThis" -> AgentRunner.send("HOOKTHIS $arg")
            "callNow" -> AgentRunner.send("CALL " + arg.split("|", limit = 7).joinToString(" "))
            "patch" -> AgentRunner.send("PATCH " + arg.split("|", limit = 3).joinToString(" "))
            "unpatch" -> AgentRunner.send("UNPATCH $arg")
            "trace" -> {
                val tp = arg.split("|", limit = 2)
                ensureHud().add(tp[0], tp.getOrElse(1) { tp[0] })
                AgentRunner.send("TRACE ${tp[0]}")
            }
            "untrace" -> { AgentRunner.send("UNTRACE $arg"); hud?.remove(arg) }
            "traceReset" -> AgentRunner.send("TRACERESET $arg")
            "hookCall" -> AgentRunner.send("HOOKCALL " + arg.split("|").joinToString(" "))
            "unhook" -> { AgentRunner.send("UNHOOK $arg"); thisSeen.remove(arg) }
            "testFind" -> scope.launch {
                val res = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("FIND_INSTANCES $arg 60") }.getOrDefault("ERROR") }
                if (res.startsWith("ERROR")) ImGuiBridge.nativeSetTesterStatus("Поиск объектов: $res")
                ImGuiBridge.nativeSetTesterInstances(if (res.startsWith("ERROR")) "" else res)
                glView?.kick()
            }
            "testRead" -> {
                val p = arg.split("|")
                if (p.size == 2) { testInst = p[0]; testSize = p[1].toIntOrNull() ?: 0x40; scope.launch { testReadNow() } }
            }
            "testWrite" -> {
                val p = arg.split("|", limit = 2)
                if (p.size == 2) scope.launch {
                    val res = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("WRITE_MEM ${p[0]} ${p[1]}") }.getOrDefault("ERROR") }
                    ImGuiBridge.nativeSetTesterStatus(if (res.startsWith("ERROR")) "Запись не удалась: $res" else "Записано по 0x${p[0]}: $res")
                    if (testInst.isNotEmpty()) testReadNow() else glView?.kick()
                }
            }
            "testAuto" -> {
                testAutoJob?.cancel()
                val p = arg.split("|")
                if (p.size == 3 && p[0] == "1") {
                    testInst = p[1]; testSize = p[2].toIntOrNull() ?: 0x40
                    testAutoJob = scope.launch { while (isActive) { testReadNow(); delay(100) } }
                }
            }
            "copyLog" -> copyChunked("log", savedLogText.toString())
            "copyDump" -> copyChunked("dump", lastDumpText)
            "clearLog" -> { savedLogText.clear(); ImGuiBridge.nativeSetLog(""); glView?.kick() }
        }
    }

    
    private var espCfg: List<String>? = null        
    private var espKlass = ""
    private var espAll = false
    private val espSelected = LinkedHashSet<String>()
    private var espFound: List<String> = emptyList()
    private var espSentKey = ""
    private var espJob: Job? = null
    private var espForceFull = true
    private var espHookMode = false                 
    private var espFallback: List<String>? = null   
    private val sceneObjs = LinkedHashMap<String, String>()  
    private var sceneCfg: String? = null            
    
    private val apiFns = LinkedHashMap<String, String>()

    private fun pushApiFns(state: Int) {
        ImGuiBridge.nativeSetApiFns(apiFns.entries.joinToString("\n") { "${it.key}|${it.value}" }, state)
        glView?.kick()
    }
    private val espNames = HashMap<String, String>()

    private fun espPushState() {
        ImGuiBridge.nativeSetEspInstances(espFound.joinToString("\n"))
        ImGuiBridge.nativeSetEspSelection(espSelected.joinToString("\n"), espAll)
        glView?.kick()
    }

    private fun espSend() {
        val c = espCfg ?: return
        val addrs = espFound.joinToString(",") { (if (it in espSelected) "+" else "") + it }
        val key = "$espKlass|$addrs"
        if (key == espSentKey) return
        espSentKey = key
        if (espSelected.isEmpty()) removeEsp() else ensureEsp().setNames(espNames)
        AgentRunner.send("ESPSET ${c.joinToString(" ")} $espKlass" + if (addrs.isEmpty()) "" else " $addrs")
    }

    private fun espStart(arg: String) {
        val p = arg.split("|")
        if (p.size < 11) return
        espJob?.cancel()
        espKlass = p[0]
        espCfg = p.subList(1, 9)
        espAll = false
        espSelected.clear()
        espFound = emptyList()
        espSentKey = ""
        espForceFull = true
        espHookMode = p[9] != "-" || p[10] != "-"
        espFallback = null
        if (p[10] != "-") {
            
            espJob = null
            espFallback = p 
            ensureEsp().setNames(espNames)
            AgentRunner.send("ESPFIND ${espCfg!!.subList(0, 7).joinToString(" ")} ${espCfg!![7]} $espKlass ${p[10].replace(',', ' ')}")  
            espPushState()
            return
        }
        if (p[9] != "-") {
            
            espJob = null
            ensureEsp().setNames(espNames)
            AgentRunner.send("ESPHOOK ${espCfg!!.subList(0, 7).joinToString(" ")} ${p[9]}")
            espPushState()
            return
        }
        espStartScan()
    }

    private fun espStartScan() {
        espJob?.cancel()
        espJob = scope.launch {
            
            
            var lastFull = 0L
            while (isActive) {
                val now = System.currentTimeMillis()
                val full = espForceFull || (espFound.isEmpty() && now - lastFull > 8000) || now - lastFull > 45000
                espForceFull = false
                val res = withContext(Dispatchers.IO) {
                    runCatching { NativeBridge.nativeRawCommand("FIND_INSTANCES $espKlass 200" + if (full) "" else " fast") }.getOrDefault("ERROR")
                }
                if (full) lastFull = System.currentTimeMillis()
                if (!res.startsWith("ERROR")) {
                    val found = res.lineSequence().filter { it.isNotBlank() }.toList()
                    espFound = if (full) found else (espFound + found).distinct().sorted()
                    if (full) espSelected.retainAll(espFound.toSet())
                    if (espAll) espSelected.addAll(espFound)
                    espPushState()
                    espSend()
                }
                delay(if (espFound.isEmpty()) 2000 else 1200)
            }
        }
    }

    private fun espStop() {
        espHookMode = false
        espJob?.cancel(); espJob = null
        espCfg = null; espAll = false; espSelected.clear(); espFound = emptyList(); espSentKey = ""
        AgentRunner.send("ESPOFF")
        removeEsp()
        espPushState()
    }

    
    private var agentLoaded = false

    private fun onAgentLine(line: String) {
        mainHandler.post {
            if (line.startsWith("GG|ESP ")) {
                espView?.update(line.removePrefix("GG|ESP ").trim())
            } else if (line.startsWith("GG|APIFN ")) {
                
                val t = line.removePrefix("GG|APIFN ").trim().split(' ')
                if (t.size >= 4) {
                    apiFns[t[0]] = "${t[1]}|${t[2]}|${t[3]}|"
                    pushApiFns(2)
                }
            } else if (line.startsWith("GG|APITEST ")) {
                
                val t = line.removePrefix("GG|APITEST ").trim().split(' ', limit = 2)
                if (t.size == 2) {
                    val old = apiFns[t[0]]?.split("|") ?: listOf("", "", "")
                    apiFns[t[0]] = "${old.getOrElse(0){""}}|${old.getOrElse(1){""}}|${old.getOrElse(2){""}}|${t[1]}"
                    pushApiFns(2)
                }
                log("Экспорты: " + line.removePrefix("GG|APITEST "))
            } else if (line.startsWith("GG|SCN ")) {
                
                val t = line.removePrefix("GG|SCN ").trim().split(' ', limit = 4)
                if (t.size == 4) sceneObjs[t[0]] = "${t[1]}|${t[2]}|${t[3]}"
            } else if (line == "GG|SCNEND") {
                ImGuiBridge.nativeSetScene(
                    sceneObjs.entries.joinToString("\n") { (addr, rest) ->
                        val p = rest.split("|", limit = 3)
                        "$addr|${p[0]}|${p[1]}|${p[2]}|"
                    }, 2
                )
                glView?.kick()
            } else if (line.startsWith("GG|ESPFAIL ")) {
                log("ESP: " + line.removePrefix("GG|ESPFAIL ") + " — перехожу на другой способ")
                espFallback?.let { p ->
                    espFallback = null
                    if (p[9] != "-") {
                        AgentRunner.send("ESPHOOK ${espCfg!!.subList(0, 7).joinToString(" ")} ${p[9]}")
                    } else {
                        espHookMode = false
                        espForceFull = true
                        espStartScan()
                    }
                }
            } else if (line.startsWith("GG|ESPL ")) {
                
                if (espHookMode) {
                    val t = line.removePrefix("GG|ESPL ").trim().split(' ')
                    espAll = t.firstOrNull() == "all=1"
                    val found = ArrayList<String>()
                    val sel = LinkedHashSet<String>()
                    for (x in t.drop(1)) {
                        val c = x.indexOf(':')
                        if (c <= 0) continue
                        found.add(x.substring(0, c))
                        if (x.substring(c + 1) == "1") sel.add(x.substring(0, c))
                    }
                    espFound = found
                    espSelected.clear(); espSelected.addAll(sel)
                    if (sel.isEmpty()) removeEsp() else ensureEsp().setNames(espNames)
                    espPushState()
                }
            } else if (line.startsWith("GG|ESPN ")) {
                
                for (t in line.removePrefix("GG|ESPN ").trim().split(' ')) {
                    val eq = t.indexOf('=')
                    if (eq > 0) espNames[t.substring(0, eq)] = t.substring(eq + 1)
                }
                espView?.setNames(espNames)
                ImGuiBridge.nativeSetEspNames(espNames.entries.joinToString("\n") { "${it.key}=${it.value}" })
                glView?.kick()
            } else if (line.startsWith("GG|CALLRES ")) {
                ImGuiBridge.nativeSetCallResult(line.removePrefix("GG|CALLRES ")); glView?.kick()
            } else if (line.startsWith("GG|TRACE ")) {
                val tr = line.removePrefix("GG|TRACE ").trim()
                ImGuiBridge.nativeSetTrace(tr)
                val tp = tr.split(' ')
                if (tp.size >= 2) tp[1].toLongOrNull()?.let { if (it > 0) hud?.hit(tp[0], it) }
                glView?.kick()
            } else if (line.startsWith("GG|THIS ")) {
                
                val p = line.removePrefix("GG|THIS ").trim().split(' ')
                if (p.size == 2) {
                    ImGuiBridge.nativeSetThis("${p[0]} ${p[1]}")
                    val list = thisSeen.getOrPut(p[0]) { mutableListOf() }
                    if (!list.contains(p[1])) list.add(p[1])
                    if (p[0] == thisCurrent) { ImGuiBridge.nativeSetTesterInstances(list.joinToString("\n")); glView?.kick() }
                }
            } else if (line.startsWith("GG|")) {
                if (line.startsWith("GG|script loaded")) {
                    AgentRunner.send("SELFTEST")
                    
                    
                    
                    agentLoaded = true
                    ImGuiBridge.nativeSetTesterRun(2)
                    glView?.kick()
                }
                log(line.removePrefix("GG|"))
            } else if (line.isNotBlank()) log("[agent] $line")
        }
    }

    
    private val thisSeen = HashMap<String, MutableList<String>>() 
    private var thisCurrent = ""
    private var testInst = ""
    private var testSize = 0x40
    private var testAutoJob: Job? = null

    private suspend fun testReadNow() {
        val res = withContext(Dispatchers.IO) { runCatching { NativeBridge.nativeRawCommand("READ_MEM $testInst $testSize") }.getOrDefault("ERROR") }
        if (res.startsWith("ERROR")) ImGuiBridge.nativeSetTesterStatus("Чтение: $res") else ImGuiBridge.nativeSetTesterMem(res.trim())
        glView?.kick()
    }

    private fun loadGames() {
        
        
        val known = cachedGames
        if (known != null) pushGames(known)
        scope.launch {
            val loaded = withContext(Dispatchers.IO) { GameCatalog.load(this@OverlayService) }
            val changed = known == null || known.size != loaded.size ||
                known.map { it.packageName to it.isIl2Cpp } != loaded.map { it.packageName to it.isIl2Cpp }
            cachedGames = loaded
            if (changed) pushGames(loaded)
            else pushGames(loaded, icons = false) 
        }
    }

    private fun pushGames(games: List<GameCatalog.Game>, icons: Boolean = true) {
        ImGuiBridge.nativeSetGames(games.joinToString("\n") {
            "${it.packageName}|${it.label.replace('|', ' ').replace('\n', ' ')}|${if (it.isIl2Cpp) 1 else 0}"
        })
        glView?.kick()
        if (!icons) return
        scope.launch(Dispatchers.Default) {
            for (g in games) g.icon?.let { pushIcon(g.packageName, it) }
            mainHandler.post { glView?.kick() }
        }
    }

    private fun copyChunked(source: String, text: String) {
        mainHandler.post {
            if (text.isEmpty()) { log("--- Нечего копировать ---"); return@post }
            
            
            
            val changed = if (source == "log") savedLogText.length != clipLenAfterNotice else clipSnapshot != text
            if (clipSource != source || clipSnapshot == null || changed || clipPart >= clipParts) {
                clipSource = source; clipSnapshot = text; clipPart = 0
            }
            val full = clipSnapshot!!
            val file = if (clipPart == 0) try {
                val f = java.io.File(getExternalFilesDir(null), "ggnative_$source.txt")
                f.writeText(full); f.absolutePath
            } catch (e: Exception) { null } else null
            val parts = maxOf(1, (full.length + kClipChunk - 1) / kClipChunk)
            clipParts = parts
            val start = clipPart * kClipChunk
            val chunk = full.substring(start, minOf(full.length, start + kClipChunk))
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.setPrimaryClip(android.content.ClipData.newPlainText("GGNative $source", chunk))
            } catch (e: Exception) {
                log("--- Clipboard failed: ${e.message} ---")
            }
            clipPart++
            
            
            val msg = if (parts == 1) "--- Скопировано ${chunk.length} символов ---"
                      else "--- Скопирована часть $clipPart/$parts (${chunk.length} символов), нажми ещё раз для следующей ---"
            log(msg + (if (file != null) "\n--- Полностью сохранено: $file ---" else ""))
            clipLenAfterNotice = savedLogText.length
        }
    }

    

    private suspend fun resolvePid(pkg: String): Int? {
        val listRaw = withContext(Dispatchers.IO) { NativeBridge.nativeListProcesses() }
        return listRaw.lines().firstOrNull { it.substringAfter(":", "") == pkg }
            ?.substringBefore(":")?.toIntOrNull()
    }

    private fun launch() {
        val pkg = savedLaunchPackage
        if (pkg.isEmpty()) { log("Сначала выбери игру"); return }
        if (busy) return
        ImGuiBridge.nativeShowTab(ImGuiBridge.TAB_LOG)
        pushStatus(true, "Запуск $pkg...")
        scope.launch {
            try {
                savedClassIndex = null
                dataLoaded = false
                ImGuiBridge.nativeSetDataState(0)
                ImGuiBridge.nativeSetDataProgress(0)
                pushClassIndex()
                log("=== GGNative App Build: ${BuildConfig.BUILD_TIME} ===")
                
                
                
                
                
                
                
                val daemonResult = withContext(Dispatchers.IO) { RootShell.ensureDaemonRunning(this@OverlayService) }
                log("--- Start daemon ---\n$daemonResult")
                
                withContext(Dispatchers.IO) { Thread.sleep(400) }

                AgentRunner.stop()
                espStop()
                agentLoaded = false
                ImGuiBridge.nativeSetTesterRun(0)
                if (prefs.getBoolean(PREF_AGENT, true)) {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { AgentRunner.install(this@OverlayService, pkg) }.getOrElse { "ERROR: ${it.message}" }
                    }
                    res.lineSequence().filter { it.isNotBlank() }.forEach { log("Агент: $it") }
                    val err = if (res.startsWith("ERROR")) res else withContext(Dispatchers.IO) { AgentRunner.prepare(pkg) }
                    if (err != null) log("Агент хуков не поставлен: ${err.removePrefix("ERROR: ")}") else {
                        thisSeen.clear()
                        AgentRunner.onLine = { l -> onAgentLine(l) }
                        AgentRunner.start()
                        ImGuiBridge.nativeSetTesterRun(1)
                    }
                    glView?.kick()
                } else {
                    withContext(Dispatchers.IO) { runCatching { AgentRunner.uninstall(pkg) } }
                }
                log("--- Запуск $pkg, жду загрузку метаданных IL2CPP ---")
                pushStatus(true, "Жду загрузку метаданных...")
                var launchError: String? = null
                val raw = withTimeoutOrNull(100_000L) {
                    withContext(Dispatchers.IO) {
                        NativeBridge.nativeDecryptMetadata(pkg, "0", "0", 60000) { line ->
                            mainHandler.post {
                                if (line.startsWith("ERR ")) launchError = line
                                if (line.isNotBlank()) log(line)
                            }
                        }
                    }
                }
                if (AgentRunner.running) {
                    scope.launch {
                        delay(40_000)
                        if (AgentRunner.running && !agentLoaded) {
                            log("Агент хуков не загрузился за 40с. Хуки не заработают в этой игре, поля и строки работают и без него.")
                            ImGuiBridge.nativeSetTesterRun(0)
                            glView?.kick()
                        }
                    }
                }
                if (raw == null) { log("Метаданные: нет ответа от ggcore за 100с — нажми ЗАПУСК ещё раз."); return@launch }
                if (raw.startsWith("ERROR")) { log(raw); return@launch }
                delay(100)

                val pid = resolvePid(pkg)
                if (pid == null) { log("Процесс $pkg не найден — игра закрылась?"); return@launch }
                if (launchError != null) log("Метаданные по строкам не найдены — ищу классы по структуре")
                log("--- Подключение к pid $pid (классы ищутся по структуре, без имён) ---")
                pushStatus(true, "Подключение к pid $pid...")
                var attached = false
                for (attempt in 1..4) {
                    val errorOut = arrayOfNulls<String>(1)
                    val ok = withTimeoutOrNull(600_000L) {
                        withContext(Dispatchers.IO) { NativeBridge.nativeAttachEncrypted(pid, "*", errorOut) }
                    }
                    when (ok) {
                        true -> {
                            log("Подключено к pid $pid.")
                            errorOut[0]?.lineSequence()?.forEach { if (it.isNotBlank()) log(it) }
                            attached = true
                        }
                        null -> log("  попытка $attempt: нет ответа за 600с")
                        false -> log("  попытка $attempt: ${errorOut[0] ?: "unknown error"}")
                    }
                    if (attached) break
                    
                    
                    
                    if (ok == null) {
                        log("Подключение не ответило за 600с; проверь лог ggcore перед новым ЗАПУСКОМ.")
                        pushStatus(false, "Подключение не ответило за 600с")
                        return@launch
                    }
                    if (ok == false && errorOut[0]?.contains("none yet") != true) break
                    log("  жду 15с, пока игра создаст классы...")
                    delay(15000)
                }
                if (!attached) {
                    log("Не удалось подключиться — см. ошибку выше.")
                    reportRecentCrash(showMissing = true)
                    pushStatus(false, "Не удалось подключиться")
                    return@launch
                }
                pushStatus(false, "Подключено к pid $pid")
                startClassIndexBuild()
            } catch (t: Throwable) {
                log("Launch crashed: ${t.stackTraceToString()}")
            } finally {
                if (busy) pushStatus(false, status)
            }
        }
    }

    private fun startClassIndexBuild(rebuild: Boolean = false) {
        if (classIndexBuilding) return
        classIndexBuilding = true
        savedClassIndex = null
        pushClassIndex()
        log("--- Строю индекс классов (один проход по памяти) ---")
        scope.launch {
            val started = System.currentTimeMillis()
            val raw = withTimeoutOrNull(90_000L) {
                withContext(Dispatchers.IO) { NativeBridge.nativeClassIndex(rebuild) }
            }
            classIndexBuilding = false
            when {
                raw == null -> log("Индекс классов: нет ответа от демона за 90с")
                raw.startsWith("ERROR") -> log("Индекс классов: $raw")
                else -> {
                    val list = mutableListOf<IndexedClass>()
                    for (line in raw.lines()) {
                        if (line.startsWith("[DIAG]")) { log(line); continue }
                        val parts = line.split("|")
                        if (parts.size < 3 || parts[2].isEmpty()) continue
                        list.add(IndexedClass(parts[0], parts[1], parts[2], parts.getOrElse(3) { "" }))
                    }
                    savedClassIndex = list
                    log("Индекс классов готов: ${list.size} классов за " +
                        "${(System.currentTimeMillis() - started) / 1000.0}с — вкладка Поиск")
                }
            }
            pushClassIndex()
        }
    }

    private suspend fun dumpClassAt(addr: String, title: String) {
        try {
            val dumpRaw = withContext(Dispatchers.IO) { NativeBridge.nativeDumpClass(addr) }
            log("--- C# Dump of 0x$addr ---")
            log(if (dumpRaw.length > 16384) dumpRaw.take(16384) + "\n\n... [TRUNCATED ${dumpRaw.length - 16384} chars]" else dumpRaw)
            lastDumpText = dumpRaw
            ImGuiBridge.nativeSetDump("$title  @ 0x$addr", dumpRaw)
            glView?.kick()
        } catch (t: Throwable) {
            log("DUMP_CLASS crashed: ${t.stackTraceToString()}")
        }
    }

    
    
    
    private var dataLoaded = false

    private fun loadGameData() {
        scope.launch {
            log("--- Загрузка данных игры в память ---")
            ImGuiBridge.nativeSetDataState(1)
            glView?.kick()
            var ok = false
            val res = withContext(Dispatchers.IO) {
                NativeBridge.nativeDumpAll("-") { line ->
                    if (line.contains("Done:")) ok = true
                    if (line.startsWith("PROGRESS ")) {
                        line.removePrefix("PROGRESS ").trim().toIntOrNull()?.let {
                            ImGuiBridge.nativeSetDataProgress(it)
                            glView?.kick()
                        }
                    } else {
                        mainHandler.post { if (line.isNotBlank() && !line.startsWith("STAGED ")) log(line) }
                    }
                }
            }
            if (res.isNotBlank()) log(res)
            if (res.startsWith("ERROR")) reportRecentCrash(showMissing = true)
            ImGuiBridge.nativeSetDataProgress(100)
            if (ok) dataLoaded = true
            ImGuiBridge.nativeSetDataState(if (ok) 2 else 0)
            
            if (ok) repeat(24) { glView?.kick(); delay(40) }
            log(if (ok) "Данные игры загружены — классы в Инспекторе открываются сразу" else "Загрузка данных не удалась")
            glView?.kick()
        }
    }

    private fun dumpAll(path: String) {
        scope.launch {
            log("--- DUMP ALL: полный дамп всех классов в $path ---")
            var staged: Pair<String, String>? = null
            
            ImGuiBridge.nativeSetDataProgress(0)
            if (!dataLoaded) ImGuiBridge.nativeSetDataState(1)
            var dumped = false
            val res = withContext(Dispatchers.IO) {
                NativeBridge.nativeDumpAll(path) { line ->
                    
                    
                    
                    if (line.contains("Done:")) dumped = true
                    if (line.startsWith("PROGRESS ")) {
                        line.removePrefix("PROGRESS ").trim().toIntOrNull()?.let {
                            ImGuiBridge.nativeSetDataProgress(it)
                            glView?.kick()
                        }
                    } else if (line.startsWith("STAGED ")) {
                        val p = line.removePrefix("STAGED ").trim().split(' ', limit = 2)
                        if (p.size == 2) staged = p[0] to p[1]
                    } else {
                        mainHandler.post { if (line.isNotBlank()) log(line) }
                    }
                }
            }
            if (res.isNotBlank()) log(res)
            if (res.startsWith("ERROR")) reportRecentCrash(showMissing = true)
            staged?.let { (tmp, dest) -> copyDumpViaRoot(tmp, dest) }
            ImGuiBridge.nativeSetDataProgress(100)
            if (dumped && !dataLoaded) {
                dataLoaded = true
                ImGuiBridge.nativeSetDataState(2) 
                repeat(24) { glView?.kick(); delay(40) }
            } else if (!dumped && !dataLoaded) {
                ImGuiBridge.nativeSetDataState(0)
            }
            glView?.kick()
        }
    }

    private suspend fun copyDumpViaRoot(tmp: String, dest: String) {
        val dir = dest.substringBeforeLast('/', "")
        
        
        
        
        withContext(Dispatchers.IO) {
            runCatching {
                ProcessBuilder("su", "-c", "rmdir '$dir' 2>/dev/null; rmdir '${dir.substringBeforeLast('/', "")}' 2>/dev/null")
                    .start().waitFor()
            }
        }
        
        
        
        
        
        
        
        
        val findMp = "awk '{print \$2}' /proc/mounts | awk 'length > m && index(\"$dest\", \$0)==1 {m=length; p=\$0} END{print p}'"
        val remountCopy =
            "MP=\$($findMp); [ -z \"\$MP\" ] && MP=/mnt/windows; " +
            "mount -o remount,rw \"\$MP\" 2>/dev/null; " +
            "cat '$tmp' > '$dest' && echo OK; " +
            "mount -o remount,ro \"\$MP\" 2>/dev/null"
        val variants = listOf(
            "su" to "cat '$tmp' > '$dest' && echo OK",
            "su (remount rw)" to remountCopy,
            "su (cp)" to "cp -f '$tmp' '$dest' && echo OK",
            "su (toybox)" to "toybox cp -f '$tmp' '$dest' && echo OK",
            "su (dd)" to "dd if='$tmp' of='$dest' && echo OK",
            "sh" to "cat '$tmp' > '$dest' && echo OK"
        )
        var done = false
        for ((label, script) in variants) {
            if (done) break
            val out = withContext(Dispatchers.IO) {
                try {
                    val cmd = if (label.startsWith("su")) arrayOf("su", "-c", script)
                              else arrayOf("sh", "-c", script)
                    val p = ProcessBuilder(*cmd).redirectErrorStream(true).start()
                    val text = p.inputStream.bufferedReader().readText()
                    p.waitFor()
                    text
                } catch (e: Exception) {
                    "EXC ${e.message}"
                }
            }
            if (out.contains("OK")) {
                done = true
            } else {
                log("[$label] $dest: ${out.trim().take(160).ifEmpty { "(нет вывода)" }}")
            }
        }
        if (done) {
            withContext(Dispatchers.IO) {
                runCatching { ProcessBuilder("su", "-c", "rm -f '$tmp'").start().waitFor() }
            }
            log("Дамп сохранён: $dest")
        } else {
            log("Не удалось скопировать в $dest — дамп остался: $tmp")
        }
    }

    companion object {
        private const val NOTIFICATION_ID = 1
        private const val PREF_LAUNCH_PACKAGE = "launch_package"
        private const val PREF_LAST_CRASH = "last_crash_fingerprint"
        private const val PREF_LAST_EXIT = "last_abnormal_exit_timestamp"
        private const val PREF_HIDE_GAME_LOG = "hide_game_in_log"
        private const val PREF_SCALE = "menu_scale"
        private const val PREF_TABS = "tabs_mask2"
        private const val PREF_AGENT = "agent_hooks"
        private const val PREF_DUMP_PATH = "dump_path"

        
        
        @Volatile private var running: OverlayService? = null

        fun onDumpFolderPicked(path: String) {
            running?.applyPickedDumpPath(path)
        }
    }

    private fun applyPickedDumpPath(path: String) {
        prefs.edit().putString(PREF_DUMP_PATH, path).apply()
        ImGuiBridge.nativeSetDumpPath(path) 
        log("Путь для дампа: $path")
        glView?.kick()
    }
}
