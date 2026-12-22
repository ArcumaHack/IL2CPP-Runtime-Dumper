package com.ggnative.app

import android.content.Context
import java.io.File
import java.util.concurrent.Executors
import java.util.zip.ZipFile







object AgentRunner {

    @Volatile var onLine: (String) -> Unit = {}
    @Volatile private var polling = false
    @Volatile private var gen = 0
    private val sender = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }

    private val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

     
    val running: Boolean get() = polling

     
    private fun stage(context: Context): String? {
        val root = File(context.filesDir, "agent")
        try {
            ZipFile(context.applicationInfo.sourceDir).use { zip ->
                for (abi in abis) {
                    val e = zip.getEntry("lib/$abi/libggagent.so") ?: continue
                    val out = File(root, "$abi/libggagent.so")
                    out.parentFile?.mkdirs()
                    zip.getInputStream(e).use { i -> out.outputStream().use { o -> i.copyTo(o) } }
                    out.setReadable(true, false)
                    out.parentFile?.setExecutable(true, false)
                }
            }
            root.setExecutable(true, false)
            root.setReadable(true, false)
        } catch (e: Exception) {
            return "не удалось достать агент из APK: ${e.message}"
        }
        return null
    }

     
    fun install(context: Context, pkg: String): String {
        stage(context)?.let { return "ERROR: $it" }
        return NativeBridge.nativeRawCommand("HK_INSTALL $pkg ${File(context.filesDir, "agent").absolutePath}")
    }

     
    fun inject(context: Context, pkg: String): String {
        stage(context)?.let { return "ERROR: $it" }
        return NativeBridge.nativeRawCommand("HK_INJECT $pkg ${File(context.filesDir, "agent").absolutePath}")
    }

     
    fun uninstall(pkg: String): String = NativeBridge.nativeRawCommand("HK_UNINSTALL $pkg")

     
    fun prepare(pkg: String): String? {
        val r = NativeBridge.nativeRawCommand("HK_PREPARE $pkg")
        return if (r.startsWith("ERROR")) r else null
    }

    fun start() {
        if (polling) return
        polling = true
        val my = ++gen
        Thread {
            while (polling && gen == my) {
                val res = runCatching { NativeBridge.nativeRawCommand("HK_POLL") }.getOrDefault("ERROR")
                var got = false
                if (!res.startsWith("ERROR") && res.isNotEmpty()) {
                    
                    var lastEsp: String? = null
                    val trace = LinkedHashMap<String, String>()
                    val rest = ArrayList<String>()
                    for (l in res.lineSequence()) {
                        if (l.isBlank()) continue
                        got = true
                        when {
                            l.startsWith("GG|ESP ") -> lastEsp = l
                            l.startsWith("GG|TRACE ") -> trace[l.removePrefix("GG|TRACE ").substringBefore(' ')] = l
                            else -> rest.add(l)
                        }
                    }
                    rest.forEach { onLine(it) }
                    trace.values.forEach { onLine(it) }
                    lastEsp?.let { onLine(it) }
                }
                try { Thread.sleep(if (got) 8 else 25) } catch (_: InterruptedException) { break }
            }
        }.apply { isDaemon = true }.start()
    }

    fun stop() {
        polling = false
        gen++
    }

     
    fun send(line: String) {
        if (!polling) return
        sender.execute { runCatching { NativeBridge.nativeRawCommand("HK_SEND $line") } }
    }
}
