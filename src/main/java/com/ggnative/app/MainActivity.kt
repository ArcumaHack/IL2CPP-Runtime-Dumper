package com.ggnative.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.method.ScrollingMovementMethod
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.ggnative.app.databinding.ActivityMainBinding





class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var attachedPid: Int = -1
    private var lastClassAddressHex: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.outputText.movementMethod = ScrollingMovementMethod()

        binding.btnStartDaemon.setOnClickListener { startDaemon() }
        binding.btnRefreshProcesses.setOnClickListener { refreshProcesses() }
        binding.btnAttach.setOnClickListener { attachToSelected() }
        binding.btnFindClass.setOnClickListener { findClass() }
        binding.btnGetMethods.setOnClickListener { getMethods() }
        binding.btnDumpClass.setOnClickListener { dumpClass() }
        binding.btnDebugInfo.setOnClickListener { debugInfo() }
        binding.btnLaunchOverlay.setOnClickListener { launchOverlay() }
        binding.btnCaptureStrings.setOnClickListener { captureStrings() }

        
        
        
        
        launchOverlayThenClose()
    }

    override fun onResume() {
        super.onResume()
        
        
        
        
        
        
        
        
        launchOverlayThenClose()
    }

    
    
    
    
    
    
    
    private fun launchOverlayThenClose() {
        val startedOrAlreadyRunning = launchOverlay()
        if (startedOrAlreadyRunning) finish()
    }

    
    
    
    
    
    private fun captureStrings() {
        val hexOffset = binding.captureOffsetInput.text.toString().trim()
        if (hexOffset.isEmpty()) {
            Toast.makeText(this, "Enter a hex file offset first", Toast.LENGTH_SHORT).show()
            return
        }
        lifecycleScope.launch {
            try {
                log("--- Capturing strings at offset 0x$hexOffset (play the game now) ---")
                val raw = withContext(Dispatchers.IO) { NativeBridge.nativeCaptureStrings(hexOffset, 15) }
                if (raw.startsWith("ERROR")) {
                    log(raw)
                    return@launch
                }
                val allLines = raw.lines().filter { it.isNotBlank() }
                val diagLines = allLines.filter { it.startsWith("[DIAG]") }
                val strings = allLines.filter { !it.startsWith("[DIAG]") }
                diagLines.forEach { log(it) }
                log("Captured ${strings.size} unique strings:")
                if (strings.isEmpty()) {
                    log("  (none — see [DIAG] lines above for why)")
                } else {
                    strings.forEachIndexed { i, s -> log("  [$i] \"$s\"") }
                }
            } catch (e: Exception) {
                log("CAPTURE_STRINGS crashed: ${e.stackTraceToString()}")
            } catch (t: Throwable) {
                log("CAPTURE_STRINGS fatal throwable: ${t.stackTraceToString()}")
            }
        }
    }

    
    
    
    
    
    
    
    private fun launchOverlay(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(this)) {
            log("Requesting 'draw over other apps' permission — grant it, then tap 'Launch overlay' again.")
            val intent = Intent(
                Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                Uri.parse("package:$packageName")
            )
            startActivity(intent)
            return false
        }
        val serviceIntent = Intent(this, OverlayService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(serviceIntent)
        } else {
            startService(serviceIntent)
        }
        log("Overlay launched — look for the floating 'GG' bubble, drag it anywhere, tap to expand. " +
            "It keeps working even after you switch to the game.")
        return true
    }

    private fun debugInfo() {
        val className = binding.classNameInput.text.toString().trim().ifEmpty { "AdminPanel" }
        lifecycleScope.launch {
            val raw = withContext(Dispatchers.IO) { NativeBridge.nativeDebugInfo(className) }
            log("--- Debug info ---")
            log(raw)
        }
    }

    private val timeFmt = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.getDefault())
    private fun log(text: String) {
        val ts = timeFmt.format(java.util.Date())
        for (line in text.split("\n")) {
            binding.outputText.append("[$ts] $line\n")
        }
    }

    private fun startDaemon() {
        lifecycleScope.launch {
            log("=== GGNative App Build: ${BuildConfig.BUILD_TIME} ===")
            val resultLog = withContext(Dispatchers.IO) { RootShell.ensureDaemonRunning(this@MainActivity) }
            log("--- Start daemon ---\n$resultLog")
        }
    }

    private fun refreshProcesses() {
        lifecycleScope.launch {
            val raw = withContext(Dispatchers.IO) { NativeBridge.nativeListProcesses() }
            if (raw.startsWith("ERROR")) {
                log(raw)
                return@launch
            }
            val entries = raw.lines().filter { it.isNotBlank() }
            val adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, entries)
            binding.processSpinner.adapter = adapter
            log("Found ${entries.size} candidate processes.")
        }
    }

    private fun attachToSelected() {
        val selected = binding.processSpinner.selectedItem as? String ?: run {
            Toast.makeText(this, "Refresh and pick a process first", Toast.LENGTH_SHORT).show()
            return
        }
        val pid = selected.substringBefore(":").toIntOrNull() ?: return

        lifecycleScope.launch {
            val errorOut = arrayOfNulls<String>(1)
            val ok = withContext(Dispatchers.IO) { NativeBridge.nativeAttach(pid, errorOut) }
            if (ok) {
                attachedPid = pid
                log("Attached to pid $pid ($selected).")
            } else {
                log("Attach failed: ${errorOut[0]}")
            }
        }
    }

    private fun findClass() {
        val className = binding.classNameInput.text.toString().trim()
        if (className.isEmpty()) return

        lifecycleScope.launch {
            val raw = withContext(Dispatchers.IO) { NativeBridge.nativeFindClass(className) }
            if (raw.startsWith("ERROR")) {
                log(raw)
                return@launch
            }
            if (raw.isBlank()) {
                log("No class named '$className' found (not loaded yet, or name mismatch).")
                return@launch
            }
            log("--- FindClass('$className') ---")
            raw.lines().filter { it.isNotBlank() }.forEach { line ->
                val parts = line.split("|")
                
                log("0x${parts[0]}  ${parts.getOrElse(1) { "" }}.${parts.getOrElse(2) { "" }}  " +
                    "[${parts.getOrElse(3) { "" }}]  size=${parts.getOrElse(4) { "" }}")
                lastClassAddressHex = parts[0]
            }
        }
    }

    private fun getMethods() {
        val addr = lastClassAddressHex ?: run {
            Toast.makeText(this, "Find a class first", Toast.LENGTH_SHORT).show()
            return
        }
        lifecycleScope.launch {
            val raw = withContext(Dispatchers.IO) { NativeBridge.nativeGetMethods(addr) }
            log("--- Methods of 0x$addr ---")
            raw.lines().filter { it.isNotBlank() }.forEach { line ->
                val parts = line.split("|")
                val staticTag = if (parts.getOrElse(2) { "0" } == "1") "static " else ""
                log("  $staticTag${parts.getOrElse(0) { "" }}(${parts.getOrElse(1) { "0" }} params)")
            }
        }
    }

    private fun dumpClass() {
        val addr = lastClassAddressHex ?: run {
            Toast.makeText(this, "Find a class first", Toast.LENGTH_SHORT).show()
            return
        }
        lifecycleScope.launch {
            try {
                val raw = withContext(Dispatchers.IO) { NativeBridge.nativeDumpClass(addr) }
                log("--- C# Dump of 0x$addr ---")
                if (raw.length > 32768) {
                    log(raw.take(32768) + "\n\n... [TRUNCATED ${raw.length - 32768} chars to prevent OOM]")
                } else {
                    log(raw)
                }
            } catch (e: Exception) {
                log("DUMP_CLASS crashed: ${e.stackTraceToString()}")
            } catch (t: Throwable) {
                log("DUMP_CLASS fatal throwable: ${t.stackTraceToString()}")
            }
        }
    }
}
