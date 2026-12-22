package com.ggnative.app

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import java.io.File
import java.util.concurrent.TimeUnit










object RootShell {

    fun lastAbnormalAppExit(context: Context): Pair<Long, String>? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        return try {
            val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val info = manager.getHistoricalProcessExitReasons(context.packageName, 0, 5)
                .firstOrNull {
                    it.reason == ApplicationExitInfo.REASON_CRASH ||
                        it.reason == ApplicationExitInfo.REASON_CRASH_NATIVE ||
                        it.reason == ApplicationExitInfo.REASON_LOW_MEMORY ||
                        it.reason == ApplicationExitInfo.REASON_ANR
                } ?: return null
            val reason = when (info.reason) {
                ApplicationExitInfo.REASON_LOW_MEMORY -> "LOW_MEMORY (Android завершил приложение из-за нехватки памяти)"
                ApplicationExitInfo.REASON_CRASH_NATIVE -> "CRASH_NATIVE (падение C/C++ кода)"
                ApplicationExitInfo.REASON_CRASH -> "CRASH (исключение Kotlin/Java)"
                else -> "ANR (приложение не отвечало)"
            }
            info.timestamp to "Предыдущее завершение GGNative: $reason; pid=${info.pid}"
        } catch (_: Exception) {
            null
        }
    }

     
    fun readRecentCrash(context: Context): String? = try {
        val tmp = File.createTempFile("ggnative-crash-", ".log", context.cacheDir)
        try {
            val process = ProcessBuilder("su", "-c", "logcat -b crash -d -t 400 -v threadtime")
                .redirectErrorStream(true)
                .redirectOutput(tmp)
                .start()
            if (!process.waitFor(8, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                null
            } else if (process.exitValue() != 0) {
                null
            } else {
                val lines = tmp.readLines()
                val marker = lines.indexOfLast { line ->
                    line.contains("_ggcore.so") ||
                        line.contains("Process: ${context.packageName}") ||
                        line.contains(">>> ${context.packageName} <<<")
                }
                if (marker < 0) null
                else lines.subList((marker - 4).coerceAtLeast(0), (marker + 55).coerceAtMost(lines.size))
                    .joinToString("\n")
            }
        } finally {
            tmp.delete()
        }
    } catch (_: Exception) {
        null
    }

    
    
    
    
    
    private fun ggcorePath(context: Context): String {
        return File(context.applicationInfo.nativeLibraryDir, "_ggcore.so").absolutePath
    }

    fun isRootAvailable(): Boolean {
        return try {
            val process = ProcessBuilder("su", "-c", "id").redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            process.waitFor()
            output.contains("uid=0")
        } catch (e: Exception) {
            false
        }
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    private fun killExistingDaemon(context: Context): String {
        return try {
            val corePath = ggcorePath(context)
            val script = """
                self=${'$'}${'$'}
                for p in /proc/[0-9]*; do
                  pid=${'$'}{p#/proc/}
                  [ "${'$'}pid" = "${'$'}self" ] && continue
                  target=${'$'}(readlink "${'$'}p/exe" 2>/dev/null)
                  case "${'$'}target" in
                    *_ggcore*)
                      kill -9 "${'$'}pid" 2>/dev/null && echo "killed ${'$'}pid (${'$'}target)"
                      ;;
                  esac
                done
            """.trimIndent()
            val process = ProcessBuilder("su", "-c", script).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText().trim()
            process.waitFor()
            if (output.isEmpty()) "no existing ggcore process found" else output
        } catch (e: Exception) {
            "kill step failed: ${e.message}"
        }
    }

    
    
    fun stopDaemon(context: Context): String = killExistingDaemon(context)

    fun ggspyPath(context: Context): String {
        return File(context.applicationInfo.nativeLibraryDir, "libggspy.so").absolutePath
    }

    
    
    
    
    fun ensureDaemonRunning(context: Context): String {
        if (!isRootAvailable()) return "Root not available — is this device/BlueStacks image actually rooted?"
        return try {
            val killLog = killExistingDaemon(context)
            val corePath = ggcorePath(context)
            
            ProcessBuilder("su", "-c", "setprop wrap.com.company.app \"\" && rm -f /data/local/tmp/ggspy_wrap.sh /data/local/tmp/ggspy_strings.txt /data/local/tmp/libggspy.so").start()
            ProcessBuilder("su", "-c", "$corePath &").start()
            "$killLog\nlaunched: $corePath"
        } catch (e: Exception) {
            "launch failed: ${e.message}"
        }
    }
}
