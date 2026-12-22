package com.ggnative.app

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.drawable.Drawable
import java.io.File
import java.util.zip.ZipFile



object GameCatalog {

    data class Game(val packageName: String, val label: String, val icon: Drawable?, val isIl2Cpp: Boolean)

    private val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    
    fun load(context: Context): List<Game> {
        val pm = context.packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val seen = HashSet<String>()
        val games = mutableListOf<Game>()
        for (ri in pm.queryIntentActivities(launcher, 0)) {
            val app = ri.activityInfo?.applicationInfo ?: continue
            if (app.packageName == context.packageName || !seen.add(app.packageName)) continue
            games.add(Game(
                packageName = app.packageName,
                label = runCatching { ri.loadLabel(pm).toString() }.getOrDefault(app.packageName),
                icon = runCatching { ri.loadIcon(pm) }.getOrNull(),
                isIl2Cpp = hasIl2Cpp(app)
            ))
        }
        return games.sortedWith(compareBy<Game>({ !it.isIl2Cpp }, { it.label.lowercase() }))
    }

    fun loadLabel(context: Context, packageName: String): Pair<String, Drawable?>? = runCatching {
        val pm = context.packageManager
        val app = pm.getApplicationInfo(packageName, 0)
        pm.getApplicationLabel(app).toString() to pm.getApplicationIcon(app)
    }.getOrNull()

    
    
    
    
    private fun hasIl2Cpp(app: ApplicationInfo): Boolean {
        val libs = HashSet<String>()
        app.nativeLibraryDir?.let { dir -> File(dir).list()?.let { libs.addAll(it) } }
        val apks = listOfNotNull(app.sourceDir) + (app.splitSourceDirs?.toList() ?: emptyList())
        for (apk in apks) {
            runCatching {
                ZipFile(apk).use { zip ->
                    for (abi in abis) {
                        for (name in listOf("libil2cpp.so", "libunity.so", "libmonobdwgc-2.0.so", "libmono.so")) {
                            if (zip.getEntry("lib/$abi/$name") != null) libs.add(name)
                        }
                    }
                }
            }
        }
        if ("libil2cpp.so" in libs) return true
        val hasMono = libs.any { it.startsWith("libmono") }
        return "libunity.so" in libs && !hasMono
    }
}
