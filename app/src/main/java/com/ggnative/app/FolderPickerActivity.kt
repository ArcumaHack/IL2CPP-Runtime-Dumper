package com.ggnative.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.widget.Toast









class FolderPickerActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return 
        try {
            
            
            
            
            
            
            
            val dirMime = "vnd.android.document/directory"
            val primary = Intent(Intent.ACTION_GET_CONTENT).apply {
                type = dirMime
                addCategory(Intent.CATEGORY_DEFAULT)
                putExtra("android.content.extra.SHOW_ADVANCED", true)
            }
            val chooser = Intent.createChooser(primary, "Выберите папку (файловый менеджер)")
            val extras = arrayOf(
                Intent("com.estrongs.action.PICK_DIRECTORY"),   
                Intent("org.openintents.action.PICK_DIRECTORY"),
                Intent(Intent.ACTION_PICK).setType(dirMime),
                Intent("com.mixplorer.action.PICK_FOLDER")      
            )
            chooser.putExtra(Intent.EXTRA_INITIAL_INTENTS, extras)
            startActivityForResult(chooser, REQ_TREE)
        } catch (e: Exception) {
            Toast.makeText(this, "Выбор папки недоступен: ${e.message}", Toast.LENGTH_LONG).show()
            finish()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_TREE) { finish(); return }
        if (resultCode != RESULT_OK || data == null) { finish(); return }
        
        
        val uri = data.data
        val dir = data.getStringExtra("org.openintents.extra.DIR_PATH")
            ?: data.getStringExtra("com.estrongs.intent.extra.SELECT_PATH")
            ?: data.getStringExtra("result_path")
            ?: uri?.let { uriToPath(it) }
        if (dir == null) {
            Toast.makeText(
                this,
                "Эта папка недоступна демону напрямую — выбери папку в памяти устройства",
                Toast.LENGTH_LONG
            ).show()
        } else {
            
            val f = java.io.File(dir)
            val folder = if (f.isDirectory) dir else (f.parent ?: dir)
            OverlayService.onDumpFolderPicked("${folder.trimEnd('/')}/dump.cs")
        }
        finish()
    }

    
    
    
    private fun uriToPath(uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        if (uri.scheme == null && uri.toString().startsWith("/")) return uri.toString()
        return treeUriToPath(uri)
    }

    
    
    private fun treeUriToPath(uri: Uri): String? {
        if (uri.authority != "com.android.externalstorage.documents") return null
        val docId = try {
            android.provider.DocumentsContract.getTreeDocumentId(uri)
        } catch (e: Exception) {
            return null
        }
        val parts = docId.split(':', limit = 2)
        val volume = parts[0]
        val relative = if (parts.size > 1) parts[1] else ""
        val root = if (volume.equals("primary", ignoreCase = true)) {
            Environment.getExternalStorageDirectory().absolutePath
        } else {
            "/storage/$volume"
        }
        return if (relative.isEmpty()) root else "$root/$relative"
    }

    companion object {
        private const val REQ_TREE = 1
    }
}
