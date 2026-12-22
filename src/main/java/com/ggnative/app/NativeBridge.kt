package com.ggnative.app




object NativeBridge {
    init {
        System.loadLibrary("ggnative")
    }

    external fun nativeListProcesses(): String


    
    external fun nativeAttach(pid: Int, errorOut: Array<String?>): Boolean

    
    
    
    
    
    
    
    external fun nativeAttachEncrypted(pid: Int, probeClassName: String, errorOut: Array<String?>): Boolean

    external fun nativeDetach()

    external fun nativeFindClass(className: String): String

    
    
    
    
    
    
    
    external fun nativeListClasses(maxResults: Int): String

    
    
    
    
    
    
    
    external fun nativeQuickFilterNames(spaceSeparatedNames: String): String

    
    
    
    
    
    external fun nativeClassIndex(rebuild: Boolean): String
    
    
    external fun nativeSearchMembers(methods: Boolean, caseSensitive: Boolean, image: String, query: String): String

    external fun nativeGetMethods(hexClassAddress: String): String

    external fun nativeGetFields(hexClassAddress: String): String

    external fun nativeDumpClass(hexClassAddress: String): String
     
    external fun nativeRawCommand(command: String): String

    
    
    
    
    
    
    
    
    
    external fun nativeDumpAll(outPath: String, onLine: (String) -> Unit): String

    external fun nativeDebugInfo(probeClassName: String): String

    
    
    
    
    
    external fun nativeCaptureStrings(hexFileOffset: String, durationSeconds: Int): String

    
    
    
    
    
    
    
    
    
    
    
    
    external fun nativeCaptureStringsStreaming(hexFileOffset: String, durationSeconds: Int, onLine: (String) -> Unit): String

    
    
    
    
    
    
    external fun nativeLaunchAndCapture(packageName: String, hexFileOffset: String, durationSeconds: Int): String

    
    
    
    
    
    
    
    external fun nativeLaunchAndCaptureStreaming(packageName: String, hexFileOffset: String, durationSeconds: Int, onLine: (String) -> Unit): String

    
    
    
    
    
    
    
    
    external fun nativeSpyLaunch(packageName: String, hexVaddr: String, durationSeconds: Int, ggspySrcPath: String, onLine: (String) -> Unit): String

    
    
    
    
    
    
    
    
    
    
    
    external fun nativeDecryptMetadata(packageName: String, hexRawPtrVaddr: String, hexStringsPtrVaddr: String, waitMs: Int, onLine: (String) -> Unit): String
}
