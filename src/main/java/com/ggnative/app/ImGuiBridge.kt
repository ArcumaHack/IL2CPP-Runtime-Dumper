package com.ggnative.app




object ImGuiBridge {
    init { System.loadLibrary("ggui") }

    const val TAB_GAME = 0
    const val TAB_INSPECTOR = 1
    const val TAB_DUMP = 2
    const val TAB_LOG = 3
    const val TAB_TRACER = 4
    const val TAB_ESP = 5
    const val TAB_SETTINGS = 6

     
    @JvmStatic external fun nativeSetScale(scale: Float)
    @JvmStatic external fun nativeSetDumpPath(path: String)
     
    @JvmStatic external fun nativeSetDataState(state: Int)
     
    @JvmStatic external fun nativeSetTesterRun(state: Int)
    @JvmStatic external fun nativeSetAgentEnabled(on: Boolean)
     
    @JvmStatic external fun nativeSetTabs(mask: Int)
     
    @JvmStatic external fun nativeSetTrace(lines: String)
    @JvmStatic external fun nativeSetThis(line: String)
    @JvmStatic external fun nativeSetCallResult(line: String)
    @JvmStatic external fun nativeSetStr(line: String)
    @JvmStatic external fun nativeSetEspInstances(lines: String)
    @JvmStatic external fun nativeSetEspSelection(lines: String, all: Boolean)
    @JvmStatic external fun nativeSetEspNames(lines: String)
    @JvmStatic external fun nativeSetScene(lines: String, state: Int)
    @JvmStatic external fun nativeSetApiFns(lines: String, state: Int)
     
    @JvmStatic external fun nativeSetTesterInstances(lines: String)
    @JvmStatic external fun nativeSetTesterMem(hex: String)
    @JvmStatic external fun nativeSetTesterStatus(msg: String)
     
    @JvmStatic external fun nativeSetDataProgress(percent: Int)

     
    @JvmStatic external fun nativeSetClassDetails(addr: String, dumpText: String)
     
    @JvmStatic external fun nativeSetGameIcon(pkg: String, width: Int, height: Int, argb: IntArray)
     
    @JvmStatic external fun nativeSetMemberResults(lines: String)

    @JvmStatic external fun nativeSurfaceCreated(density: Float)
    @JvmStatic external fun nativeSurfaceChanged(width: Int, height: Int)
    @JvmStatic external fun nativeRender()
     
    @JvmStatic external fun nativeTouch(action: Int, x: Float, y: Float)
    @JvmStatic external fun nativeChar(codepoint: Int)
     
    @JvmStatic external fun nativeKey(key: Int)
    @JvmStatic external fun nativeWantsTextInput(): Boolean
     
    @JvmStatic external fun nativeHeaderInfo(): FloatArray
    @JvmStatic external fun nativePollAction(): String?

    @JvmStatic external fun nativeSetLog(text: String)
    @JvmStatic external fun nativeSetHideGameInLog(hide: Boolean)
    @JvmStatic external fun nativeSetDump(title: String, text: String)
     
    @JvmStatic external fun nativeSetGames(lines: String)
    @JvmStatic external fun nativeSetSelectedGame(label: String, pkg: String)
     
    @JvmStatic external fun nativeSetClassIndex(state: Int, lines: String)
    @JvmStatic external fun nativeSetStatus(busy: Boolean, status: String)
    @JvmStatic external fun nativeShowTab(tab: Int)
}
