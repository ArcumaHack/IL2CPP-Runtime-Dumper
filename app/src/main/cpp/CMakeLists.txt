cmake_minimum_required(VERSION 3.22.1)
project("ggnative")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)




add_executable(ggcore
    ggcore_main.cpp
    memory_io.cpp
    maps_scanner.cpp
    pattern_scan.cpp
    il2cpp_type_resolver.cpp
    il2cpp_context.cpp
    il2cpp_altparams.cpp
    arm_breakpoint_tracer.cpp
    ptrace_inject.cpp
    process_list.cpp
    zygote_hook.cpp
)
target_include_directories(ggcore PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(DEFINED GG_BUILD_STAMP)
    target_compile_definitions(ggcore PRIVATE GG_BUILD_STAMP="${GG_BUILD_STAMP}")
endif()








set_target_properties(ggcore PROPERTIES
    OUTPUT_NAME "_ggcore"
    SUFFIX ".so"
)



find_library(pthread-lib pthread)
if(pthread-lib)
    target_link_libraries(ggcore ${pthread-lib})
endif()





add_library(ggnative SHARED
    jni_bridge.cpp
)
target_include_directories(ggnative PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

find_library(log-lib log)
target_link_libraries(ggnative ${log-lib})




add_library(ggui SHARED
    ggui.cpp
    imgui/imgui.cpp
    imgui/imgui_draw.cpp
    imgui/imgui_tables.cpp
    imgui/imgui_widgets.cpp
    imgui/imgui_impl_opengl3.cpp
)
target_include_directories(ggui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/imgui)
target_compile_definitions(ggui PRIVATE IMGUI_IMPL_OPENGL_ES3)
target_link_libraries(ggui GLESv3 EGL android ${log-lib})









add_library(ggspy SHARED
    ggspy/ggspy.cpp
)
target_include_directories(ggspy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})




add_library(ggagent SHARED
    agent/ggagent.cpp
)
