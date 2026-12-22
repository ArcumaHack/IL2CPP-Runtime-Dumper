














#include <jni.h>
#include <GLES3/gl3.h>
#include <mutex>
#include <string>
#include <vector>
#include <deque>
#include <map>
#include <set>
#include <unordered_map>
#include <algorithm>
#include <functional>
#include <chrono>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <array>
#include <cctype>

#include "imgui/imgui.h"
#include "imgui/imgui_internal.h"
#include "imgui/imgui_impl_opengl3.h"
#include "imgui/Roboto-Regular.h"

namespace {

struct Game { std::string pkg, label; bool il2cpp; };
struct Cls  { std::string addr, ns, name, image, full, matches; };
struct Method { std::string sig, rva; bool isStatic; };
struct ClassDetails {
    bool loading = true;
    std::string header, diag;
    std::vector<std::string> fields, props;
    std::vector<Method> methods;
};
struct Icon { int w = 0, h = 0; std::vector<uint32_t> rgba; GLuint tex = 0; };

std::mutex g_mutex;
std::string g_log;
bool g_logChanged = false;
std::string g_dump, g_dumpTitle;
std::vector<Game> g_games;
bool g_gamesLoading = false;

std::string g_gameLabel, g_gamePkg;
std::vector<Cls> g_classes;
std::vector<std::string> g_images;       
int g_testerRun = 0;                     
bool g_agentEnabled = true;              
bool g_hideGameInLog = false;
int g_dataState = 0;                     
int g_dataProgress = 0;                  
double g_dataDoneAt = -1;                
int g_indexState = 0;                    
std::string g_status;
bool g_busy = false;
std::deque<std::string> g_actions;
std::unordered_map<std::string, ClassDetails> g_details; 
std::unordered_map<std::string, Icon> g_icons;           
std::vector<Cls> g_memberResults;
int g_memberState = 0;                   
std::string g_dumpPath;                  


bool g_inited = false;
float g_density = 1.f, g_scale = 1.f, g_appliedScale = 0.f;
int g_w = 0, g_h = 0;
float g_headerH = 0.f, g_headerButtonsW = 0.f;
bool g_showGamePicker = false, g_showAllApps = false;
int g_forceTab = -1;
bool g_logAutoScroll = true;
std::vector<std::pair<size_t, size_t>> g_dumpLines, g_logLines;
std::string g_dumpForLines = "\x01";
auto g_lastFrame = std::chrono::steady_clock::now();


char g_query[128] = "";
int g_mode = 0;                          
bool g_caseSensitive = false;
bool g_allImages = false;
std::string g_image = "Assembly-CSharp.dll";
std::string g_lastFilterKey = "\x01";
std::vector<int> g_filtered;
std::set<std::string> g_expanded;        
struct OpenedTab { char kind; std::string addr, name, full; }; 
std::vector<OpenedTab> g_openTabs;
std::string g_selectTab;                 
constexpr int kMaxClasses = 500;         


int g_pathChoice = 0;                    
char g_customPath[256] = "/sdcard/Download/dump.cs";
const char* kPathDownload = "/sdcard/Download/dump.cs";
const char* kPathApp = "/sdcard/Android/data/com.ggnative.app/files/dump.cs";



const char* kPathBlueStacks = "/mnt/windows/Documents/BlueStacks/dump.cs";




bool g_touchDown = false, g_scrolling = false;
float g_downY = 0, g_lastY = 0, g_pendingScroll = 0;

void TouchScroll() {
    if (g_pendingScroll != 0.f && ImGui::IsWindowHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem)) {
        ImGui::SetScrollY(ImGui::GetScrollY() - g_pendingScroll);
        g_pendingScroll = 0.f;
    }
}

void Push(const std::string& a) { std::lock_guard<std::mutex> l(g_mutex); g_actions.push_back(a); }

void SplitLines(const std::string& s, std::vector<std::pair<size_t, size_t>>& out) {
    out.clear();
    size_t start = 0;
    for (size_t i = 0; i < s.size(); ++i)
        if (s[i] == '\n') { out.push_back({start, i}); start = i + 1; }
    if (start < s.size()) out.push_back({start, s.size()});
}

std::string Lower(std::string s) { for (auto& c : s) c = static_cast<char>(tolower((unsigned char)c)); return s; }

bool Contains(const std::string& hay, const std::string& needle, bool cs) {
    if (needle.empty()) return true;
    return cs ? hay.find(needle) != std::string::npos : Lower(hay).find(Lower(needle)) != std::string::npos;
}

std::vector<std::string> SplitBy(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (true) {
        size_t e = s.find(sep, pos);
        out.push_back(s.substr(pos, e == std::string::npos ? std::string::npos : e - pos));
        if (e == std::string::npos) break;
        pos = e + 1;
    }
    return out;
}



void ApplyStyle() {
    ImGui::GetStyle() = ImGuiStyle();
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 10.f; s.ChildRounding = 8.f; s.FrameRounding = 7.f;
    s.PopupRounding = 8.f; s.ScrollbarRounding = 8.f; s.GrabRounding = 7.f; s.TabRounding = 7.f;
    s.WindowBorderSize = 1.f; s.FrameBorderSize = 0.f;
    s.WindowPadding = ImVec2(10, 8); s.FramePadding = ImVec2(10, 7);
    s.ItemSpacing = ImVec2(8, 7); s.ItemInnerSpacing = ImVec2(6, 5);
    s.IndentSpacing = 14.f;
    s.ScrollbarSize = 14.f; s.GrabMinSize = 14.f;
    s.ScaleAllSizes(g_density * g_scale);

    ImVec4* c = s.Colors;
    const ImVec4 bg(0.07f, 0.08f, 0.10f, 0.97f), panel(0.11f, 0.12f, 0.15f, 1.f);
    const ImVec4 accent(0.00f, 0.74f, 0.83f, 1.f), accentHi(0.25f, 0.86f, 0.93f, 1.f);
    c[ImGuiCol_Text] = ImVec4(0.92f, 0.94f, 0.96f, 1.f);
    c[ImGuiCol_TextDisabled] = ImVec4(0.50f, 0.54f, 0.60f, 1.f);
    c[ImGuiCol_WindowBg] = bg;
    c[ImGuiCol_ChildBg] = ImVec4(0.05f, 0.06f, 0.07f, 1.f);
    c[ImGuiCol_PopupBg] = panel;
    c[ImGuiCol_Border] = ImVec4(0.00f, 0.74f, 0.83f, 0.35f);
    c[ImGuiCol_FrameBg] = panel;
    c[ImGuiCol_FrameBgHovered] = ImVec4(0.16f, 0.18f, 0.22f, 1.f);
    c[ImGuiCol_FrameBgActive] = ImVec4(0.18f, 0.21f, 0.26f, 1.f);
    c[ImGuiCol_TitleBg] = panel; c[ImGuiCol_TitleBgActive] = ImVec4(0.00f, 0.45f, 0.52f, 1.f);
    c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab] = ImVec4(0.25f, 0.28f, 0.33f, 1.f);
    c[ImGuiCol_ScrollbarGrabHovered] = accent; c[ImGuiCol_ScrollbarGrabActive] = accentHi;
    c[ImGuiCol_CheckMark] = accent;
    c[ImGuiCol_SliderGrab] = accent; c[ImGuiCol_SliderGrabActive] = accentHi;
    c[ImGuiCol_Button] = ImVec4(0.14f, 0.16f, 0.20f, 1.f);
    c[ImGuiCol_ButtonHovered] = ImVec4(0.00f, 0.55f, 0.62f, 1.f);
    c[ImGuiCol_ButtonActive] = accent;
    c[ImGuiCol_Header] = ImVec4(0.12f, 0.14f, 0.18f, 1.f);
    c[ImGuiCol_HeaderHovered] = ImVec4(0.00f, 0.74f, 0.83f, 0.30f);
    c[ImGuiCol_HeaderActive] = ImVec4(0.00f, 0.74f, 0.83f, 0.45f);
    c[ImGuiCol_Separator] = ImVec4(0.20f, 0.23f, 0.28f, 1.f);
    c[ImGuiCol_Tab] = panel;
    c[ImGuiCol_TabHovered] = ImVec4(0.00f, 0.55f, 0.62f, 1.f);
    c[ImGuiCol_TabActive] = ImVec4(0.00f, 0.60f, 0.68f, 1.f);
    c[ImGuiCol_TabUnfocused] = panel; c[ImGuiCol_TabUnfocusedActive] = ImVec4(0.00f, 0.60f, 0.68f, 1.f);
    c[ImGuiCol_TextSelectedBg] = ImVec4(0.00f, 0.74f, 0.83f, 0.35f);
}

void LoadFonts() {
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();
    const float px = 16.f * g_density * g_scale;
    static const ImWchar baseRanges[] = {
        0x0020, 0x00FF, 0x0400, 0x052F, 0x2000, 0x206F, 0x2190, 0x21FF, 0x25A0, 0x25FF, 0,
    };
    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false; 
    cfg.OversampleH = 2;
    io.Fonts->AddFontFromMemoryTTF(Roboto_Regular, sizeof(Roboto_Regular), px, &cfg, baseRanges);

    
    
    static const ImWchar hangul[] = { 0xAC00, 0xAFFF, 0 };
    const char* cjk[] = {
        "/system/fonts/NotoSansCJK-Regular.ttc", "/system/fonts/NotoSansKR-Regular.otf",
        "/system/fonts/DroidSansFallback.ttf", "/system/fonts/NanumGothic.ttf",
    };
    for (const char* path : cjk) {
        FILE* f = fopen(path, "rb");
        if (!f) continue;
        fclose(f);
        ImFontConfig m;
        m.MergeMode = true;
        m.OversampleH = 1;
        if (io.Fonts->AddFontFromFileTTF(path, px, &m, hangul)) break;
    }
}

void ApplyScaleIfNeeded() {
    if (g_appliedScale == g_scale) return;
    const bool hadDevice = g_inited;
    ApplyStyle();
    LoadFonts();
    ImGui::GetIO().MouseDragThreshold = 12.f * g_density;
    if (hadDevice) { ImGui_ImplOpenGL3_DestroyFontsTexture(); ImGui_ImplOpenGL3_CreateFontsTexture(); }
    g_appliedScale = g_scale;
}

void EnsureInit() {
    if (ImGui::GetCurrentContext() == nullptr) {
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = nullptr;
        io.ConfigInputTrickleEventQueue = true;
        g_appliedScale = 0.f;
    }
    if (!g_inited) {
        ImGui_ImplOpenGL3_Init("#version 300 es");
        g_inited = true;
    }
    ApplyScaleIfNeeded();
}



bool AccentButton(const char* label, bool enabled = true) {
    if (!enabled) ImGui::BeginDisabled();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.00f, 0.55f, 0.62f, 1.f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.00f, 0.66f, 0.74f, 1.f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.25f, 0.86f, 0.93f, 1.f));
    bool r = ImGui::Button(label, ImVec2(-FLT_MIN, ImGui::GetFrameHeight() * 1.4f));
    ImGui::PopStyleColor(3);
    if (!enabled) ImGui::EndDisabled();
    return r;
}

void TextView(const char* id, const std::string& text, std::vector<std::pair<size_t, size_t>>& lines,
              bool autoScroll) {
    ImGui::BeginChild(id, ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
    TouchScroll();
    ImGuiListClipper clip;
    clip.Begin(static_cast<int>(lines.size()));
    while (clip.Step())
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i)
            ImGui::TextUnformatted(text.data() + lines[i].first, text.data() + lines[i].second);
    if (autoScroll && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4.f) ImGui::SetScrollHereY(1.f);
    ImGui::EndChild();
}

GLuint IconTexture(Icon& ic) {
    if (ic.tex == 0 && !ic.rgba.empty()) {
        glGenTextures(1, &ic.tex);
        glBindTexture(GL_TEXTURE_2D, ic.tex);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, ic.w, ic.h, 0, GL_RGBA, GL_UNSIGNED_BYTE, ic.rgba.data());
    }
    return ic.tex;
}



void DrawGameTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    const float iconSz = ImGui::GetFrameHeight() * 1.3f;
    ImGui::TextDisabled("ИГРА");
    
    {
        auto it = g_icons.find(g_gamePkg);
        if (it != g_icons.end() && IconTexture(it->second)) {
            ImGui::Image((ImTextureID)(intptr_t)it->second.tex, ImVec2(iconSz, iconSz));
            ImGui::SameLine();
        }
        const std::string sel = g_gameLabel.empty() ? std::string("Выбери игру  ▾") : g_gameLabel + "  ▾";
        if (ImGui::Button(sel.c_str(), ImVec2(-FLT_MIN, iconSz))) {
            g_showGamePicker = !g_showGamePicker;
            
            if (g_showGamePicker && !g_gamesLoading) { g_gamesLoading = true; g_actions.push_back("loadGames"); }
        }
        if (!g_gamePkg.empty()) ImGui::TextDisabled("%s", g_gamePkg.c_str());
    }

    if (g_showGamePicker) {
        ImGui::BeginChild("games", ImVec2(0, ImGui::GetContentRegionAvail().y * 0.6f), true);
        TouchScroll();
        if (g_gamesLoading && g_games.empty()) ImGui::TextDisabled("Загрузка списка игр...");
        bool anyIl2cpp = false;
        for (const auto& g : g_games) anyIl2cpp |= g.il2cpp;
        const float rowH = ImGui::GetFrameHeight() * 1.5f;
        for (const auto& g : g_games) {
            if (anyIl2cpp && !g_showAllApps && !g.il2cpp) continue;
            ImGui::PushID(g.pkg.c_str());
            const ImVec2 start = ImGui::GetCursorPos();
            if (ImGui::Selectable("##g", g.pkg == g_gamePkg, 0, ImVec2(0, rowH))) {
                g_actions.push_back("pickGame:" + g.pkg);
                g_showGamePicker = false;
            }
            ImGui::SetCursorPos(ImVec2(start.x + 4, start.y + (rowH - iconSz) * 0.5f));
            auto it = g_icons.find(g.pkg);
            if (it != g_icons.end() && IconTexture(it->second))
                ImGui::Image((ImTextureID)(intptr_t)it->second.tex, ImVec2(iconSz, iconSz));
            else
                ImGui::Dummy(ImVec2(iconSz, iconSz));
            ImGui::SameLine();
            ImGui::BeginGroup();
            ImGui::TextUnformatted(g.label.c_str());
            ImGui::TextDisabled("%s%s", g.pkg.c_str(), g.il2cpp ? "" : "  (не IL2CPP)");
            ImGui::EndGroup();
            ImGui::SetCursorPos(ImVec2(start.x, start.y + rowH + ImGui::GetStyle().ItemSpacing.y));
            ImGui::PopID();
        }
        ImGui::EndChild();
        if (anyIl2cpp) ImGui::Checkbox("Показать все приложения", &g_showAllApps);
    }

    ImGui::Spacing();
    if (AccentButton(g_busy ? "Запуск..." : "ЗАПУСК", !g_busy)) g_actions.push_back("launch");
    if (!g_status.empty()) ImGui::TextWrapped("%s", g_status.c_str());

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextDisabled("КЛАССЫ");
    if (g_indexState == 1) ImGui::Text("Строю индекс классов...");
    else if (g_indexState == 2) ImGui::Text("В индексе: %d классов", static_cast<int>(g_classes.size()));
    else ImGui::TextDisabled("Сначала ЗАПУСК");
    if (ImGui::Button("Пересканировать классы", ImVec2(-FLT_MIN, 0))) g_actions.push_back("rebuildIndex");
}

void RefilterClasses() {
    const std::string key = std::string(g_query) + "|" + std::to_string(g_caseSensitive) + "|" +
                            (g_allImages ? "*" : g_image) + "|" +
                            std::to_string(g_classes.size());
    if (key == g_lastFilterKey) return;
    g_lastFilterKey = key;
    g_filtered.clear();
    const std::string q = g_query;
    for (int i = 0; i < static_cast<int>(g_classes.size()); ++i) {
        const Cls& c = g_classes[i];
        if (!g_allImages && c.image != g_image) continue;
        if (Contains(c.full, q, g_caseSensitive)) g_filtered.push_back(i);
    }
    const std::string lq = Lower(q);
    std::stable_sort(g_filtered.begin(), g_filtered.end(), [&](int a, int b) {
        const std::string la = Lower(g_classes[a].name), lb = Lower(g_classes[b].name);
        const bool ea = la == lq, eb = lb == lq;
        if (ea != eb) return ea;
        const bool pa = la.rfind(lq, 0) == 0, pb = lb.rfind(lq, 0) == 0;
        if (pa != pb) return pa;
        return la < lb;
    });
}


bool g_espAutoNew = true;                
bool g_hudOn = true;                     

struct SceneObj { std::string addr, parent, name; bool active = true; std::vector<std::string> classes; };
std::vector<SceneObj> g_scene;
std::map<std::string, int> g_sceneIdx;   
int g_sceneState = 0;                    
char g_sceneQuery[64] = "";

struct TestField { std::string type, name; int offset = 0; int size = 8; int lineIdx = -1; };
Cls g_testCls;
bool g_testHas = false;
std::vector<TestField> g_testFields;
bool g_testFieldsReady = false;
char g_testInst[40] = "";
std::vector<std::string> g_testInstances;
int g_testFindState = 0;                 
std::string g_testStatus;
std::vector<uint8_t> g_testMem;          
bool g_testAuto = false;
std::vector<std::array<char, 160>> g_testEdit;
std::set<int> g_testOpenFields, g_testOpenMethods, g_testShowFields, g_testHookOn;
std::map<int, int> g_testHookDst;


std::map<std::string, std::map<int, std::string>> g_testForceByRva; 
std::map<int, int> g_pickMode;                           
bool g_fwRefresh = false;                
bool g_fwReadNow = false;                
bool g_testFindAsked = false;
bool g_testSeen = false;               
std::map<int, std::vector<std::array<char, 48>>> g_testArgs;
std::map<int, std::string> g_testCallResult;
char g_testRawOff[24] = "0x10";
char g_testRawVal[64] = "";
int g_testRawType = 0;
const char* kRawTypes[] = { "int", "uint", "float", "long", "double", "bool", "byte", "short", "Vector3", "pointer (hex)" };

int TestTypeSize(const std::string& t) {
    static const std::map<std::string, int> k = {
        {"bool", 1}, {"byte", 1}, {"sbyte", 1}, {"short", 2}, {"ushort", 2}, {"char", 2}, {"int", 4}, {"uint", 4},
        {"float", 4}, {"long", 8}, {"ulong", 8}, {"double", 8}, {"Vector2", 8}, {"Vector3", 12}, {"Vector4", 16},
        {"Quaternion", 16}, {"Color", 16}, {"pointer (hex)", 8}};
    auto it = k.find(t);
    return it == k.end() ? 8 : it->second;
}

bool TestTypeKnown(const std::string& t) {
    static const std::set<std::string> k = {"bool", "byte", "sbyte", "short", "ushort", "char", "int", "uint", "float", "long",
                                            "ulong", "double", "Vector2", "Vector3", "Vector4", "Quaternion", "Color", "pointer (hex)"};
    return k.count(t) != 0;
}

std::string TestDecode(const std::string& type, const uint8_t* p, size_t avail) {
    const int sz = TestTypeSize(type);
    if (avail < static_cast<size_t>(sz)) return "(вне прочитанного)";
    char b[96];
    auto f32 = [&](size_t o) { float v; memcpy(&v, p + o, 4); return v; };
    if (type == "bool") { snprintf(b, sizeof(b), "%s (%u)", p[0] ? "true" : "false", p[0]); return b; }
    if (type == "byte") { snprintf(b, sizeof(b), "%u", p[0]); return b; }
    if (type == "sbyte") { snprintf(b, sizeof(b), "%d", static_cast<int8_t>(p[0])); return b; }
    if (type == "short") { int16_t v; memcpy(&v, p, 2); snprintf(b, sizeof(b), "%d", v); return b; }
    if (type == "ushort" || type == "char") { uint16_t v; memcpy(&v, p, 2); snprintf(b, sizeof(b), "%u", v); return b; }
    if (type == "int") { int32_t v; memcpy(&v, p, 4); snprintf(b, sizeof(b), "%d  (0x%X)", v, static_cast<uint32_t>(v)); return b; }
    if (type == "uint") { uint32_t v; memcpy(&v, p, 4); snprintf(b, sizeof(b), "%u  (0x%X)", v, v); return b; }
    if (type == "float") { snprintf(b, sizeof(b), "%g", f32(0)); return b; }
    if (type == "long") { int64_t v; memcpy(&v, p, 8); snprintf(b, sizeof(b), "%lld", static_cast<long long>(v)); return b; }
    if (type == "ulong") { uint64_t v; memcpy(&v, p, 8); snprintf(b, sizeof(b), "%llu", static_cast<unsigned long long>(v)); return b; }
    if (type == "double") { double v; memcpy(&v, p, 8); snprintf(b, sizeof(b), "%g", v); return b; }
    if (type == "Vector2") { snprintf(b, sizeof(b), "%g, %g", f32(0), f32(4)); return b; }
    if (type == "Vector3") { snprintf(b, sizeof(b), "%g, %g, %g", f32(0), f32(4), f32(8)); return b; }
    if (type == "Vector4" || type == "Quaternion" || type == "Color") { snprintf(b, sizeof(b), "%g, %g, %g, %g", f32(0), f32(4), f32(8), f32(12)); return b; }
    
    uint64_t q; memcpy(&q, p, 8);
    int32_t i; memcpy(&i, p, 4);
    snprintf(b, sizeof(b), "0x%llX  (int %d)", static_cast<unsigned long long>(q), i);
    return b;
}


bool TestEncode(const std::string& type, const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    auto put = [&](const void* v, size_t n) { out.assign(static_cast<const uint8_t*>(v), static_cast<const uint8_t*>(v) + n); };
    char* end = nullptr;
    const char* s = text.c_str();
    if (text.empty()) return false;
    if (type == "bool") {
        const bool on = text == "1" || text == "true" || text == "True" || text == "TRUE";
        const bool off = text == "0" || text == "false" || text == "False" || text == "FALSE";
        if (!on && !off) return false;
        uint8_t v = on ? 1 : 0; put(&v, 1); return true;
    }
    if (type == "byte" || type == "sbyte") { long long v = strtoll(s, &end, 0); if (end == s) return false; uint8_t b = static_cast<uint8_t>(v); put(&b, 1); return true; }
    if (type == "short" || type == "ushort" || type == "char") { long long v = strtoll(s, &end, 0); if (end == s) return false; uint16_t b = static_cast<uint16_t>(v); put(&b, 2); return true; }
    if (type == "int" || type == "uint") { long long v = strtoll(s, &end, 0); if (end == s) return false; uint32_t b = static_cast<uint32_t>(v); put(&b, 4); return true; }
    if (type == "long" || type == "ulong") { unsigned long long v = strtoull(s, &end, 0); if (end == s) return false; put(&v, 8); return true; }
    if (type == "float") { float v = strtof(s, &end); if (end == s) return false; put(&v, 4); return true; }
    if (type == "double") { double v = strtod(s, &end); if (end == s) return false; put(&v, 8); return true; }
    if (type == "Vector2" || type == "Vector3" || type == "Vector4" || type == "Quaternion" || type == "Color") {
        const size_t n = type == "Vector2" ? 2 : type == "Vector3" ? 3 : 4;
        std::vector<float> v;
        std::string cur;
        for (char c : text + " ") {
            if (c == ' ' || c == ',' || c == ';') {
                if (!cur.empty()) { char* e2 = nullptr; float x = strtof(cur.c_str(), &e2); if (e2 == cur.c_str()) return false; v.push_back(x); cur.clear(); }
            } else cur += c;
        }
        if (v.size() != n) return false;
        put(v.data(), n * 4);
        return true;
    }
    
    if (text.rfind("0x", 0) == 0 || type == "pointer (hex)") {
        unsigned long long v = strtoull(s, &end, 16);
        if (end == s) return false;
        put(&v, 8);
        return true;
    }
    long long v = strtoll(s, &end, 0);
    if (end == s) return false;
    uint32_t b = static_cast<uint32_t>(v);
    put(&b, 4);
    return true;
}

std::string TestHex(const std::vector<uint8_t>& v) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : v) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}


void ParseTestFields(const ClassDetails& d) {
    g_testFields.clear();
    for (size_t li = 0; li < d.fields.size(); ++li) {
        const std::string& line = d.fields[li];
        const size_t p = line.rfind("; // 0x");
        if (p == std::string::npos) continue;
        std::string decl = line.substr(0, p);
        if (decl.find("static ") != std::string::npos || decl.find("const ") != std::string::npos) continue;
        TestField f;
        f.lineIdx = static_cast<int>(li);
        f.offset = static_cast<int>(strtol(line.c_str() + p + 7, nullptr, 16));
        
        for (bool again = true; again;) {
            again = false;
            for (const char* w : {"public ", "private ", "protected ", "internal ", "readonly ", "volatile ", "new "}) {
                const size_t n = strlen(w);
                if (decl.compare(0, n, w) == 0) { decl.erase(0, n); again = true; }
            }
        }
        const size_t sp = decl.rfind(' ');
        if (sp == std::string::npos) continue;
        f.name = decl.substr(sp + 1);
        f.type = decl.substr(0, sp);
        f.size = TestTypeSize(f.type);
        g_testFields.push_back(std::move(f));
    }
    g_testEdit.assign(g_testFields.size(), std::array<char, 160>{});
    g_testFieldsReady = true;
}

std::string g_testHookRva;


struct StrInfo { std::string text; bool have = false; double req = -1; };
std::map<uint64_t, StrInfo> g_str;


void EnsureTesterClass(const OpenedTab& t, const ClassDetails& d) {
    if (!g_testHas || g_testCls.addr != t.addr) {
        g_testCls = Cls{t.addr, "", t.name, "", t.full, ""};
        g_testHas = true;
        g_testFieldsReady = false;
        g_testFields.clear();
        g_testInstances.clear();
        g_testFindState = 0;
        g_testMem.clear();
        g_testAuto = false;
        g_testStatus.clear();
        g_testOpenFields.clear();
        g_testOpenMethods.clear();
        g_testShowFields.clear();
        g_testHookRva.clear();
        g_testFindAsked = false;
        g_testInst[0] = 0;
        g_actions.push_back("testAuto:0");
    }
    if (!g_testFieldsReady && !d.loading) ParseTestFields(d);
}

int TestReadSize() {
    int readSize = 0x40;
    for (const auto& f : g_testFields) readSize = std::max(readSize, f.offset + f.size + 16);
    const long ro = strtol(g_testRawOff, nullptr, 0);
    if (ro > 0 && ro < 4000) readSize = std::max<int>(readSize, static_cast<int>(ro) + 16);
    return std::min(readSize, 4096);
}




void TesterObjectAuto(const std::string& hookRva) {
    g_testSeen = true;
    const bool readNow = g_fwReadNow;
    g_fwReadNow = false;
    if (!hookRva.empty()) {
        if (g_testHookRva != hookRva) {
            g_testHookRva = hookRva;
            g_testInstances.clear();
            g_testInst[0] = 0;
            g_testMem.clear();
            if (g_testAuto) { g_testAuto = false; g_actions.push_back("testAuto:0"); }
            g_actions.push_back("hookThis:" + hookRva);
        }
        if (g_testInstances.empty()) { ImGui::TextDisabled("Жду, пока игра вызовет этот метод..."); return; }
    } else {
        g_testHookRva.clear();
        if (!g_testFindAsked) {
            g_testFindAsked = true;
            g_testFindState = 1;
            g_testInstances.clear();
            g_actions.push_back("testFind:" + g_testCls.addr);
        }
        if (g_testFindState == 1) { ImGui::TextDisabled("Ищу объект в памяти..."); return; }
        if (g_testInstances.empty()) {
            ImGui::TextDisabled("Объект не найден: игра ещё не создала этот класс.");
            if (!g_testStatus.empty()) ImGui::TextWrapped("%s", g_testStatus.c_str());
            return;
        }
    }
    const int readSize = TestReadSize();
    bool changed = false;
    if (!g_testInst[0]) { snprintf(g_testInst, sizeof(g_testInst), "%s", g_testInstances[0].c_str()); changed = true; }
    if (g_testInstances.size() > 1) {
        int cur = 0;
        for (size_t i = 0; i < g_testInstances.size(); ++i) if (g_testInstances[i] == g_testInst) cur = static_cast<int>(i);
        char head[96];
        snprintf(head, sizeof(head), "Объект %d из %d: %s", cur + 1, static_cast<int>(g_testInstances.size()), g_testInst);
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::BeginCombo("##obj", head)) {
            for (size_t i = 0; i < g_testInstances.size(); ++i)
                if (ImGui::Selectable(g_testInstances[i].c_str(), static_cast<int>(i) == cur)) {
                    snprintf(g_testInst, sizeof(g_testInst), "%s", g_testInstances[i].c_str());
                    changed = true;
                }
            ImGui::EndCombo();
        }
    } else {
        ImGui::TextDisabled("объект 0x%s", g_testInst);
    }
    if (g_fwRefresh) {
        if (changed || !g_testAuto) {
            g_testAuto = true;
            g_actions.push_back(std::string("testAuto:1|") + g_testInst + "|" + std::to_string(readSize));
        }
    } else if (changed || readNow) {
        g_actions.push_back(std::string("testRead:") + g_testInst + "|" + std::to_string(readSize)); 
    }
    if (!g_testStatus.empty()) ImGui::TextWrapped("%s", g_testStatus.c_str());
}


void RefreshRow() {
    if (ImGui::Button("Обновить")) g_fwReadNow = true;
    ImGui::SameLine();
    if (ImGui::Checkbox("Обновлять", &g_fwRefresh) && !g_fwRefresh && g_testAuto) { g_testAuto = false; g_actions.push_back("testAuto:0"); }
}


void TesterFieldRows(const ClassDetails& d) {
    const uint64_t base = strtoull(g_testInst, nullptr, 16);
    for (size_t li = 0; li < d.fields.size(); ++li) {
        int fi = -1;
        for (size_t k = 0; k < g_testFields.size(); ++k) if (g_testFields[k].lineIdx == static_cast<int>(li)) { fi = static_cast<int>(k); break; }
        if (fi < 0) { ImGui::TextUnformatted(d.fields[li].c_str()); continue; }
        const auto& f = g_testFields[fi];
        ImGui::PushID(fi);
        std::string live;
        const bool isStr = f.type == "string";
        if (isStr) {
            uint64_t q = 0;
            if (!g_testMem.empty() && f.offset >= 0 && static_cast<size_t>(f.offset) + 8 <= g_testMem.size())
                memcpy(&q, g_testMem.data() + f.offset, 8);
            if (q) {
                StrInfo& si = g_str[q];
                const double now = ImGui::GetTime();
                if (si.req < 0 || (g_fwRefresh && now - si.req > 0.5)) {
                    si.req = now;
                    char hx[24];
                    snprintf(hx, sizeof(hx), "%llx", static_cast<unsigned long long>(q));
                    g_actions.push_back(std::string("readStr:") + hx);
                }
                live = si.have ? si.text : "";
            }
        } else if (!g_testMem.empty() && f.offset >= 0 && static_cast<size_t>(f.offset) < g_testMem.size()) {
            live = TestDecode(f.type, g_testMem.data() + f.offset, g_testMem.size() - f.offset);
        }
        ImGui::TextUnformatted(d.fields[li].c_str());
        auto& buf = g_testEdit[fi];
        
        if (ImGui::GetContentRegionAvail().x - ImGui::CalcTextSize(d.fields[li].c_str()).x - ImGui::GetStyle().ItemSpacing.x >= 90.f * g_scale)
            ImGui::SameLine();
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##v", f.type.c_str(), buf.data(), buf.size());
        if (ImGui::IsItemDeactivatedAfterEdit()) { 
            std::vector<uint8_t> bytes;
            if (!base) {
                g_testStatus = "Сначала выбери объект (адрес сверху).";
            } else if (isStr) {
                {
                    char a[32];
                    snprintf(a, sizeof(a), "%llx", static_cast<unsigned long long>(base + f.offset));
                    g_actions.push_back(std::string("writeStr:") + a + "|" + buf.data());
                    g_testStatus = "Пишу строку в 0x" + std::string(a) + " ...";
                }
            } else if (!TestEncode(f.type, buf.data(), bytes)) {
                g_testStatus = "Не удалось разобрать значение для типа " + f.type;
            } else {
                char a[32];
                snprintf(a, sizeof(a), "%llx", static_cast<unsigned long long>(base + f.offset));
                g_actions.push_back(std::string("testWrite:") + a + "|" + TestHex(bytes));
                g_testStatus = "Пишу в 0x" + std::string(a) + " ...";
            }
        } else if (!ImGui::IsItemActive() && live != buf.data()) {
            snprintf(buf.data(), buf.size(), "%s", live.c_str()); 
        }
        
        if (!isStr && !g_testHookRva.empty()) {
            auto& forced = g_testForceByRva[g_testHookRva];
            bool on = forced.count(f.offset) != 0;
            ImGui::PushID("force");
            if (ImGui::Checkbox("Задавать при вызове", &on)) {
                std::vector<uint8_t> bytes;
                if (on && TestEncode(f.type, buf.data(), bytes)) {
                    forced[f.offset] = buf.data();
                    char a[32];
                    snprintf(a, sizeof(a), "%x", f.offset);
                    g_actions.push_back("setField:" + g_testHookRva + "|" + a + "|" + TestHex(bytes));
                    g_testStatus = "Значение будет задаваться при каждом вызове метода.";
                } else if (on) {
                    g_testStatus = "Сначала впиши значение для типа " + f.type;
                } else {
                    forced.erase(f.offset);
                    std::string rest;
                    for (const auto& kv : forced) {
                        std::vector<uint8_t> b2;
                        if (!TestEncode(f.type, kv.second, b2)) continue;
                        char a2[32];
                        snprintf(a2, sizeof(a2), "%x", kv.first);
                        rest += (rest.empty() ? "" : ";") + std::string(a2) + "," + TestHex(b2);
                    }
                    g_actions.push_back("setFieldOff:" + g_testHookRva + "|" + rest);
                    g_testStatus = "Поле больше не задаётся при вызове.";
                }
            }
            ImGui::PopID();
        }
        ImGui::PopID();
    }
}


std::vector<std::pair<std::string, std::string>> ParseSigParams(const std::string& sig) {
    std::vector<std::pair<std::string, std::string>> out;
    const size_t o = sig.find('('), c = sig.rfind(')');
    if (o == std::string::npos || c == std::string::npos || c <= o + 1) return out;
    std::string cur;
    int depth = 0;
    auto flush = [&]() {
        while (!cur.empty() && cur.front() == ' ') cur.erase(0, 1);
        while (!cur.empty() && cur.back() == ' ') cur.pop_back();
        if (!cur.empty()) {
            const size_t sp = cur.rfind(' ');
            out.push_back(sp == std::string::npos ? std::make_pair(cur, std::string("arg")) : std::make_pair(cur.substr(0, sp), cur.substr(sp + 1)));
        }
        cur.clear();
    };
    for (size_t i = o + 1; i < c; ++i) {
        const char ch = sig[i];
        if (ch == '<') ++depth;
        if (ch == '>') --depth;
        if (ch == ',' && depth == 0) flush(); else cur += ch;
    }
    flush();
    return out;
}


std::string RvaHex(const std::string& rva) {
    const size_t p = rva.find("0x");
    if (p == std::string::npos) return "";
    std::string h = rva.substr(p + 2);
    while (!h.empty() && !isxdigit(static_cast<unsigned char>(h.back()))) h.pop_back();
    return h;
}


std::string SigReturnType(const std::string& sig) {
    const size_t o = sig.find('(');
    std::string head = o == std::string::npos ? sig : sig.substr(0, o);
    for (bool again = true; again;) {
        again = false;
        for (const char* w : {"public ", "private ", "protected ", "internal ", "static ", "virtual ", "override ", "abstract ",
                              "sealed ", "extern ", "new "}) {
            const size_t n = strlen(w);
            if (head.compare(0, n, w) == 0) { head.erase(0, n); again = true; }
        }
    }
    const size_t sp = head.rfind(' ');
    return sp == std::string::npos ? "void" : head.substr(0, sp);
}


std::string AgentType(const std::string& t) {
    static const std::map<std::string, std::string> k = {
        {"void", "void"}, {"string", "string"}, {"int", "int"}, {"uint", "uint"}, {"long", "int64"}, {"ulong", "uint64"}, {"short", "int16"},
        {"ushort", "uint16"}, {"byte", "uint8"}, {"sbyte", "int8"}, {"bool", "bool"}, {"float", "float"}, {"double", "double"}};
    auto it = k.find(t);
    if (it != k.end()) return it->second;
    static const std::set<std::string> structs = {"Vector2", "Vector3", "Vector4", "Quaternion", "Color", "Rect", "Matrix4x4", "Bounds", "Ray"};
    if (structs.count(t)) return "";
    return "pointer"; 
}



char g_tMode = 0;                        
OpenedTab g_tTarget{'c', "", "", ""};
std::string g_fwRva, g_fwTitle;
int g_hwMethod = -1;
constexpr int kTabCount = 9;             
bool g_tabOn[kTabCount] = {true, true, true, true, true, true, true, true, true};
bool g_welcomeShown = false; 


int g_keyBase = 0;
int SK(int mi) { return g_keyBase + mi; }
int SlotOf(const std::string& addr) {
    static std::map<std::string, int> m;
    auto it = m.find(addr);
    if (it != m.end()) return it->second;
    const int v = static_cast<int>(m.size()) + 1;
    m[addr] = v;
    return v;
}


std::set<std::string> g_traceOn;                                   
std::map<std::string, std::pair<long long, double>> g_traceStat;   
std::map<int, float> g_pickScroll;                                 
std::map<std::string, std::string> g_traceName;                    
std::map<std::string, std::string> g_patchText;                    
std::map<int, std::array<char, 48>> g_patchBuf;                    
std::map<std::string, std::vector<std::string>> g_thisSeen;        
std::map<std::string, std::vector<std::string>> g_callRes;         
std::set<std::string> g_watchAsked;                                


bool BuildCallArgs(const ClassDetails& d, int key, int dst, std::string& types, std::string& vals, std::string& ret, std::string& err) {
    if (dst < 0 || dst >= static_cast<int>(d.methods.size())) { err = "Выбери метод в списке."; return false; }
    const auto& dm = d.methods[dst];
    const auto params = ParseSigParams(dm.sig);
    auto& args = g_testArgs[SK(key)];
    if (args.size() != params.size()) args.assign(params.size(), std::array<char, 48>{});
    types.clear();
    vals.clear();
    for (size_t pi = 0; pi < params.size(); ++pi) {
        const std::string ft = AgentType(params[pi].first);
        if (ft.empty()) { err = "Тип " + params[pi].first + " (структура) пока не поддерживается."; return false; }
        if (!args[pi][0]) { err = "Заполни аргумент " + params[pi].second + "."; return false; }
        std::string v = args[pi].data();
        if (ft != "string") v.erase(std::remove(v.begin(), v.end(), ' '), v.end());
        types += (pi ? "," : "") + ft;
        vals += (pi ? ";" : "") + v;
    }
    ret = AgentType(SigReturnType(dm.sig));
    if (ret.empty()) { err = "Возвращаемый тип-структура пока не поддерживается."; return false; }
    if (types.empty()) types = "-";
    if (vals.empty()) vals = "-";
    return true;
}



bool ApplyHook(const ClassDetails& d, int key) {
    const bool wasOn = g_testHookOn.count(SK(key)) != 0;
    int dst = g_testHookDst.count(SK(key)) ? g_testHookDst[SK(key)] : -1;
    int src = key;
    
    if (g_pickMode.count(SK(key)) && g_pickMode[SK(key)] == 1 && dst >= 0) std::swap(src, dst);
    const std::string rva = RvaHex(d.methods[src].rva);
    std::string types, vals, ret, err;
    if (!BuildCallArgs(d, key, dst, types, vals, ret, err)) {
        if (wasOn) { g_actions.push_back("unhookCall:" + rva); g_testHookOn.erase(SK(key)); }
        g_testCallResult[SK(key)] = err;
        return false;
    }
    const auto& dm = d.methods[dst];
    if (wasOn) g_actions.push_back("unhookCall:" + rva);
    g_actions.push_back("hookCall:" + rva + "|" + RvaHex(dm.rva) + "|" + (dm.isStatic ? "1" : "0") + "|" + ret + "|" + types + "|" + vals);
    g_testHookOn.insert(SK(key));
    g_testCallResult[SK(key)] = "Хук работает: при каждом вызове «" + d.methods[src].sig + "» игра вызывает «" + dm.sig + "».";
    return true;
}


void CallerView(const ClassDetails& d, int key, const std::string& rva) {
    if (rva.empty()) { ImGui::TextDisabled("У метода нет кода в игре (abstract / extern): хукнуть нельзя."); return; }
    if (g_testerRun != 2) { ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."); return; }
    int& dst = g_testHookDst.emplace(SK(key), -1).first->second;
    bool changed = false;
    const bool on = g_testHookOn.count(SK(key)) != 0;
    const float half = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;
    bool hookPressed = ImGui::Button(on ? "Снять хук" : "Хук", ImVec2(half, 0));
    ImGui::SameLine();
    if (ImGui::Button("Выбрать метод", ImVec2(half, 0))) ImGui::OpenPopup("##pick");
    
    int& mode = g_pickMode.emplace(SK(key), 0).first->second;
    const bool rev = mode == 1;
    if (ImGui::RadioButton("этот метод ловим, вызываем выбранный", !rev) && rev) { mode = 0; changed = true; }
    if (ImGui::RadioButton("этот метод вызываем, ловим выбранный", rev) && !rev) { mode = 1; changed = true; }
    ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowSizeConstraints(ImVec2(io.DisplaySize.x * 0.8f, 0), ImVec2(io.DisplaySize.x * 0.9f, io.DisplaySize.y * 0.5f));
    if (ImGui::BeginPopup("##pick", ImGuiWindowFlags_HorizontalScrollbar)) {
        TouchScroll();
        static int restoreFrames = 0;
        if (ImGui::IsWindowAppearing()) restoreFrames = 3;
        for (size_t di = 0; di < d.methods.size(); ++di) {
            if (RvaHex(d.methods[di].rva).empty()) continue;
            const bool cur = static_cast<int>(di) == dst;
            const std::string row = d.methods[di].sig + "   // " + d.methods[di].rva;
            if (ImGui::Selectable((row + "###d" + std::to_string(di)).c_str(), cur)) {
                dst = static_cast<int>(di);
                changed = true;
            }
        }
        
        if (restoreFrames > 0) { ImGui::SetScrollY(g_pickScroll[SK(key)]); --restoreFrames; }
        else g_pickScroll[SK(key)] = ImGui::GetScrollY();
        ImGui::EndPopup();
    }
    if (dst >= 0 && dst < static_cast<int>(d.methods.size())) {
        ImGui::TextWrapped(rev ? "Ловим: %s" : "Вызывать: %s", d.methods[dst].sig.c_str());
        const auto params = ParseSigParams(d.methods[rev ? key : dst].sig);
        auto& args = g_testArgs[SK(key)];
        if (args.size() != params.size()) args.assign(params.size(), std::array<char, 48>{});
        for (size_t pi = 0; pi < params.size(); ++pi) {
            ImGui::PushID(static_cast<int>(pi));
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::InputTextWithHint("##a", (params[pi].first + " " + params[pi].second).c_str(), args[pi].data(), args[pi].size());
            if (ImGui::IsItemDeactivatedAfterEdit() && on) changed = true;
            ImGui::PopID();
        }
    } else {
        ImGui::TextDisabled("Метод не выбран.");
    }
    if (dst >= 0 && dst < static_cast<int>(d.methods.size())) {
        const auto& dm = d.methods[dst];
        const bool srcStatic = d.methods[key].isStatic;
        if (!srcStatic && !g_watchAsked.count(rva)) { g_watchAsked.insert(rva); g_actions.push_back("watchThis:" + rva); }
        std::string thisAddr;
        if (!dm.isStatic && !srcStatic) {
            auto ts = g_thisSeen.find(rva);
            if (ts != g_thisSeen.end() && !ts->second.empty()) thisAddr = ts->second.back();
        }
        ImGui::PushStyleColor(ImGuiCol_Button, IM_COL32(30, 200, 25, 128));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, IM_COL32(30, 200, 25, 255));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, IM_COL32(30, 200, 25, 255));
        const bool callNow = ImGui::Button("Вызвать", ImVec2(-FLT_MIN, 0));
        ImGui::PopStyleColor(3);
        if (!dm.isStatic) {
            if (!thisAddr.empty()) ImGui::TextDisabled("this = 0x%s", thisAddr.c_str());
            else ImGui::TextDisabled("this: объект ещё не пойман, жду вызов исходного метода");
        }
        if (callNow) {
            std::string types, vals, ret, err;
            if (!BuildCallArgs(d, key, dst, types, vals, ret, err)) g_testCallResult[SK(key)] = err;
            else if (!dm.isStatic && thisAddr.empty()) g_testCallResult[SK(key)] = "Нет объекта для this: дождись вызова исходного метода игрой.";
            else {
                g_actions.push_back("callNow:" + rva + "|" + RvaHex(dm.rva) + "|" + (dm.isStatic ? "1" : "0") + "|" + ret + "|" + types + "|" +
                                    (dm.isStatic ? "-" : thisAddr) + "|" + vals);
                g_testCallResult[SK(key)] = "Вызываю «" + dm.sig + "»...";
            }
        }
        auto cr = g_callRes.find(rva);
        if (cr != g_callRes.end() && !cr->second.empty()) {
            ImGui::Separator();
            ImGui::TextUnformatted("Результаты:");
            for (const auto& line : cr->second) ImGui::TextWrapped("%s", line.c_str());
        }
    }
    if (changed && on) {
        ApplyHook(d, key); 
    } else if (hookPressed) {
        if (on) {
            g_actions.push_back("unhookCall:" + rva);
            g_testHookOn.erase(SK(key));
            g_testCallResult[SK(key)] = "Хук снят.";
        } else {
            ApplyHook(d, key);
        }
    }
    auto r = g_testCallResult.find(SK(key));
    if (r != g_testCallResult.end()) ImGui::TextWrapped("%s", r->second.c_str());
}

extern std::vector<OpenedTab> g_taQueue;          
extern bool g_taOn;
extern std::vector<std::string> g_taTraced;
bool g_traceLimitOn = false;             
int g_traceLimit = 0;                             
bool g_traceAsc = false;                          
std::string g_traceStopReq;                       
OpenedTab g_heldCls;                              
bool g_heldSet = false;
void OpenTab(char kind, const Cls& c);
struct TraceWhere { OpenedTab cls; int mi; };
std::map<std::string, TraceWhere> g_traceWhere;   
std::set<std::string> g_classTraceAll;            

std::string MethodShortName(const std::string& sig) {
    const std::string head = sig.substr(0, sig.find('('));
    const size_t sp = head.rfind(' ');
    return sp == std::string::npos ? head : head.substr(sp + 1);
}

void TraceStart(const OpenedTab& cls, const ClassDetails& d, int mi) {
    const std::string rva = RvaHex(d.methods[mi].rva);
    if (rva.empty() || g_traceOn.count(rva)) return;
    g_traceOn.insert(rva);
    g_traceStat[rva] = {0, 0.0};
    g_traceName[rva] = cls.name + "::" + MethodShortName(d.methods[mi].sig);
    g_traceWhere[rva] = TraceWhere{cls, mi};
    g_actions.push_back("trace:" + rva + "|" + g_traceName[rva]);
}

void TraceStop(const std::string& rva) {
    g_traceOn.erase(rva);
    g_traceStat.erase(rva);
    g_actions.push_back("untrace:" + rva);
}


void TracerView(const ClassDetails& d, int mi, const OpenedTab& cls) {
    const std::string rva = RvaHex(d.methods[mi].rva);
    if (rva.empty()) { ImGui::TextDisabled("У метода нет кода в игре (abstract / extern): трейсить нельзя."); return; }
    if (g_testerRun != 2) { ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."); return; }
    const bool on = g_traceOn.count(rva) != 0;
    if (on) {
        auto it = g_traceStat.find(rva);
        ImGui::Text("Вызовов: %lld", it == g_traceStat.end() ? 0LL : it->second.first);
        ImGui::Separator();
    }
    if (ImGui::Button(on ? "Стоп" : "Трейс")) {
        if (on) TraceStop(rva);
        else TraceStart(cls, d, mi);
    }
}


void PatcherView(const ClassDetails& d, int key, const std::string& rva) {
    if (rva.empty()) { ImGui::TextDisabled("У метода нет кода в игре (abstract / extern): патчить нельзя."); return; }
    if (g_testerRun != 2) { ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."); return; }
    const std::string rt = SigReturnType(d.methods[key].sig);
    const std::string ft = AgentType(rt);
    const bool patched = g_patchText.count(rva) != 0;
    if (rt == "void") {
        if (ImGui::Button(patched ? "Restore" : "NOP")) {
            if (patched) { g_patchText.erase(rva); g_actions.push_back("unpatch:" + rva); }
            else { g_patchText[rva] = ""; g_actions.push_back("patch:" + rva + "|void|-"); }
        }
        return;
    }
    if (ft.empty() || ft == "pointer") { ImGui::TextColored(ImVec4(1.f, 0.2f, 0.2f, 1.f), "Not supported!"); return; }
    if (patched) {
        ImGui::Text("Возвращает: %s", g_patchText[rva].c_str());
        if (ImGui::Button("Restore")) { g_patchText.erase(rva); g_actions.push_back("unpatch:" + rva); }
        return;
    }
    auto& buf = g_patchBuf[SK(key)];
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##pv", (rt == "bool" ? std::string("True / False") : rt).c_str(), buf.data(), buf.size());
    if (ImGui::Button("Patch return value", ImVec2(-FLT_MIN, 0)) && buf[0]) {
        std::string v = buf.data();
        if (rt == "bool") {
            std::string low = v;
            std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
            v = (low == "true" || low == "1") ? "1" : "0";
        }
        g_patchText[rva] = buf.data();
        g_actions.push_back("patch:" + rva + "|" + ft + "|" + v);
    }
}



void DrawMethodNode(const ClassDetails& d, int mi, const OpenedTab& cls, const std::string& prefix, bool inTracer = false) {
    g_keyBase = SlotOf(cls.addr) * 10000;
    const auto& m = d.methods[mi];
    const std::string rva = RvaHex(m.rva);
    const bool traced = g_traceOn.count(rva) != 0, hooked = g_testHookOn.count(SK(mi)) != 0;
    const bool patched = !rva.empty() && g_patchText.count(rva) != 0;
    ImGui::PushID(SK(mi));
    int colors = 0;
    if (m.isStatic) { ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 200, 100, 255)); ++colors; }
    if (rva.empty()) { ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 100, 100, 255)); ++colors; }
    if (traced || hooked || patched) { ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(25, 255, 125, 255)); ++colors; }
    std::string label;
    if (traced) {
        auto st = g_traceStat.find(rva);
        const long long calls = st == g_traceStat.end() ? 0LL : st->second.first;
        if (calls > 0) label = "Вызовов " + std::to_string(calls) + " | "; 
    }
    if (patched && !traced && !g_patchText[rva].empty()) label = "Returns " + g_patchText[rva] + " | ";
    label += prefix + m.sig + (m.rva.empty() ? "" : "   // " + m.rva) + "###m";
    const bool open = ImGui::TreeNode(label.c_str());
    
    if (inTracer && ImGui::IsItemDeactivated() && ImGui::GetIO().MouseDownDurationPrev[0] > 0.6f) { g_heldCls = cls; g_heldSet = true; }
    ImGui::PopStyleColor(colors);
    if (inTracer) {
        const float bw = ImGui::CalcTextSize("Снять").x + ImGui::GetStyle().FramePadding.x * 2.f;
        ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - bw);
        if (ImGui::SmallButton("Снять##stop")) g_traceStopReq = rva;
    }
    if (open) {
        if (ImGui::BeginTabBar("##mt", ImGuiTabBarFlags_FittingPolicyScroll)) {
            if (ImGui::BeginTabItem("Вызов")) {
                CallerView(d, mi, rva);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Патч")) {
                PatcherView(d, mi, rva);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Трейс")) {
                TracerView(d, mi, cls);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Поля")) {
                if (g_testerRun != 2) {
                    ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК.");
                } else if (rva.empty()) {
                    ImGui::TextDisabled("У метода нет кода в игре (abstract / extern): объект не поймать.");
                } else if (ImGui::Button("Открыть поля", ImVec2(-FLT_MIN, 0))) {
                    g_tMode = 'f';
                    g_tTarget = cls;
                    g_fwRva = rva;
                    g_fwTitle = cls.name + "." + MethodShortName(m.sig);
                    g_testHookRva.clear(); 
                    g_selectTab = "t";
                }
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }
        ImGui::TreePop();
    }
    ImGui::PopID();
}


void TesterMethodRows(const ClassDetails& d) {
    if (d.methods.empty()) { ImGui::TextDisabled("Методов нет"); return; }
    if (g_testerRun != 2) { g_testHookOn.clear(); g_traceOn.clear(); g_patchText.clear(); g_watchAsked.clear(); g_classTraceAll.clear(); } 
    const OpenedTab cls{'c', g_testCls.addr, g_testCls.name, g_testCls.full};
    {
        const bool all = g_classTraceAll.count(cls.addr) != 0;
        ImGui::BeginDisabled(g_testerRun != 2);
        if (ImGui::Button(all ? "Восстановить" : "Трейс всех")) {
            if (all) {
                g_classTraceAll.erase(cls.addr);
                for (size_t mi = 0; mi < d.methods.size(); ++mi) {
                    const std::string rva = RvaHex(d.methods[mi].rva);
                    if (!rva.empty() && g_traceOn.count(rva)) TraceStop(rva);
                }
            } else {
                ImGui::OpenPopup("##tall");
            }
        }
        ImGui::EndDisabled();
        if (ImGui::BeginPopup("##tall")) {
            ImGui::TextColored(ImVec4(0.8f, 0.8f, 0.f, 1.f), "ВНИМАНИЕ: высокий риск вылета игры");
            if (ImGui::Button("Продолжить?")) {
                g_classTraceAll.insert(cls.addr);
                for (size_t mi = 0; mi < d.methods.size(); ++mi) TraceStart(cls, d, static_cast<int>(mi));
                ImGui::CloseCurrentPopup();
            }
            ImGui::EndPopup();
        }
        ImGui::Separator();
    }
    for (size_t mi = 0; mi < d.methods.size(); ++mi) {
        DrawMethodNode(d, static_cast<int>(mi), cls, "");
        ImGui::Separator();
    }
}



void DrawTraceTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_testerRun != 2) { g_traceOn.clear(); g_testHookOn.clear(); g_patchText.clear(); g_watchAsked.clear(); g_classTraceAll.clear(); }
    std::vector<std::pair<long long, std::string>> called, all; 
    for (const auto& r : g_traceOn) {
        auto it = g_traceStat.find(r);
        const long long n = it == g_traceStat.end() ? 0LL : it->second.first;
        all.emplace_back(n, r);
        if (n > 0) called.emplace_back(n, r);
    }
    auto byCalls = [](const auto& x, const auto& y) { return g_traceAsc ? x.first < y.first : x.first > y.first; };
    std::sort(called.begin(), called.end(), byCalls);
    std::sort(all.begin(), all.end(), byCalls);
    ImGui::Text("Методов в трейсе: %d", static_cast<int>(all.size()));
    if (ImGui::Checkbox("Показывать вызовы в углу экрана", &g_hudOn)) g_actions.push_back(g_hudOn ? "hud:1" : "hud:0");
    ImGui::Checkbox("Снимать трейс после N вызовов", &g_traceLimitOn);
    ImGui::BeginDisabled(!g_traceLimitOn);
    ImGui::SetNextItemWidth(110.f * g_scale);
    if (ImGui::InputInt("N вызовов", &g_traceLimit, 0, 0) && g_traceLimit < 0) g_traceLimit = 0;
    ImGui::EndDisabled();
    ImGui::BeginDisabled(all.empty());
    if (ImGui::Button("Снять все трейсы", ImVec2(-FLT_MIN, 0))) {
        const std::vector<std::string> on(g_traceOn.begin(), g_traceOn.end());
        for (const auto& r : on) TraceStop(r);
        g_classTraceAll.clear();
        g_taOn = false;
        g_taQueue.clear();
        g_taTraced.clear();
        ImGui::EndDisabled();
        return;
    }
    ImGui::EndDisabled();
    ImGui::Separator();
    if (g_testerRun != 2) {
        ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК.");
        return;
    }
    if (all.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 0, 0, 255));
        ImGui::TextWrapped("Ничего не трейсится: открой класс, выбери метод, вкладка «Трейс».");
        ImGui::PopStyleColor();
        return;
    }
    if (ImGui::Button("Quick Restore")) ImGui::OpenPopup("##qr");
    ImGui::SameLine();
    if (ImGui::Button(g_traceAsc ? "Сначала меньше" : "Сначала больше")) g_traceAsc = !g_traceAsc;

    ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowSizeConstraints(ImVec2(io.DisplaySize.x * 0.8f, 0), ImVec2(io.DisplaySize.x * 0.9f, io.DisplaySize.y * 0.5f));
    std::string stop;
    if (ImGui::BeginPopup("##qr", ImGuiWindowFlags_HorizontalScrollbar)) {
        TouchScroll();
        for (const auto& r : all) {
            const std::string label = g_traceName[r.second] + (r.first > 0 ? " (" + std::to_string(r.first) + "x)" : std::string()) + "###q" + r.second;
            if (ImGui::Button(label.c_str(), ImVec2(ImGui::GetContentRegionAvail().x, 0))) stop = r.second;
        }
        ImGui::EndPopup();
    }
    if (!stop.empty()) TraceStop(stop);
    if (called.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 0, 0, 255));
        ImGui::TextWrapped("Ни один из трейсимых методов ещё не вызывался");
        ImGui::PopStyleColor();
        return;
    }
    ImGui::BeginChild("tracelist", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
    TouchScroll();
    for (const auto& r : called) {
        auto w = g_traceWhere.find(r.second);
        if (w == g_traceWhere.end()) continue;
        auto dt = g_details.find(w->second.cls.addr);
        if (dt == g_details.end() || dt->second.loading || w->second.mi >= static_cast<int>(dt->second.methods.size())) {
            ImGui::Text("%s (%lldx)", g_traceName[r.second].c_str(), r.first);
        } else {
            DrawMethodNode(dt->second, w->second.mi, w->second.cls, w->second.cls.name + "::", true);
        }
        ImGui::Separator();
    }
    ImGui::EndChild();
    if (!g_traceStopReq.empty()) { const std::string r = g_traceStopReq; g_traceStopReq.clear(); if (g_traceOn.count(r)) TraceStop(r); }
    if (g_heldSet) {
        g_heldSet = false;
        OpenTab('c', Cls{g_heldCls.addr, "", g_heldCls.name, "", g_heldCls.full, ""});
    }
}




bool DrawTesterTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    bool keep = true;
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.45f, 0.10f, 0.12f, 1.f));
    if (ImGui::Button("Закрыть вкладку", ImVec2(-FLT_MIN, 0))) keep = false;
    ImGui::PopStyleColor();
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.25f, 0.86f, 0.93f, 1.f));
    ImGui::TextWrapped("%s", g_fwTitle.c_str());
    ImGui::PopStyleColor();
    auto it = g_details.find(g_tTarget.addr);
    if (it == g_details.end() || it->second.loading) { ImGui::TextDisabled("Загрузка..."); return keep; }
    const ClassDetails& d = it->second;
    EnsureTesterClass(g_tTarget, d);
    if (g_testerRun != 2) { ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."); return keep; }
    RefreshRow();
    ImGui::BeginChild("fbody", ImVec2(0, 0), true);
    TouchScroll();
    TesterObjectAuto(g_fwRva);
    TesterFieldRows(d);
    ImGui::EndChild();
    return keep;
}

void OpenTab(char kind, const Cls& c) {
    for (const auto& t : g_openTabs)
        if (t.kind == kind && t.addr == c.addr) { g_selectTab = std::string(1, kind) + c.addr; return; }
    g_openTabs.push_back({kind, c.addr, c.name, c.full});
    g_selectTab = std::string(1, kind) + c.addr;
    if (!g_details.count(c.addr)) { g_details[c.addr] = ClassDetails(); g_actions.push_back("classDetails:" + c.addr); }
}


void MethodList(const ClassDetails& d) {
    if (d.methods.empty()) ImGui::TextDisabled("Методов нет");
    for (const auto& m : d.methods) {
        if (m.isStatic) ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 200, 100, 255));
        ImGui::TextUnformatted(m.sig.c_str());
        if (m.isStatic) ImGui::PopStyleColor();
        if (!m.rva.empty()) { ImGui::SameLine(); ImGui::TextDisabled("// %s", m.rva.c_str()); }
    }
}

bool FieldsButton(const Cls& c, const ClassDetails& d) {
    char fl[48];
    snprintf(fl, sizeof(fl), "Fields (%d)", static_cast<int>(d.fields.size() + d.props.size()));
    if (ImGui::Button(fl)) { OpenTab('f', c); return true; }
    return false;
}




int ClassNameCount(const std::string& full) {
    static std::map<std::string, int> cache;
    static size_t built = 0;
    if (built != g_classes.size()) {
        built = g_classes.size();
        cache.clear();
        for (const auto& c : g_classes) ++cache[c.name];
    }
    auto it = cache.find(full);
    return it == cache.end() ? 1 : it->second;
}

void ClassRow(const Cls& c, int id) {
    ImGui::PushID(id);
    const bool open = g_expanded.count(c.addr) != 0;
    ImGui::Indent(6.f * g_density * g_scale);
    const float w = ImGui::GetContentRegionAvail().x;
    const float h = ImGui::GetFrameHeight();
    const float arrowW = h * 1.4f;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    if (ImGui::Selectable("##row", open, 0, ImVec2(w, h))) {
        if (ImGui::GetIO().MousePos.x >= p.x + w - arrowW) {
            if (open) g_expanded.erase(c.addr);
            else {
                g_expanded.insert(c.addr);
                if (!g_details.count(c.addr)) { g_details[c.addr] = ClassDetails(); g_actions.push_back("classDetails:" + c.addr); }
            }
        } else {
            OpenTab('c', c);
        }
    }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float pad = ImGui::GetStyle().FramePadding.x;
    const float ty = p.y + (h - ImGui::GetFontSize()) * 0.5f;
    dl->PushClipRect(p, ImVec2(p.x + w - arrowW, p.y + h), true);
    dl->AddText(ImVec2(p.x + pad, ty), ImGui::GetColorU32(ImGuiCol_Text), c.full.c_str());
    {
        
        const int same = ClassNameCount(c.name);
        if (same > 1) {
            char cnt[24];
            snprintf(cnt, sizeof(cnt), "  x%d", same);
            dl->AddText(ImVec2(p.x + pad + ImGui::CalcTextSize(c.full.c_str()).x, ty), IM_COL32(255, 210, 60, 255), cnt);
        }
    }
    dl->PopClipRect();
    
    dl->AddLine(ImVec2(p.x + w - arrowW, p.y + h * 0.2f), ImVec2(p.x + w - arrowW, p.y + h * 0.8f),
                ImGui::GetColorU32(ImGuiCol_Separator));
    ImGui::RenderArrow(dl, ImVec2(p.x + w - arrowW * 0.5f - ImGui::GetFontSize() * 0.5f, ty),
                       IM_COL32(0, 190, 212, 255), open ? ImGuiDir_Down : ImGuiDir_Right);
    if (!c.matches.empty()) {
        ImGui::Indent(10.f * g_density * g_scale);
        ImGui::TextDisabled("%s: %s", g_mode == 1 ? "методы" : "поля", c.matches.c_str());
        ImGui::Unindent(10.f * g_density * g_scale);
    }

    if (open) {
        ImGui::Indent(10.f * g_density * g_scale);
        auto it = g_details.find(c.addr);
        if (it == g_details.end() || it->second.loading) {
            ImGui::TextDisabled("Загрузка...");
        } else {
            FieldsButton(c, it->second);
            MethodList(it->second);
        }
        ImGui::Unindent(10.f * g_density * g_scale);
        ImGui::Separator();
    }
    ImGui::Unindent(6.f * g_density * g_scale);
    ImGui::PopID();
}





char g_espQuery[64] = "";
Cls g_espCls;
bool g_espHasCls = false;
bool g_espPick = false;                  
std::vector<std::string> g_espInst;      
int g_espFindState = 0;                  
std::set<std::string> g_espSel;          
bool g_espAllMode = false;
std::map<std::string, std::string> g_espNames; 
bool g_espOn = false;                    
bool g_espHookMode = false;              
bool g_espWant = false;                  
std::string g_espMsg;

const Cls* FindClassByFull(const char* full) {
    for (const auto& c : g_classes) if (c.full == full) return &c;
    return nullptr;
}


std::string FindRva(const ClassDetails& d, const char* name, size_t params) {
    const std::string key = std::string(" ") + name + "(";
    for (const auto& m : d.methods) {
        if (m.sig.find(key) == std::string::npos) continue;
        if (ParseSigParams(m.sig).size() != params) continue;
        const std::string r = RvaHex(m.rva);
        if (!r.empty()) return r;
    }
    return "";
}



std::string Split2(const std::string& finder) {
    const size_t c1 = finder.find(',');
    const size_t c2 = finder.find(',', c1 + 1);
    return finder.substr(0, c1) + " " + finder.substr(c1 + 1, c2 - c1 - 1);
}

void EspTryStart() {
    if (!g_espWant) return;
    const char* names[7] = {"UnityEngine.Camera", "UnityEngine.Component", "UnityEngine.GameObject", "UnityEngine.Transform", "UnityEngine.Object", "UnityEngine.Time", "System.Type"};
    const ClassDetails* det[7] = {nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    bool waiting = false;
    for (int i = 0; i < 7; ++i) {
        const Cls* c = FindClassByFull(names[i]);
        if (!c) {
            if (i >= 5) continue; 
            g_espMsg = std::string("Класс ") + names[i] + " не найден в индексе."; g_espWant = false; return;
        }
        auto it = g_details.find(c->addr);
        if (it == g_details.end()) {
            g_details[c->addr] = ClassDetails();
            g_actions.push_back("classDetails:" + c->addr);
            waiting = true;
        } else if (it->second.loading) {
            waiting = true;
        } else {
            det[i] = &it->second;
        }
    }
    {
        
        auto cit = g_details.find(g_espCls.addr);
        if (cit == g_details.end()) {
            g_details[g_espCls.addr] = ClassDetails();
            g_actions.push_back("classDetails:" + g_espCls.addr);
            waiting = true;
        } else if (cit->second.loading) {
            waiting = true;
        }
    }
    if (waiting) { g_espMsg = "Загружаю методы..."; return; }
    g_espWant = false;
    std::string hooks;
    {
        const ClassDetails& cd = g_details[g_espCls.addr];
        for (const auto& m : cd.methods) {
            if (m.isStatic) continue;
            for (const char* nm : {"Update", "LateUpdate", "FixedUpdate"}) {
                if (m.sig.find(std::string(" ") + nm + "(") == std::string::npos || !ParseSigParams(m.sig).empty()) continue;
                const std::string r = RvaHex(m.rva);
                if (!r.empty()) hooks += (hooks.empty() ? "" : ",") + r;
            }
        }
    }
    const std::string getMain = FindRva(*det[0], "get_main", 0);
    const std::string w2s = FindRva(*det[0], "WorldToScreenPoint", 1);
    const std::string pixW = FindRva(*det[0], "get_pixelWidth", 0), pixH = FindRva(*det[0], "get_pixelHeight", 0);
    const std::string getPos = FindRva(*det[3], "get_position", 0);
    const std::string getName = FindRva(*det[4], "get_name", 0);
    
    
    
    std::string tick;
    auto addTick = [&](const std::string& r) { if (!r.empty()) tick += (tick.empty() ? "" : ",") + r; };
    if (det[5]) {
        addTick(FindRva(*det[5], "get_deltaTime", 0));
        addTick(FindRva(*det[5], "get_unscaledDeltaTime", 0));
    }
    addTick(getMain);
    
    std::string finder;
    if (det[6] && det[4]) {
        const std::string typeRva = FindRva(*det[6], "GetTypeFromHandle", 1);
        std::string findRva;
        size_t findArgs = 0;
        
        for (size_t want = 1; want <= 3 && findRva.empty(); ++want) {
            for (const char* nm : {"FindObjectsOfType", "FindObjectsByType"}) {
                for (const auto& m : det[4]->methods) {
                    if (!m.isStatic || m.sig.find(std::string(" ") + nm + "(") == std::string::npos) continue;
                    const auto ps = ParseSigParams(m.sig);
                    if (ps.size() != want || ps[0].first != "Type") continue;
                    const std::string r = RvaHex(m.rva);
                    if (!r.empty()) { findRva = r; findArgs = want; break; }
                }
                if (!findRva.empty()) break;
            }
        }
        if (!typeRva.empty() && !findRva.empty()) finder = typeRva + "," + findRva + "," + std::to_string(findArgs);
    }
    std::string getTr;
    if (g_espCls.full == "UnityEngine.Transform") getTr = "-";
    else if (g_espCls.full == "UnityEngine.GameObject") getTr = FindRva(*det[2], "get_transform", 0);
    else getTr = FindRva(*det[1], "get_transform", 0);
    std::string miss;
    if (getMain.empty()) miss += " Camera.get_main";
    if (w2s.empty()) miss += " Camera.WorldToScreenPoint";
    if (getPos.empty()) miss += " Transform.get_position";
    if (getTr.empty()) miss += " get_transform";
    if (!miss.empty()) { g_espMsg = "В игре нет методов:" + miss + " (вырезаны сборкой)."; return; }
    
    if (det[2] && det[6] && det[4] && !finder.empty()) {
        const Cls* goCls = FindClassByFull("UnityEngine.GameObject");
        const std::string goName = FindRva(*det[2], "get_name", 0);
        const std::string goTr = FindRva(*det[2], "get_transform", 0);
        const std::string trPar = FindRva(*det[3], "get_parent", 0);
        const std::string goAct = FindRva(*det[2], "get_activeInHierarchy", 0);
        if (goCls && !goName.empty())
            g_actions.push_back("sceneCfg:" + Split2(finder) + " " + goCls->addr + " " + goName + " " +
                                (goTr.empty() ? "-" : goTr) + " " + (trPar.empty() ? "-" : trPar) + " " + (goAct.empty() ? "-" : goAct));
    }
    g_actions.push_back("espStart:" + g_espCls.addr + "|" + getMain + "|" + w2s + "|" + getTr + "|" + getPos + "|" +
                        (pixW.empty() ? "-" : pixW) + "|" + (pixH.empty() ? "-" : pixH) + "|" + (getName.empty() ? "-" : getName) + "|" + tick + "|" + (hooks.empty() ? "-" : hooks) + "|" + (finder.empty() ? "-" : finder));
    g_espHookMode = !hooks.empty() || !finder.empty();
    g_espOn = true;
    g_espFindState = 1;
    g_espMsg = getName.empty() ? "Имена объектов недоступны (нет Object.get_name)." : "";
    if (!finder.empty()) g_espMsg += (g_espMsg.empty() ? "" : " ") + std::string("Объекты берутся у самого Unity (FindObjectsOfType): поиска по памяти нет.");
    else if (g_espHookMode) g_espMsg += (g_espMsg.empty() ? "" : " ") + std::string("Объекты берутся из Update класса: поиска по памяти нет.");
}


const std::vector<int>& EspClassOrder() {
    static std::vector<int> order;
    static size_t built = 0;
    if (built != g_classes.size()) {
        built = g_classes.size();
        order.clear();
        for (size_t i = 0; i < g_classes.size(); ++i) order.push_back(static_cast<int>(i));
        std::sort(order.begin(), order.end(), [](int a, int b) {
            const bool ma = g_classes[a].image.find("Assembly-CSharp") != std::string::npos;
            const bool mb = g_classes[b].image.find("Assembly-CSharp") != std::string::npos;
            if (ma != mb) return ma;
            return g_classes[a].full < g_classes[b].full;
        });
    }
    return order;
}

void DrawEspTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_testerRun != 2) {
        g_espOn = false;
        ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК.");
        return;
    }
    if (g_indexState != 2) { ImGui::TextDisabled("Индекса классов нет — сначала ЗАПУСК"); return; }
    ImGui::TextDisabled("Только для Unity-объектов (MonoBehaviour, GameObject, Transform).");

    if (g_espHasCls) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.25f, 0.86f, 0.93f, 1.f));
        ImGui::TextWrapped("Класс: %s", g_espCls.full.c_str());
        ImGui::PopStyleColor();
        if (ImGui::Button(g_espPick ? "Закрыть список" : "Сменить класс", ImVec2(-FLT_MIN, 0))) g_espPick = !g_espPick;
    }
    if (!g_espHasCls || g_espPick) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##eq", "Фильтр списка (необязательно)", g_espQuery, sizeof(g_espQuery));
        std::string q = g_espQuery;
        std::transform(q.begin(), q.end(), q.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
        static std::string lastQ;
        static size_t lastN = ~0ull;
        static std::vector<int> shown;
        if (lastQ != q || lastN != g_classes.size()) {
            lastQ = q;
            lastN = g_classes.size();
            shown.clear();
            for (int i : EspClassOrder()) {
                if (!q.empty()) {
                    std::string f = g_classes[i].full;
                    std::transform(f.begin(), f.end(), f.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
                    if (f.find(q) == std::string::npos) continue;
                }
                shown.push_back(i);
            }
        }
        ImGui::BeginChild("espclasses", ImVec2(0, ImGui::GetFrameHeightWithSpacing() * 9.f), true);
        TouchScroll();
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>(shown.size()));
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const int i = shown[r];
                ImGui::PushID(i);
                const bool cur = g_espHasCls && g_espCls.addr == g_classes[i].addr;
                if (ImGui::Selectable(g_classes[i].full.c_str(), cur)) {
                    g_espCls = g_classes[i];
                    g_espHasCls = true;
                    g_espPick = false;
                    g_espInst.clear();
                    g_espSel.clear();
                    g_espNames.clear();
                    g_espAllMode = false;
                    g_espFindState = 0;
                    g_espQuery[0] = 0;
                    g_espWant = true;
                    g_espOn = false;
                }
                ImGui::PopID();
            }
        }
        ImGui::EndChild();
    }
    EspTryStart();

    if (g_espOn) {
        if (g_espFindState == 1) ImGui::TextDisabled("Ищу объекты в памяти...");
        else if (g_espInst.empty()) ImGui::TextDisabled("Объектов нет: игра ещё не создала этот класс. Список обновляется сам.");
        const float half = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;
        if (ImGui::Checkbox("Включать новые объекты сами", &g_espAutoNew)) g_actions.push_back(g_espAutoNew ? "espAuto:1" : "espAuto:0");
        if (ImGui::Button("ESP все", ImVec2(half, 0))) {
            g_espAllMode = true;
            for (const auto& a : g_espInst) g_espSel.insert(a);
            g_actions.push_back("espAll:1");
        }
        ImGui::SameLine();
        if (ImGui::Button("Снять все", ImVec2(-FLT_MIN, 0))) {
            g_espAllMode = false;
            g_espSel.clear();
            g_actions.push_back("espAll:0");
        }
        if (g_espAllMode) ImGui::TextDisabled("Режим «все»: новые объекты включаются сами.");
        if (!g_espHookMode && ImGui::Button("Найти заново", ImVec2(-FLT_MIN, 0))) { g_espFindState = 1; g_actions.push_back("espRescan"); }
        ImGui::Text("Найдено: %d, включено: %d", static_cast<int>(g_espInst.size()), static_cast<int>(g_espSel.size()));
        if (!g_espInst.empty()) {
            ImGui::BeginChild("espobjs", ImVec2(0, ImGui::GetFrameHeightWithSpacing() * 8.f), true);
            TouchScroll();
            for (const auto& a : g_espInst) {
                ImGui::PushID(a.c_str());
                bool on = g_espSel.count(a) != 0;
                auto nm = g_espNames.find(a);
                const std::string label = nm != g_espNames.end() ? nm->second : "0x" + a;
                if (ImGui::Checkbox(label.c_str(), &on)) {
                    if (on) g_espSel.insert(a); else g_espSel.erase(a);
                    g_espAllMode = false;
                    g_actions.push_back("espToggle:" + a);
                }
                if (nm != g_espNames.end()) {
                    ImGui::SameLine();
                    ImGui::TextDisabled("0x%s", a.c_str());
                }
                ImGui::PopID();
            }
            ImGui::EndChild();
        }
        if (ImGui::Button("Остановить ESP", ImVec2(-FLT_MIN, 0))) {
            g_espOn = false;
            g_espSel.clear();
            g_espInst.clear();
            g_espAllMode = false;
            g_actions.push_back("espStop");
            g_espMsg = "ESP выключен.";
        }
    }
    if (!g_espMsg.empty()) ImGui::TextWrapped("%s", g_espMsg.c_str());
}



struct ApiFn {
    std::string name, rva;
    int candidates = 0, callers = 0;
    std::string test;              
};
std::vector<ApiFn> g_apiFns;
int g_apiState = 0;                
double g_apiAskedAt = -1;          

void DrawApiTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_testerRun != 2) {
        ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК.");
        return;
    }
    ImGui::TextWrapped("Агент пишет вызовы il2cpp с первых секунд игры: имена экспортов игра переименовывает или вырезает, "
                       "поэтому функции узнаются по тому, что они возвращают.");
    ImGui::Spacing();
    
    if (g_apiState == 1 && g_apiAskedAt > 0 && ImGui::GetTime() - g_apiAskedAt > 4.0) g_apiState = 2; 
    if (g_apiState == 1 && g_apiAskedAt > 0 && ImGui::GetTime() - g_apiAskedAt > 5.0) g_apiState = 2; 
    if (g_apiFns.empty() && g_apiState == 0 && g_indexState == 2 && !g_classes.empty()) {
        g_apiState = 1;
        g_apiAskedAt = ImGui::GetTime();
        g_apiAskedAt = ImGui::GetTime();
        const Cls* pick = &g_classes.front();
        for (const auto& c : g_classes)
            if (c.image.find("Assembly-CSharp") != std::string::npos) { pick = &c; break; }
        g_actions.push_back("apiTest:" + pick->addr + "|" + pick->name + "|" + (pick->ns.empty() ? "-" : pick->ns) + "|-");
    }
    if (ImGui::Button(g_apiState == 1 ? "Читаю..." : "Обновить список", ImVec2(-FLT_MIN, 0)) && g_apiState != 1) {
        g_apiState = 1;
        g_apiAskedAt = ImGui::GetTime();
        g_apiFns.clear();
        g_actions.push_back("apiScan");
        if (g_indexState == 2 && !g_classes.empty()) {
            const Cls* pick = &g_classes.front();
            for (const auto& c : g_classes)
                if (c.image.find("Assembly-CSharp") != std::string::npos) { pick = &c; break; }
            g_actions.push_back("apiTest:" + pick->addr + "|" + pick->name + "|" + (pick->ns.empty() ? "-" : pick->ns) + "|-");
        }
    }
    const bool canTest = g_indexState == 2 && !g_classes.empty() && !g_apiFns.empty();
    ImGui::BeginDisabled(!canTest);
    if (ImGui::Button("Проверить на классе игры", ImVec2(-FLT_MIN, 0))) {
        
        const Cls* pick = &g_classes.front();
        for (const auto& c : g_classes)
            if (c.image.find("Assembly-CSharp") != std::string::npos) { pick = &c; break; }
        for (auto& f : g_apiFns) f.test = "жду...";
        
        
        std::string parent;
        auto pd = g_details.find(pick->addr);
        g_actions.push_back("apiTest:" + pick->addr + "|" + pick->name + "|" + (pick->ns.empty() ? "-" : pick->ns) +
                            "|" + (parent.empty() ? "-" : parent));
        (void)pd;
    }
    ImGui::EndDisabled();
    if (!canTest && g_indexState != 2) ImGui::TextDisabled("Нужен индекс классов — сначала ЗАПУСК.");

    ImGui::Separator();
    if (g_apiFns.empty()) {
        ImGui::TextDisabled(g_apiState == 1 ? "Читаю записанное агентом..."
                            : g_testerRun != 2 ? "Агент не запущен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."
                                               : "Агент ничего не записал. Нажми «Обновить список».");
        return;
    }
    ImGui::Text("Найдено функций: %d", static_cast<int>(g_apiFns.size()));
    if (ImGui::BeginTable("apifns", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Функция");
        ImGui::TableSetupColumn("Смещение");
        ImGui::TableSetupColumn("Кандидатов");
        ImGui::TableSetupColumn("Проверка");
        ImGui::TableHeadersRow();
        for (const auto& f : g_apiFns) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(f.name.c_str());
            ImGui::TableNextColumn();
            ImGui::Text("0x%s", f.rva.c_str());
            ImGui::TableNextColumn();
            if (f.candidates > 1) ImGui::Text("%d (выбран по %d вызовам)", f.candidates, f.callers);
            else ImGui::Text("1 (%d вызовов)", f.callers);
            ImGui::TableNextColumn();
            if (f.test.empty()) ImGui::TextDisabled("не проверено");
            else if (f.test.rfind("ok", 0) == 0) {
                ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(25, 255, 125, 255));
                ImGui::TextUnformatted("настоящая");
                ImGui::PopStyleColor();
            } else if (f.test == "жду...") {
                ImGui::TextDisabled("жду...");
            } else {
                ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 90, 90, 255));
                ImGui::TextWrapped("%s", f.test.c_str());
                ImGui::PopStyleColor();
            }
        }
        ImGui::EndTable();
    }
    for (const auto& f : g_apiFns) {
        if (f.test.empty() || f.test == "жду...") continue;
        ImGui::Spacing();
        const bool good = f.test.rfind("ok", 0) == 0;
        ImGui::PushStyleColor(ImGuiCol_Text, good ? IM_COL32(25, 255, 125, 255) : IM_COL32(255, 90, 90, 255));
        ImGui::TextWrapped("%s: %s", f.name.c_str(), good ? "вызвана на живом классе, вернула то, что должна" : f.test.c_str());
        ImGui::PopStyleColor();
        if (good) ImGui::TextDisabled("%s", f.test.c_str());
    }
}


void DrawSceneTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_testerRun != 2) { ImGui::TextWrapped("Агент хуков не загружен: включи «Агент хуков» в Настройках и нажми ЗАПУСК."); return; }
    if (g_indexState != 2) { ImGui::TextDisabled("Индекса классов нет — сначала ЗАПУСК"); return; }
    ImGui::BeginDisabled(g_sceneState == 1);
    if (ImGui::Button(g_sceneState == 1 ? "Читаю сцену..." : "Обновить сцену", ImVec2(-FLT_MIN, 0))) {
        g_sceneState = 1;
        g_scene.clear();
        g_sceneIdx.clear();
        g_actions.push_back("sceneLoad");
    }
    ImGui::EndDisabled();
    if (g_sceneState == 0) { ImGui::TextDisabled("Нажми «Обновить сцену»."); return; }
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##sq", "Поиск по имени объекта...", g_sceneQuery, sizeof(g_sceneQuery));
    ImGui::Text("Объектов: %d", static_cast<int>(g_scene.size()));
    if (g_scene.empty()) return;

    
    static std::map<std::string, std::vector<int>> kids;
    static size_t builtFor = 0;
    if (builtFor != g_scene.size()) {
        builtFor = g_scene.size();
        kids.clear();
        for (size_t i = 0; i < g_scene.size(); ++i) kids[g_scene[i].parent].push_back(static_cast<int>(i));
    }
    std::string q = g_sceneQuery;
    std::transform(q.begin(), q.end(), q.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });

    ImGui::BeginChild("scenetree", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
    TouchScroll();
    
    std::function<void(int, int)> node = [&](int i, int depth) {
        const SceneObj& o = g_scene[i];
        ImGui::PushID(i);
        const auto kit = kids.find(o.addr);
        const bool hasKids = kit != kids.end() && !kit->second.empty();
        const std::string label = o.name + (hasKids ? "  (" + std::to_string(kit->second.size()) + ")" : "") + "###n";
        if (!o.active) ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(150, 150, 150, 255));
        const bool open = ImGui::TreeNodeEx(label.c_str(), hasKids ? 0 : ImGuiTreeNodeFlags_Leaf);
        if (!o.active) ImGui::PopStyleColor();
        if (open) {
            ImGui::TextDisabled("0x%s%s", o.addr.c_str(), o.active ? "" : "  (выключен)");
            for (const auto& cl : o.classes) {
                
                const Cls* cc = nullptr;
                for (const auto& c : g_classes) if (c.addr == cl) { cc = &c; break; }
                ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 210, 60, 255));
                if (ImGui::Selectable((cc ? cc->full : "0x" + cl).c_str())) { if (cc) OpenTab('c', *cc); }
                ImGui::PopStyleColor();
            }
            if (hasKids) for (int k : kit->second) node(k, depth + 1);
            ImGui::TreePop();
        }
        ImGui::PopID();
    };
    if (!q.empty()) {
        for (size_t i = 0; i < g_scene.size(); ++i) {
            std::string n = g_scene[i].name;
            std::transform(n.begin(), n.end(), n.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
            if (n.find(q) == std::string::npos) continue;
            node(static_cast<int>(i), 0);
        }
    } else {
        
        for (size_t i = 0; i < g_scene.size(); ++i)
            if (g_scene[i].parent == "0" || !g_sceneIdx.count(g_scene[i].parent)) node(static_cast<int>(i), 0);
    }
    ImGui::EndChild();
}



std::vector<OpenedTab> g_taQueue;        
int g_taTotal = 0;
bool g_taOn = false;
std::vector<std::string> g_taTraced;     

void TraceAllStep() {
    int loading = 0;
    for (auto it = g_taQueue.begin(); it != g_taQueue.end();) {
        auto d = g_details.find(it->addr);
        if (d == g_details.end()) {
            if (loading < 16) {
                g_details[it->addr] = ClassDetails();
                g_actions.push_back("classDetails:" + it->addr);
                ++loading;
            }
            ++it;
        } else if (d->second.loading) {
            ++loading;
            ++it;
        } else {
            for (size_t mi = 0; mi < d->second.methods.size(); ++mi) {
                const std::string rva = RvaHex(d->second.methods[mi].rva);
                if (rva.empty() || g_traceOn.count(rva)) continue;
                TraceStart(*it, d->second, static_cast<int>(mi));
                g_taTraced.push_back(rva);
            }
            it = g_taQueue.erase(it);
        }
    }
}

void DrawInspectorTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_indexState != 2) {
        ImGui::TextDisabled(g_indexState == 1 ? "Строю индекс классов..." : "Индекса классов нет — сначала ЗАПУСК");
        return;
    }
    
    if (g_dataState != 3) {
        float alpha = 1.f;
        if (g_dataState == 2) {
            if (g_dataDoneAt < 0) g_dataDoneAt = ImGui::GetTime();
            alpha = 1.f - static_cast<float>((ImGui::GetTime() - g_dataDoneAt) / 0.7);
            if (alpha <= 0.f) { g_dataState = 3; alpha = 0.f; }
        } else {
            g_dataDoneAt = -1;
        }
        if (g_dataState != 3) {
            ImGui::PushStyleVar(ImGuiStyleVar_Alpha, alpha);
            char lbl[64];
            if (g_dataState == 1) snprintf(lbl, sizeof(lbl), "Загрузка данных игры... %d%%", g_dataProgress);
            else if (g_dataState == 2) snprintf(lbl, sizeof(lbl), "Данные игры загружены");
            else snprintf(lbl, sizeof(lbl), "Загрузить данные игры");
            ImGui::BeginDisabled(g_dataState != 0);
            if (ImGui::Button(lbl, ImVec2(-FLT_MIN, 0))) { g_dataState = 1; g_dataProgress = 0; g_actions.push_back("loadGameData"); }
            ImGui::EndDisabled();
            if (g_dataState == 1) ImGui::ProgressBar(g_dataProgress / 100.f, ImVec2(-FLT_MIN, 6.f), "");
            ImGui::PopStyleVar();
        }
    }
    
    if (!g_images.empty() && std::find(g_images.begin(), g_images.end(), g_image) == g_images.end())
        g_image = g_images.front();
    ImGui::BeginDisabled(g_allImages);
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - ImGui::GetFrameHeight() * 3.2f);
    if (ImGui::BeginCombo("##dll", g_image.c_str())) {
        for (const auto& im : g_images)
            if (ImGui::Selectable(im.c_str(), im == g_image)) g_image = im;
        ImGui::EndCombo();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::Checkbox("Все", &g_allImages);

    
    ImGui::RadioButton("Класс", &g_mode, 0); ImGui::SameLine();
    ImGui::RadioButton("Метод", &g_mode, 1); ImGui::SameLine();
    ImGui::RadioButton("Поле", &g_mode, 2); ImGui::SameLine();
    ImGui::Checkbox("Aa", &g_caseSensitive);

    const char* hint = g_mode == 0 ? "Имя класса..." : g_mode == 1 ? "Имя метода..." : "Имя поля...";
    ImGui::SetNextItemWidth(g_mode == 0 ? -FLT_MIN : ImGui::GetContentRegionAvail().x - ImGui::GetFrameHeight() * 3.f);
    const bool enter = ImGui::InputTextWithHint("##q", hint, g_query, sizeof(g_query), ImGuiInputTextFlags_EnterReturnsTrue);
    if (g_mode != 0) {
        ImGui::SameLine();
        if ((ImGui::Button("Найти", ImVec2(-FLT_MIN, 0)) || enter) && g_query[0]) {
            g_memberState = 1;
            g_memberResults.clear();
            g_actions.push_back(std::string("searchMembers:") + (g_mode == 1 ? "m" : "f") + "|" +
                                (g_caseSensitive ? "1" : "0") + "|" + (g_allImages ? "*" : g_image) + "|" + g_query);
        }
    }

    {
        if (g_testerRun != 2) { g_taOn = false; g_taQueue.clear(); g_taTraced.clear(); }
        TraceAllStep();
        ImGui::BeginDisabled(g_testerRun != 2);
        if (ImGui::Button(g_taOn ? "Восстановить" : "Трейс всех")) {
            if (g_taOn) {
                g_taOn = false;
                g_taQueue.clear();
                for (const auto& r : g_taTraced) if (g_traceOn.count(r)) TraceStop(r);
                g_taTraced.clear();
            } else {
                ImGui::OpenPopup("##taconfirm");
            }
        }
        ImGui::EndDisabled();
        if (ImGui::BeginPopup("##taconfirm")) {
            ImGui::TextColored(ImVec4(0.8f, 0.8f, 0.f, 1.f), "ВНИМАНИЕ: высокий риск вылета игры");
            if (ImGui::Button("Продолжить?")) {
                g_taOn = true;
                g_taTraced.clear();
                g_taQueue.clear();
                if (g_mode == 0) {
                    RefilterClasses();
                    for (int idx : g_filtered) {
                        const Cls& c = g_classes[idx];
                        g_taQueue.push_back(OpenedTab{'c', c.addr, c.name, c.full});
                    }
                } else {
                    for (const auto& c : g_memberResults) g_taQueue.push_back(OpenedTab{'c', c.addr, c.name, c.full});
                }
                g_taTotal = static_cast<int>(g_taQueue.size());
                ImGui::CloseCurrentPopup();
            }
            ImGui::EndPopup();
        }
        if (!g_taQueue.empty()) {
            ImGui::SameLine();
            ImGui::Text("Обработано %d из %d ...", g_taTotal - static_cast<int>(g_taQueue.size()), g_taTotal);
        }
    }

    ImGui::BeginChild("classes", ImVec2(0, 0), true);
    TouchScroll();
    if (g_mode == 0) {
        RefilterClasses();
        const int total = static_cast<int>(g_filtered.size());
        ImGui::TextDisabled("Найдено: %d", total);
        
        if (total > kMaxClasses) {
            ImGuiListClipper clip;
            clip.Begin(total);
            while (clip.Step())
                for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) ClassRow(g_classes[g_filtered[i]], g_filtered[i]);
        } else {
            for (int i = 0; i < total; ++i) ClassRow(g_classes[g_filtered[i]], g_filtered[i]);
        }
    } else {
        if (g_memberState == 1) ImGui::TextDisabled("Ищу по всем классам...");
        else if (g_memberState == 2) {
            ImGui::TextDisabled("Классов: %d", static_cast<int>(g_memberResults.size()));
            for (int i = 0; i < static_cast<int>(g_memberResults.size()); ++i) ClassRow(g_memberResults[i], 100000 + i);
        } else ImGui::TextDisabled("Введи имя и нажми «Найти»");
    }
    ImGui::EndChild();
}


bool DrawOpenTab(const OpenedTab& t) {
    std::lock_guard<std::mutex> l(g_mutex);
    bool keep = true;
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.25f, 0.86f, 0.93f, 1.f));
    ImGui::TextUnformatted(t.full.c_str());
    ImGui::PopStyleColor();
    auto it = g_details.find(t.addr);
    const bool ready = it != g_details.end() && !it->second.loading;
    
    const float half = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;
    if (t.kind == 'c') {
        char fl[48];
        if (ready) snprintf(fl, sizeof(fl), "Fields (%d)", static_cast<int>(it->second.fields.size() + it->second.props.size()));
        else snprintf(fl, sizeof(fl), "Fields");
        ImGui::BeginDisabled(!ready);
        if (ImGui::Button(fl, ImVec2(half, 0))) OpenTab('f', Cls{t.addr, "", t.name, "", t.full, ""});
        ImGui::EndDisabled();
        ImGui::SameLine();
    }
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.45f, 0.10f, 0.12f, 1.f));
    if (ImGui::Button("Закрыть вкладку", ImVec2(t.kind == 'c' ? half : -FLT_MIN, 0))) keep = false;
    ImGui::PopStyleColor();
    ImGui::BeginChild("tabbody", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
    TouchScroll();
    if (!ready) {
        ImGui::TextDisabled("Загрузка...");
    } else {
        const ClassDetails& d = it->second;
        EnsureTesterClass(t, d);
        if (t.kind == 'c') {
            if (!d.header.empty()) ImGui::TextDisabled("%s", d.header.c_str());
            TesterMethodRows(d);
        } else {
            if (d.fields.empty() && d.props.empty()) {
                ImGui::TextDisabled("Полей нет");
                if (!d.diag.empty()) ImGui::TextWrapped("%s", d.diag.c_str());
            }
            RefreshRow();
            TesterObjectAuto("");
            TesterFieldRows(d);
            if (!d.props.empty()) {
                ImGui::Separator();
                ImGui::TextDisabled("Свойства");
                for (const auto& p : d.props) ImGui::TextUnformatted(p.c_str());
            }
        }
    }
    ImGui::EndChild();
    return keep;
}

void DrawDumpTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    ImGui::TextDisabled("ПОЛНЫЙ ДАМП (dump.cs)");
    ImGui::RadioButton("Download", &g_pathChoice, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Папка приложения", &g_pathChoice, 1);
    ImGui::RadioButton("BlueStacks (папка на ПК)", &g_pathChoice, 3);
    ImGui::RadioButton("Свой путь:", &g_pathChoice, 2);
    if (g_pathChoice == 2) {
        if (ImGui::Button("Выбрать папку...", ImVec2(-FLT_MIN, 0))) g_actions.push_back("pickDumpFolder");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputText("##path", g_customPath, sizeof(g_customPath));
    }
    const std::string path = g_pathChoice == 0 ? kPathDownload
                           : g_pathChoice == 1 ? kPathApp
                           : g_pathChoice == 3 ? kPathBlueStacks
                                               : g_customPath;
    ImGui::TextDisabled("%s", path.c_str());
    if (AccentButton("DUMP ALL", g_indexState == 2)) {
        g_actions.push_back("dumpAll:" + path);
        g_forceTab = 3;
    }

    ImGui::Spacing();
    ImGui::Separator();
    if (g_dump.empty()) { ImGui::TextDisabled("Дамп класса: «C# дамп» в Инспекторе"); return; }
    ImGui::TextUnformatted(g_dumpTitle.c_str());
    if (ImGui::Button("Копировать дамп класса", ImVec2(-FLT_MIN, 0))) g_actions.push_back("copyDump");
    if (g_dumpForLines != g_dump) { g_dumpForLines = g_dump; SplitLines(g_dump, g_dumpLines); }
    TextView("dump", g_dump, g_dumpLines, false);
}

void DrawLogTab() {
    std::lock_guard<std::mutex> l(g_mutex);
    const float third = (ImGui::GetContentRegionAvail().x - 2 * ImGui::GetStyle().ItemSpacing.x) / 3.f;
    if (ImGui::Button("Копировать", ImVec2(third, 0))) g_actions.push_back("copyLog");
    ImGui::SameLine();
    if (ImGui::Button("Очистить", ImVec2(third, 0))) g_actions.push_back("clearLog");
    ImGui::SameLine();
    ImGui::Checkbox("Вниз", &g_logAutoScroll);
    if (g_logChanged) { SplitLines(g_log, g_logLines); g_logChanged = false; }
    TextView("log", g_log, g_logLines, g_logAutoScroll);
}

void DrawSettingsTab() {
    if (ImGui::Checkbox("Скрыть имя игры и пакет в логах", &g_hideGameInLog))
        Push(g_hideGameInLog ? "hideGameLog:1" : "hideGameLog:0");
    ImGui::Spacing();
    
    ImGui::TextDisabled("РАЗМЕР МЕНЮ");
    const float presets[] = { 0.5f, 0.75f, 1.0f, 1.25f, 1.5f };
    const float bw = (ImGui::GetContentRegionAvail().x - 4 * ImGui::GetStyle().ItemSpacing.x) / 5.f;
    for (int i = 0; i < 5; ++i) {
        if (i) ImGui::SameLine();
        char b[16]; snprintf(b, sizeof(b), "%gx", presets[i]);
        const bool cur = std::fabs(g_scale - presets[i]) < 0.01f;
        if (cur) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.00f, 0.55f, 0.62f, 1.f));
        if (ImGui::Button(b, ImVec2(bw, 0)) && !cur) {
            char a[48]; snprintf(a, sizeof(a), "setScale:%.2f", presets[i]);
            Push(a); 
        }
        if (cur) ImGui::PopStyleColor();
    }

    ImGui::Spacing();
    ImGui::Separator();
    {
        bool en = g_agentEnabled;
        if (ImGui::Checkbox("Агент хуков (ставится сам при ЗАПУСК)", &en)) {
            g_agentEnabled = en;
            Push(en ? "setAgent:1" : "setAgent:0");
        }
        if (ImGui::Button("Внедрить агент в идущую игру", ImVec2(-FLT_MIN, 0))) Push("agentInject");
        ImGui::TextDisabled("Для телефона: игру перезапускать не надо. На эмуляторе проще обычный ЗАПУСК.");
        ImGui::TextWrapped("%s", g_testerRun == 2 ? "Агент в игре запущен: Вызов / Патч / Трейс / ESP работают."
                                 : g_agentEnabled ? "Агент включён: ЗАПУСК сам поставит его в игру и запустит её."
                                                  : "Агент выключен: работают только поля и строки.");
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextDisabled("О ПРОГРАММЕ");
    ImGui::TextUnformatted("By Arcuma");
    if (ImGui::Button("t.me/ModsGays", ImVec2(-FLT_MIN, 0))) Push("openLink:https://t.me/ModsGays/");

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextDisabled("ВКЛАДКИ");
    {
        static const char* const kNames[kTabCount - 1] = { "Игра", "Инспектор", "Дамп", "Лог", "Трейсер", "ESP", "Сцена", "Экспорты" };
        bool changed = false;
        std::lock_guard<std::mutex> l(g_mutex);
        for (int t = 0; t < kTabCount - 1; ++t) {
            if (t == 7) continue; 
            ImGui::PushID(t);
            changed |= ImGui::Checkbox((std::string("Включить вкладку ") + kNames[t]).c_str(), &g_tabOn[t]);
            ImGui::PopID();
        }
        if (changed) {
            int mask = 0;
            for (int t = 0; t < kTabCount - 1; ++t) if (g_tabOn[t]) mask |= 1 << t;
            g_actions.push_back("setTabs:" + std::to_string(mask));
        }
    }
}

void DrawMenu() {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->Pos);
    ImGui::SetNextWindowSize(vp->Size);
    ImGui::Begin("GGNative", nullptr,
                 ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                 ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoSavedSettings |
                 ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse |
                 ImGuiWindowFlags_NoBringToFrontOnFocus);

    
    const float bw = ImGui::GetFrameHeight() * 1.3f;
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.25f, 0.86f, 0.93f, 1.f));
    ImGui::TextUnformatted("By Arcuma");
    ImGui::PopStyleColor();
    ImGui::SameLine();
    ImGui::TextDisabled("t.me/ModsGays");
    const float right = ImGui::GetWindowContentRegionMax().x;
    ImGui::SameLine(right - 2 * bw - ImGui::GetStyle().ItemSpacing.x);
    if (ImGui::Button("_", ImVec2(bw, 0))) Push("collapse");
    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.45f, 0.10f, 0.12f, 1.f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.65f, 0.15f, 0.18f, 1.f));
    if (ImGui::Button("X", ImVec2(bw, 0))) Push("quit");
    ImGui::PopStyleColor(2);
    g_headerH = ImGui::GetCursorPosY();
    g_headerButtonsW = 2 * bw + 3 * ImGui::GetStyle().ItemSpacing.x + ImGui::GetStyle().WindowPadding.x;

    int forceTab;
    { std::lock_guard<std::mutex> l(g_mutex); forceTab = g_forceTab; g_forceTab = -1; g_testSeen = false; }
    
    
    if (ImGui::BeginTabBar("tabs", ImGuiTabBarFlags_FittingPolicyScroll | ImGuiTabBarFlags_TabListPopupButton | ImGuiTabBarFlags_Reorderable)) {
        const char* names[] = { "Игра", "Инспектор", "Дамп", "Лог", "Трейсер", "ESP", "Сцена", "Экспорты", "Настройки" };
        for (int t = 0; t < kTabCount; ++t) {
            if (t == 7) continue; 
            bool on;
            { std::lock_guard<std::mutex> l(g_mutex); on = t == kTabCount - 1 || g_tabOn[t]; }
            if (!on) continue;
            ImGuiTabItemFlags f = (forceTab == t) ? ImGuiTabItemFlags_SetSelected : 0;
            if (ImGui::BeginTabItem(names[t], nullptr, f)) {
                switch (t) {
                    case 0: DrawGameTab(); break;
                    case 1: DrawInspectorTab(); break;
                    case 2: DrawDumpTab(); break;
                    case 3: DrawLogTab(); break;
                    case 4: DrawTraceTab(); break;
                    case 5: DrawEspTab(); break;
                    case 6: DrawSceneTab(); break;
                    case 7: DrawApiTab(); break;
                    case 8: DrawSettingsTab(); break;
                }
                ImGui::EndTabItem();
            }
        }
        
        
        std::vector<OpenedTab> tabs;
        std::string select;
        { std::lock_guard<std::mutex> l(g_mutex); tabs = g_openTabs; select.swap(g_selectTab); }
        std::vector<std::string> closed;
        for (const auto& t : tabs) {
            const std::string key = std::string(1, t.kind) + t.addr;
            const std::string label = (t.kind == 'f' ? "Поля: " : "") + t.name + "###" + key;
            ImGuiTabItemFlags f = select == key ? ImGuiTabItemFlags_SetSelected : 0;
            if (ImGui::BeginTabItem(label.c_str(), nullptr, f)) {
                if (!DrawOpenTab(t)) closed.push_back(key);
                ImGui::EndTabItem();
            }
        }
        
        {
            std::string tlabel;
            bool tOn;
            {
                std::lock_guard<std::mutex> l(g_mutex);
                tOn = g_tMode != 0;
                if (tOn) tlabel = g_tTarget.name + " [" + (g_testInst[0] && g_testHas && g_testCls.addr == g_tTarget.addr ? std::string("0x") + g_testInst : std::string("...")) + "]###tester";
            }
            if (tOn) {
                bool keepOpen = true;
                if (ImGui::BeginTabItem(tlabel.c_str(), &keepOpen, select == "t" ? ImGuiTabItemFlags_SetSelected : 0)) {
                    if (!DrawTesterTab()) keepOpen = false;
                    ImGui::EndTabItem();
                }
                if (!keepOpen) {
                    std::lock_guard<std::mutex> l(g_mutex);
                    g_tMode = 0;
                    g_testHookRva.clear();
                    if (g_testAuto) { g_testAuto = false; g_actions.push_back("testAuto:0"); }
                    g_forceTab = 1;
                }
            }
        }
        if (!closed.empty()) {
            std::lock_guard<std::mutex> l(g_mutex);
            g_openTabs.erase(std::remove_if(g_openTabs.begin(), g_openTabs.end(), [&](const OpenedTab& t) {
                return std::find(closed.begin(), closed.end(), std::string(1, t.kind) + t.addr) != closed.end();
            }), g_openTabs.end());
            g_forceTab = 1; 
        }
        ImGui::EndTabBar();
    }
    g_pendingScroll = 0.f; 
    
    {
        const ImVec2 br(vp->Pos.x + vp->Size.x - 3.f, vp->Pos.y + vp->Size.y - 3.f);
        const float s = 18.f * g_density;
        ImGui::GetForegroundDrawList()->AddTriangleFilled(
            ImVec2(br.x - s, br.y), br, ImVec2(br.x, br.y - s), IM_COL32(0, 190, 212, 170));
    }
    if (!g_welcomeShown) {
        ImGui::OpenPopup("Пр");
        g_welcomeShown = true;
    }
    {
        const ImVec2 c(vp->Pos.x + vp->Size.x * 0.5f, vp->Pos.y + vp->Size.y * 0.5f);
        ImGui::SetNextWindowPos(c, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(vp->Size.x * 0.85f, 0.f), ImGuiCond_Always);
    }
    if (ImGui::BeginPopupModal("Пр", nullptr,
            ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoSavedSettings)) {
        ImGui::PushTextWrapPos(0.f);
        ImGui::TextUnformatted(
            "Дампер работает для большинства игр. Проверялось на эмуляторе BlueStacks для него хуки и патчи работают.\n\n"
            "Дампер работает на рут-телефоне/эмуляторе но хуки патчи и остальное не работают на телефоне только дамп.\n\n"
            "Если игру крашит попробуйте в настройках выключить Агента Хуков.\n\n"
            "Если игра большая дамп может идти 3-5 минут просто ждите либо будет ошибка что не сдамплено.\n\n"
            "Баги есть но исправьте их сами через логи.");
        ImGui::PopTextWrapPos();
        ImGui::Spacing();
        if (ImGui::Button("Закрыть", ImVec2(-FLT_MIN, ImGui::GetFrameHeight() * 1.4f)))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    ImGui::End();
    {
        
        std::lock_guard<std::mutex> l(g_mutex);
        if (g_testAuto && !g_testSeen) { g_testAuto = false; g_actions.push_back("testAuto:0"); }
    }
}


ClassDetails ParseDump(const std::string& text) {
    ClassDetails d;
    d.loading = false;
    int section = 0; 
    std::string pendingRva;
    for (const auto& raw : SplitBy(text, '\n')) {
        std::string ln = raw;
        while (!ln.empty() && (ln.front() == '\t' || ln.front() == ' ')) ln.erase(0, 1);
        while (!ln.empty() && (ln.back() == '\r' || ln.back() == ' ')) ln.pop_back();
        if (ln.empty() || ln == "{" || ln == "}" || ln == "{}") continue;
        if (ln.rfind("// Fields", 0) == 0) { section = 1; continue; }
        if (ln.rfind("// Properties", 0) == 0) { section = 2; continue; }
        if (ln.rfind("// Methods", 0) == 0) { section = 3; continue; }
        if (ln.rfind("// RVA:", 0) == 0) { pendingRva = ln.substr(3); continue; }
        if (ln.rfind("[DIAG] metadata fields", 0) == 0) { d.diag = ln.substr(7); continue; }
        if (ln.rfind("// Namespace", 0) == 0 || ln.rfind("[DIAG]", 0) == 0) continue;
        if (section == 0) { if (d.header.empty() && ln.find("TypeDefIndex") != std::string::npos) d.header = ln; continue; }
        if (section == 1) d.fields.push_back(ln);
        else if (section == 2) d.props.push_back(ln);
        else if (section == 3) {
            std::string sig = ln;
            const size_t b = sig.rfind(" { }");
            if (b != std::string::npos) sig.erase(b);
            d.methods.push_back({sig, pendingRva, sig.find(" static ") != std::string::npos || sig.rfind("static ", 0) == 0});
            pendingRva.clear();
        }
    }
    return d;
}

std::string JStr(JNIEnv* env, jstring s) {
    if (!s) return {};
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string r = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return r;
}

std::vector<Cls> ParseClassLines(const std::string& v) {
    std::vector<Cls> out;
    for (const auto& line : SplitBy(v, '\n')) {
        auto p = SplitBy(line, '|');
        if (p.size() < 3 || p[2].empty()) continue;
        Cls c{p[0], p[1], p[2], p.size() > 3 ? p[3] : "", "", p.size() > 4 ? p[4] : ""};
        c.full = c.ns.empty() ? c.name : c.ns + "." + c.name;
        out.push_back(std::move(c));
    }
    return out;
}

} 

#define JFN(ret, name) extern "C" JNIEXPORT ret JNICALL Java_com_ggnative_app_ImGuiBridge_##name

JFN(void, nativeSurfaceCreated)(JNIEnv*, jclass, jfloat density) {
    g_density = density > 0 ? density : 1.f;
    
    if (g_inited) { ImGui_ImplOpenGL3_Shutdown(); g_inited = false; }
    { std::lock_guard<std::mutex> l(g_mutex); for (auto& kv : g_icons) kv.second.tex = 0; }
    g_appliedScale = 0.f; 
    EnsureInit();
}

JFN(void, nativeSurfaceChanged)(JNIEnv*, jclass, jint w, jint h) {
    g_w = w; g_h = h;
    glViewport(0, 0, w, h);
}

JFN(void, nativeRender)(JNIEnv*, jclass) {
    EnsureInit();
    ImGuiIO& io = ImGui::GetIO();
    io.DisplaySize = ImVec2(static_cast<float>(g_w), static_cast<float>(g_h));
    auto now = std::chrono::steady_clock::now();
    float dt = std::chrono::duration<float>(now - g_lastFrame).count();
    g_lastFrame = now;
    io.DeltaTime = dt > 0.f && dt < 1.f ? dt : 1.f / 60.f;

    ImGui_ImplOpenGL3_NewFrame();
    ImGui::NewFrame();
    DrawMenu();
    ImGui::Render();
    glClearColor(0.f, 0.f, 0.f, 0.f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
}


JFN(void, nativeTouch)(JNIEnv*, jclass, jint action, jfloat x, jfloat y) {
    if (ImGui::GetCurrentContext() == nullptr) return;
    ImGuiIO& io = ImGui::GetIO();
    if (action == 0) {
        g_touchDown = true; g_scrolling = false;
        g_downY = y; g_lastY = y;
        io.AddMousePosEvent(x, y);
        io.AddMouseButtonEvent(0, true);
    } else if (action == 1 && g_touchDown) {
        
        
        
        
        auto scrollbarActive = []() {
            ImGuiContext& g = *GImGui;
            if (!g.ActiveId || !g.ActiveIdWindow) return false;
            return g.ActiveId == ImGui::GetWindowScrollbarID(g.ActiveIdWindow, ImGuiAxis_Y) ||
                   g.ActiveId == ImGui::GetWindowScrollbarID(g.ActiveIdWindow, ImGuiAxis_X);
        };
        if (!g_scrolling && std::abs(y - g_downY) > 14.f * g_density && !ImGui::GetIO().WantTextInput &&
            !scrollbarActive()) {
            
            
            g_scrolling = true;
            io.AddMousePosEvent(-FLT_MAX, -FLT_MAX);
            io.AddMouseButtonEvent(0, false);
        }
        io.AddMousePosEvent(x, y);
        if (g_scrolling) g_pendingScroll += y - g_lastY; 
        g_lastY = y;
    } else if (action == 2) {
        if (g_touchDown && !g_scrolling) io.AddMouseButtonEvent(0, false);
        io.AddMousePosEvent(-FLT_MAX, -FLT_MAX); 
        g_touchDown = false; g_scrolling = false;
    }
}

JFN(void, nativeChar)(JNIEnv*, jclass, jint cp) {
    if (ImGui::GetCurrentContext()) ImGui::GetIO().AddInputCharacter(static_cast<unsigned>(cp));
}


JFN(void, nativeKey)(JNIEnv*, jclass, jint key) {
    if (!ImGui::GetCurrentContext()) return;
    ImGuiKey k = key == 0 ? ImGuiKey_Backspace : ImGuiKey_Enter;
    ImGui::GetIO().AddKeyEvent(k, true);
    ImGui::GetIO().AddKeyEvent(k, false);
}

JFN(jboolean, nativeWantsTextInput)(JNIEnv*, jclass) {
    return ImGui::GetCurrentContext() && ImGui::GetIO().WantTextInput;
}

JFN(jfloatArray, nativeHeaderInfo)(JNIEnv* env, jclass) {
    jfloatArray a = env->NewFloatArray(2);
    float v[2] = { g_headerH, g_headerButtonsW };
    env->SetFloatArrayRegion(a, 0, 2, v);
    return a;
}

JFN(jstring, nativePollAction)(JNIEnv* env, jclass) {
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_actions.empty()) return nullptr;
    std::string a = g_actions.front();
    g_actions.pop_front();
    return env->NewStringUTF(a.c_str());
}

JFN(void, nativeSetTesterInstances)(JNIEnv* env, jclass, jstring s) {
    const std::string t = JStr(env, s);
    std::vector<std::string> v;
    for (const auto& line : SplitBy(t, '\n')) if (!line.empty()) v.push_back(line);
    std::lock_guard<std::mutex> l(g_mutex);
    g_testInstances.swap(v);
    g_testFindState = 2;
}

JFN(void, nativeSetTesterMem)(JNIEnv* env, jclass, jstring hex) {
    const std::string h = JStr(env, hex);
    std::vector<uint8_t> bytes;
    auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        const int a = nib(h[i]), b = nib(h[i + 1]);
        if (a < 0 || b < 0) break;
        bytes.push_back(static_cast<uint8_t>(a * 16 + b));
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_testMem.swap(bytes);
}

JFN(void, nativeSetTesterStatus)(JNIEnv* env, jclass, jstring s) {
    const std::string t = JStr(env, s);
    std::lock_guard<std::mutex> l(g_mutex);
    g_testStatus = t;
}

JFN(void, nativeSetTesterRun)(JNIEnv*, jclass, jint state) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_testerRun = state;
}

JFN(void, nativeSetAgentEnabled)(JNIEnv*, jclass, jboolean on) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_agentEnabled = on == JNI_TRUE;
}

JFN(void, nativeSetDataState)(JNIEnv*, jclass, jint state) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_dataState = state;
}

JFN(void, nativeSetDataProgress)(JNIEnv*, jclass, jint percent) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_dataProgress = std::max(0, std::min(100, static_cast<int>(percent)));
}

JFN(void, nativeSetTabs)(JNIEnv*, jclass, jint mask) {
    std::lock_guard<std::mutex> l(g_mutex);
    
    
    int known = 0;
    for (int t = 0; t < 31; ++t) if ((mask >> t) & 1) known = t + 1;
    for (int t = 0; t < kTabCount - 1; ++t) g_tabOn[t] = t < known ? ((mask >> t) & 1) != 0 : true;
}

JFN(void, nativeSetTrace)(JNIEnv* env, jclass, jstring s) {
    std::string v = JStr(env, s);
    std::lock_guard<std::mutex> l(g_mutex);
    for (const auto& line : SplitBy(v, '\n')) {
        auto p = SplitBy(line, ' ');
        if (p.size() < 3 || !g_traceOn.count(p[0])) continue;
        g_traceStat[p[0]] = {atoll(p[1].c_str()), atof(p[2].c_str())};
        
            if (g_traceLimitOn && g_traceLimit > 0 && atoll(p[1].c_str()) >= g_traceLimit && g_traceOn.count(p[0])) TraceStop(p[0]);
    }
}


JFN(void, nativeSetThis)(JNIEnv* env, jclass, jstring s) {
    std::string v = JStr(env, s);
    const size_t sp = v.find(' ');
    if (sp == std::string::npos) return;
    std::lock_guard<std::mutex> l(g_mutex);
    auto& list = g_thisSeen[v.substr(0, sp)];
    const std::string addr = v.substr(sp + 1);
    if (std::find(list.begin(), list.end(), addr) == list.end()) {
        list.push_back(addr);
        if (list.size() > 16) list.erase(list.begin());
    }
}


JFN(void, nativeSetCallResult)(JNIEnv* env, jclass, jstring s) {
    std::string v = JStr(env, s);
    const size_t sp = v.find(' ');
    if (sp == std::string::npos) return;
    std::lock_guard<std::mutex> l(g_mutex);
    auto& list = g_callRes[v.substr(0, sp)];
    list.push_back(v.substr(sp + 1));
    if (list.size() > 5) list.erase(list.begin());
}


JFN(void, nativeSetStr)(JNIEnv* env, jclass, jstring s) {
    const std::string v = JStr(env, s);
    const size_t sp = v.find(' ');
    const uint64_t key = strtoull(v.substr(0, sp).c_str(), nullptr, 16);
    std::lock_guard<std::mutex> l(g_mutex);
    StrInfo& si = g_str[key];
    si.text = sp == std::string::npos ? "" : v.substr(sp + 1);
    si.have = true;
}

JFN(void, nativeSetEspInstances)(JNIEnv* env, jclass, jstring s) {
    const std::string t = JStr(env, s);
    std::vector<std::string> v;
    for (const auto& line : SplitBy(t, '\n')) if (!line.empty()) v.push_back(line);
    std::lock_guard<std::mutex> l(g_mutex);
    g_espInst.swap(v);
    g_espFindState = 2;
}

JFN(void, nativeSetEspSelection)(JNIEnv* env, jclass, jstring s, jboolean all) {
    const std::string t = JStr(env, s);
    std::set<std::string> v;
    for (const auto& line : SplitBy(t, '\n')) if (!line.empty()) v.insert(line);
    std::lock_guard<std::mutex> l(g_mutex);
    g_espSel.swap(v);
    g_espAllMode = all == JNI_TRUE;
}

JFN(void, nativeSetApiFns)(JNIEnv* env, jclass, jstring s, jint state) {
    const std::string t = JStr(env, s);
    std::vector<ApiFn> v;
    for (const auto& line : SplitBy(t, '\n')) {
        
        if (line.empty()) continue;
        const auto p = SplitBy(line, '|');
        if (p.size() < 4) continue;
        ApiFn f;
        f.name = p[0]; f.rva = p[1];
        f.candidates = atoi(p[2].c_str());
        f.callers = atoi(p[3].c_str());
        if (p.size() > 4) f.test = p[4];
        v.push_back(std::move(f));
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_apiFns.swap(v);
    g_apiState = state;
}

JFN(void, nativeSetScene)(JNIEnv* env, jclass, jstring s, jint state) {
    const std::string t = JStr(env, s);
    std::vector<SceneObj> v;
    std::map<std::string, int> idx;
    for (const auto& line : SplitBy(t, '\n')) {
        
        if (line.empty()) continue;
        const auto p = SplitBy(line, '|');
        if (p.size() < 4) continue;
        SceneObj o;
        o.addr = p[0];
        o.parent = p[1];
        o.active = p[2] != "0";
        o.name = p[3];
        if (p.size() > 4 && !p[4].empty()) for (const auto& c : SplitBy(p[4], ',')) if (!c.empty()) o.classes.push_back(c);
        idx[o.addr] = static_cast<int>(v.size());
        v.push_back(std::move(o));
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_scene.swap(v);
    g_sceneIdx.swap(idx);
    g_sceneState = state;
}

JFN(void, nativeSetEspNames)(JNIEnv* env, jclass, jstring s) {
    const std::string t = JStr(env, s);
    std::map<std::string, std::string> m;
    for (const auto& line : SplitBy(t, '\n')) {
        const size_t eq = line.find('=');
        if (eq != std::string::npos && eq > 0) m[line.substr(0, eq)] = line.substr(eq + 1);
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_espNames.swap(m);
}

JFN(void, nativeSetScale)(JNIEnv*, jclass, jfloat scale) {
    g_scale = std::min(2.5f, std::max(0.4f, static_cast<float>(scale)));
}

JFN(void, nativeSetDumpPath)(JNIEnv* env, jclass, jstring path) {
    std::string p = JStr(env, path);
    std::lock_guard<std::mutex> l(g_mutex);
    if (p.empty() || p == kPathDownload) g_pathChoice = 0;
    else if (p == kPathApp) g_pathChoice = 1;
    else if (p == kPathBlueStacks) g_pathChoice = 3;
    else { g_pathChoice = 2; snprintf(g_customPath, sizeof(g_customPath), "%s", p.c_str()); }
}

JFN(void, nativeSetLog)(JNIEnv* env, jclass, jstring s) {
    std::string v = JStr(env, s);
    std::lock_guard<std::mutex> l(g_mutex);
    g_log.swap(v);
    g_logChanged = true;
}

JFN(void, nativeSetHideGameInLog)(JNIEnv*, jclass, jboolean hide) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_hideGameInLog = hide;
}

JFN(void, nativeSetDump)(JNIEnv* env, jclass, jstring title, jstring text) {
    std::string t = JStr(env, title), d = JStr(env, text);
    std::lock_guard<std::mutex> l(g_mutex);
    g_dumpTitle.swap(t);
    g_dump.swap(d);
    g_forceTab = 2;
}

JFN(void, nativeSetClassDetails)(JNIEnv* env, jclass, jstring addr, jstring text) {
    std::string a = JStr(env, addr), t = JStr(env, text);
    ClassDetails d = ParseDump(t);
    std::lock_guard<std::mutex> l(g_mutex);
    g_details[a] = std::move(d);
}


JFN(void, nativeSetGames)(JNIEnv* env, jclass, jstring s) {
    std::string v = JStr(env, s);
    std::vector<Game> games;
    for (const auto& line : SplitBy(v, '\n')) {
        auto p = SplitBy(line, '|');
        if (p.size() < 3) continue;
        games.push_back({p[0], p[1], p[2] == "1"});
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_games.swap(games);
    g_gamesLoading = false;
}


JFN(void, nativeSetGameIcon)(JNIEnv* env, jclass, jstring pkg, jint w, jint h, jintArray argb) {
    std::string p = JStr(env, pkg);
    const jsize n = env->GetArrayLength(argb);
    if (n != w * h || n <= 0) return;
    std::vector<jint> px(n);
    env->GetIntArrayRegion(argb, 0, n, px.data());
    Icon ic;
    ic.w = w; ic.h = h;
    ic.rgba.resize(n);
    for (jsize i = 0; i < n; ++i) {
        const uint32_t c = static_cast<uint32_t>(px[i]);
        const uint32_t a = c >> 24, r = (c >> 16) & 0xFF, g = (c >> 8) & 0xFF, b = c & 0xFF;
        ic.rgba[i] = r | (g << 8) | (b << 16) | (a << 24); 
    }
    std::lock_guard<std::mutex> l(g_mutex);
    g_icons[p] = std::move(ic);
}

JFN(void, nativeSetSelectedGame)(JNIEnv* env, jclass, jstring label, jstring pkg) {
    std::string lb = JStr(env, label), p = JStr(env, pkg);
    std::lock_guard<std::mutex> l(g_mutex);
    g_gameLabel.swap(lb);
    g_gamePkg.swap(p);
}


JFN(void, nativeSetClassIndex)(JNIEnv* env, jclass, jint state, jstring s) {
    std::vector<Cls> cls = ParseClassLines(JStr(env, s));
    std::map<std::string, int> imgs;
    for (const auto& c : cls) if (!c.image.empty()) imgs[c.image]++;
    std::vector<std::string> images;
    for (const auto& kv : imgs) images.push_back(kv.first);
    
    std::stable_partition(images.begin(), images.end(), [](const std::string& s) { return s == "Assembly-CSharp.dll"; });
    std::lock_guard<std::mutex> l(g_mutex);
    g_classes.swap(cls);
    g_images.swap(images);
    g_indexState = state;
    g_lastFilterKey = "\x01";
    g_details.clear();
    g_expanded.clear();
    g_openTabs.clear();
    g_memberResults.clear();
    g_memberState = 0;
}


JFN(void, nativeSetMemberResults)(JNIEnv* env, jclass, jstring s) {
    std::vector<Cls> res = ParseClassLines(JStr(env, s));
    std::lock_guard<std::mutex> l(g_mutex);
    g_memberResults.swap(res);
    g_memberState = 2;
}

JFN(void, nativeSetStatus)(JNIEnv* env, jclass, jboolean busy, jstring status) {
    std::string st = JStr(env, status);
    std::lock_guard<std::mutex> l(g_mutex);
    g_busy = busy;
    g_status.swap(st);
}

JFN(void, nativeShowTab)(JNIEnv*, jclass, jint tab) {
    std::lock_guard<std::mutex> l(g_mutex);
    g_forceTab = tab;
}
