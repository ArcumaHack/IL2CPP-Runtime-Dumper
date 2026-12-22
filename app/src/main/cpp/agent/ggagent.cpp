
















#include <jni.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <atomic>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <cerrno>
#include <csetjmp>
#include <signal.h>


extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    jint version = JNI_VERSION_1_6;
    void* real = dlopen("librealmain.so", RTLD_NOW);
    if (real) {
        auto f = reinterpret_cast<jint (*)(JavaVM*, void*)>(dlsym(real, "JNI_OnLoad"));
        if (f) version = f(vm, reserved);
    }
    return version;
}

#if defined(__aarch64__)

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

extern "C" void GgAgentHandler(uint64_t id, uint64_t* frame);


asm(R"(
.text
.balign 16
.global gg_tramp_begin
.hidden gg_tramp_begin
gg_tramp_begin:
    sub sp, sp, #0xE0
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x29, [sp, #64]
    str x30, [sp, #80]
    stp q0, q1, [sp, #96]
    stp q2, q3, [sp, #128]
    stp q4, q5, [sp, #160]
    stp q6, q7, [sp, #192]
    ldr x0, gg_tramp_id
    mov x1, sp
    ldr x16, gg_tramp_handler
    blr x16
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x29, [sp, #64]
    ldr x30, [sp, #80]
    ldp q0, q1, [sp, #96]
    ldp q2, q3, [sp, #128]
    ldp q4, q5, [sp, #160]
    ldp q6, q7, [sp, #192]
    add sp, sp, #0xE0
.global gg_tramp_slot
.hidden gg_tramp_slot
gg_tramp_slot:
    .rept 48
    nop
    .endr
.balign 8
.global gg_tramp_id
.hidden gg_tramp_id
gg_tramp_id:
    .quad 0
.global gg_tramp_handler
.hidden gg_tramp_handler
gg_tramp_handler:
    .quad 0
.global gg_tramp_end
.hidden gg_tramp_end
gg_tramp_end:
    nop
)");
extern "C" {
extern char gg_tramp_begin[], gg_tramp_slot[], gg_tramp_id[], gg_tramp_handler[], gg_tramp_end[];
}

namespace {

constexpr int kMaxSites = 4096;
constexpr int kSlotInsns = 48;

std::string g_dir;
int g_outFd = -1;
std::mutex g_outMu;
std::mutex g_mu; 
uint64_t g_modBase = 0;
std::string g_modName;

void out(const std::string& s) {
    std::lock_guard<std::mutex> l(g_outMu);
    if (g_outFd < 0) return;
    const std::string line = "GG|" + s + "\n";
    (void)!write(g_outFd, line.data(), line.size());
}

uint64_t NowMs() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::atomic<uint64_t> g_tickSeen{0}; 
std::atomic<uint64_t> g_lastTick{0};
std::atomic<uint64_t> g_tickHits{0}; 
void TickHook();
void RunPendingCalls();
void ApiCallHit(uint64_t fn, uint64_t a0);





std::atomic<uint64_t> g_clockMs{0};
struct Slot {
    std::atomic<uint64_t> addr{0};
    std::atomic<uint64_t> seen{0};
    std::atomic<uint8_t> on{0};
};
constexpr int kSlots = 2048;
Slot g_slots[kSlots];
std::atomic<bool> g_all{false}; 

void CollectHit(uint64_t self) {
    if (self < 0x10000) return;
    const uint64_t now = g_clockMs.load(std::memory_order_relaxed);

    const uint32_t idx = static_cast<uint32_t>((self >> 4) * 2654435761u) & (kSlots - 1);
    for (int p = 0; p < 16; ++p) {
        Slot& sl = g_slots[(idx + p) & (kSlots - 1)];
        uint64_t a = sl.addr.load(std::memory_order_relaxed);
        if (a == 0) {
            uint64_t expect = 0;
            if (sl.addr.compare_exchange_strong(expect, self)) {
                sl.on.store(g_all.load(std::memory_order_relaxed) ? 1 : 0, std::memory_order_relaxed);
                sl.seen.store(now, std::memory_order_relaxed);
                return;
            }
            a = expect;
        }
        if (a == self) { sl.seen.store(now, std::memory_order_relaxed); return; }
    }
}

void ResetCollect() {
    for (int i = 0; i < kSlots; ++i) { g_slots[i].on.store(0); g_slots[i].addr.store(0); }
    g_all.store(false);
}

std::string hex(uint64_t v) {
    char b[24];
    snprintf(b, sizeof(b), "%llx", static_cast<unsigned long long>(v));
    return b;
}



int FindModCb(dl_phdr_info* info, size_t, void* data) {
    auto* r = static_cast<std::pair<const char*, uint64_t*>*>(data);
    if (info->dlpi_name && strstr(info->dlpi_name, r->first)) {
        *r->second = info->dlpi_addr;
        return 1;
    }
    return 0;
}

uint64_t FindModule(const char* name) {
    uint64_t base = 0;
    std::pair<const char*, uint64_t*> a{name, &base};
    dl_iterate_phdr(FindModCb, &a);
    return base;
}



void Il2cppProbe();
void FindApiByCode();
void Cmd_WatchApi();
std::atomic<bool> g_watchWanted{false};   

uint64_t Mod() {
    if (g_modName == "libil2cpp.so") return g_modBase;
    const uint64_t il = FindModule("libil2cpp.so");
    if (il) {
        g_modBase = il;
        g_modName = "libil2cpp.so";
        out("code module: libil2cpp.so 0x" + hex(il));
        
        
        
        
        Il2cppProbe();
        return il;
    }
    if (!g_modBase) {
        const uint64_t un = FindModule("libunity.so");
        if (un) {
            g_modBase = un;
            g_modName = "libunity.so";
            out("code module: libunity.so 0x" + hex(un));
            
            
        }
    }
    return g_modBase;
}

void* Il2cppExport(const char* name) {
    static const char* mods[] = {"libil2cpp.so", "libunity.so"};
    for (const char* m : mods) {
        void* h = dlopen(m, RTLD_NOW | RTLD_NOLOAD);
        if (h) {
            void* p = dlsym(h, name);
            if (p) return p;
        }
    }
    return dlsym(RTLD_DEFAULT, name);
}

void AttachThread() {
    static bool done = false;
    if (done) return;
    done = true;
    auto d = reinterpret_cast<void* (*)()>(Il2cppExport("il2cpp_domain_get"));
    auto t = reinterpret_cast<void* (*)(void*)>(Il2cppExport("il2cpp_thread_attach"));
    if (d && t) t(d());
}

void* NewString(const std::string& text) {
    auto f = reinterpret_cast<void* (*)(const char*)>(Il2cppExport("il2cpp_string_new"));
    if (!f) return nullptr;
    AttachThread();
    return f(text.c_str());
}

std::string ReadManagedString(const void* p) {
    if (!p) return "null";
    const int32_t len = *reinterpret_cast<const int32_t*>(static_cast<const char*>(p) + 0x10);
    if (len < 0 || len > 4096) return hex(reinterpret_cast<uint64_t>(p));
    const uint16_t* c = reinterpret_cast<const uint16_t*>(static_cast<const char*>(p) + 0x14);
    std::string s = "\"";
    for (int i = 0; i < len; ++i) {
        const uint16_t ch = c[i];
        if (ch < 0x80) s += static_cast<char>(ch);
        else if (ch < 0x800) { s += static_cast<char>(0xC0 | (ch >> 6)); s += static_cast<char>(0x80 | (ch & 0x3F)); }
        else { s += static_cast<char>(0xE0 | (ch >> 12)); s += static_cast<char>(0x80 | ((ch >> 6) & 0x3F)); s += static_cast<char>(0x80 | (ch & 0x3F)); }
    }
    return s + "\"";
}



struct Arg {
    uint64_t i = 0;
    double d = 0;
    bool isFp = false;
};

std::vector<std::string> Split(const std::string& s, char sep) {
    std::vector<std::string> r;
    size_t st = 0;
    while (true) {
        const size_t p = s.find(sep, st);
        if (p == std::string::npos) { r.push_back(s.substr(st)); break; }
        r.push_back(s.substr(st, p - st));
        st = p + 1;
    }
    return r;
}

bool Convert(const std::string& type, const std::string& text, Arg& a) {
    a = Arg();
    if (type == "bool") { a.i = (text == "1" || text == "true" || text == "True" || text == "TRUE") ? 1 : 0; return true; }
    if (type == "float") {
        const float f = static_cast<float>(strtod(text.c_str(), nullptr));
        uint32_t bits; memcpy(&bits, &f, 4);
        uint64_t w = bits; memcpy(&a.d, &w, 8);
        a.isFp = true; return true;
    }
    if (type == "double") { a.d = strtod(text.c_str(), nullptr); a.isFp = true; return true; }
    if (type == "int" || type == "int16" || type == "int8") { a.i = static_cast<uint64_t>(static_cast<int64_t>(strtoll(text.c_str(), nullptr, 0))); return true; }
    if (type == "uint" || type == "uint16" || type == "uint8") { a.i = static_cast<uint32_t>(strtoull(text.c_str(), nullptr, 0)); return true; }
    if (type == "int64") { a.i = static_cast<uint64_t>(strtoll(text.c_str(), nullptr, 0)); return true; }
    if (type == "uint64") { a.i = strtoull(text.c_str(), nullptr, 0); return true; }
    if (type == "string") { a.i = reinterpret_cast<uint64_t>(NewString(text)); return a.i != 0; }
    a.i = strtoull(text.c_str(), nullptr, 0);
    return true;
}

typedef uint64_t (*FnI)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                        double, double, double, double, double, double, double, double);
typedef double (*FnD)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      double, double, double, double, double, double, double, double);



bool CallGeneric(uint64_t fn, bool isStatic, uint64_t self, const std::vector<std::string>& types, const std::vector<Arg>& args,
                 const std::string& ret, uint64_t& ri, double& rd) {
    uint64_t x[8] = {0};
    double d[8] = {0};
    int nx = 0, nd = 0;
    if (!isStatic) x[nx++] = self;
    for (size_t k = 0; k < args.size(); ++k) {
        if (args[k].isFp) { if (nd >= 8) return false; d[nd++] = args[k].d; }
        else { if (nx >= 8) return false; x[nx++] = args[k].i; }
    }
    if (nx >= 8) return false;
    x[nx++] = 0; 
    (void)types;
    if (ret == "float" || ret == "double") {
        rd = reinterpret_cast<FnD>(fn)(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
    } else {
        ri = reinterpret_cast<FnI>(fn)(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
    }
    return true;
}

std::string FormatResult(const std::string& ret, uint64_t ri, double rd) {
    char b[64];
    if (ret == "void") return "OK";
    if (ret == "bool") return (ri & 0xFF) ? "True" : "False";
    if (ret == "string") return ReadManagedString(reinterpret_cast<const void*>(ri));
    if (ret == "pointer") return "0x" + hex(ri);
    if (ret == "int") { snprintf(b, sizeof(b), "%d", static_cast<int32_t>(ri)); return b; }
    if (ret == "uint") { snprintf(b, sizeof(b), "%u", static_cast<uint32_t>(ri)); return b; }
    if (ret == "int16") { snprintf(b, sizeof(b), "%d", static_cast<int16_t>(ri)); return b; }
    if (ret == "uint16") { snprintf(b, sizeof(b), "%u", static_cast<uint16_t>(ri)); return b; }
    if (ret == "int8") { snprintf(b, sizeof(b), "%d", static_cast<int8_t>(ri)); return b; }
    if (ret == "uint8") { snprintf(b, sizeof(b), "%u", static_cast<uint8_t>(ri)); return b; }
    if (ret == "int64") { snprintf(b, sizeof(b), "%lld", static_cast<long long>(ri)); return b; }
    if (ret == "uint64") { snprintf(b, sizeof(b), "%llu", static_cast<unsigned long long>(ri)); return b; }
    if (ret == "float") {
        uint64_t w; memcpy(&w, &rd, 8);
        const uint32_t bits = static_cast<uint32_t>(w);
        float f; memcpy(&f, &bits, 4);
        snprintf(b, sizeof(b), "%g", static_cast<double>(f));
        return b;
    }
    if (ret == "double") { snprintf(b, sizeof(b), "%g", rd); return b; }
    return "0x" + hex(ri);
}



struct Emit {
    uint32_t* p;
    uint32_t* end;
    bool over = false;
    int scratch = 16; 
    void put(uint32_t v) { if (p < end) *p++ = v; else over = true; }
    
    void movImm(int rd, uint64_t v, bool w = false) {
        const uint32_t base0 = w ? 0x52800000u : 0xD2800000u, base1 = w ? 0x72800000u : 0xF2800000u;
        put(base0 | ((v & 0xFFFF) << 5) | rd);
        for (int h = 1; h < (w ? 2 : 4); ++h) {
            const uint32_t part = (v >> (16 * h)) & 0xFFFF;
            if (part) put(base1 | (h << 21) | (part << 5) | rd);
        }
    }
    void brX16() { put(0xD61F0000u | (static_cast<uint32_t>(scratch) << 5)); }
    void jumpAbs(uint64_t target) { movImm(scratch, target); brX16(); }
};

int MovCount(uint64_t v) {
    int n = 1;
    for (int h = 1; h < 4; ++h) if ((v >> (16 * h)) & 0xFFFF) ++n;
    return n;
}

int64_t SignExt(uint64_t v, int bits) {
    const uint64_t m = 1ull << (bits - 1);
    return static_cast<int64_t>((v ^ m) - m);
}


int PickScratch(const uint32_t* w, int n) {
    bool u16 = false, u17 = false;
    for (int i = 0; i < n; ++i) {
        const uint32_t f[4] = {w[i] & 31, (w[i] >> 5) & 31, (w[i] >> 10) & 31, (w[i] >> 16) & 31};
        for (uint32_t r : f) { if (r == 16) u16 = true; if (r == 17) u17 = true; }
    }
    return !u16 ? 16 : !u17 ? 17 : 15;
}


bool Relocate(uint32_t insn, uint64_t pc, Emit& e, std::string& why) {
    e.scratch = PickScratch(&insn, 1);
    if ((insn & 0x9F000000u) == 0x90000000u) { 
        const uint64_t immlo = (insn >> 29) & 3, immhi = (insn >> 5) & 0x7FFFF;
        const int64_t imm = SignExt((immhi << 2) | immlo, 21);
        e.movImm(insn & 31, (pc & ~0xFFFull) + (static_cast<uint64_t>(imm) << 12));
    } else if ((insn & 0x9F000000u) == 0x10000000u) { 
        const uint64_t immlo = (insn >> 29) & 3, immhi = (insn >> 5) & 0x7FFFF;
        const int64_t imm = SignExt((immhi << 2) | immlo, 21);
        e.movImm(insn & 31, pc + static_cast<uint64_t>(imm));
    } else if ((insn & 0x3B000000u) == 0x18000000u) { 
        if (insn & 0x04000000u) { why = "ldr SIMD literal at method start"; return false; }
        const int64_t imm = SignExt((insn >> 5) & 0x7FFFF, 19) * 4;
        const int rt = insn & 31, opc = insn >> 30;
        e.movImm(e.scratch, pc + static_cast<uint64_t>(imm));
        if (opc == 0) e.put(0xB9400000u | (e.scratch << 5) | rt);
        else if (opc == 1) e.put(0xF9400000u | (e.scratch << 5) | rt);
        else if (opc == 2) e.put(0xB9800000u | (e.scratch << 5) | rt);
        else e.put(0xD503201Fu);
    } else if ((insn & 0x7C000000u) == 0x14000000u) { 
        const int64_t imm = SignExt(insn & 0x3FFFFFF, 26) * 4;
        if (insn & 0x80000000u) e.movImm(30, pc + 4);
        e.jumpAbs(pc + static_cast<uint64_t>(imm));
        return !e.over;
    } else if ((insn & 0xFF000010u) == 0x54000000u || (insn & 0x7E000000u) == 0x34000000u || (insn & 0x7E000000u) == 0x36000000u) {
        
        const bool tb = (insn & 0x7E000000u) == 0x36000000u;
        const int64_t imm = tb ? SignExt((insn >> 5) & 0x3FFF, 14) * 4 : SignExt((insn >> 5) & 0x7FFFF, 19) * 4;
        const uint64_t target = pc + static_cast<uint64_t>(imm);
        const int k1 = MovCount(pc + 4);
        const uint32_t skip = static_cast<uint32_t>(k1 + 2); 
        uint32_t n = insn;
        if (tb) n = (n & ~(0x3FFFu << 5)) | (skip << 5);
        else n = (n & ~(0x7FFFFu << 5)) | (skip << 5);
        e.put(n);
        e.jumpAbs(pc + 4);
        e.jumpAbs(target);
        return !e.over;
    } else {
        e.put(insn);
    }
    e.jumpAbs(pc + 4);
    return !e.over;
}



bool WindowSafe(const uint32_t* w, std::string& why) {
    for (int i = 0; i < 3; ++i) {
        const uint32_t x = w[i];
        if ((x & 0xFFFFFC1Fu) == 0xD65F0000u || (x & 0xFFFFFC1Fu) == 0xD61F0000u || (x & 0xFC000000u) == 0x14000000u) {
            why = "the method is shorter than 16 bytes and no stub is in reach of one branch";
            return false;
        }
    }
    return true;
}


bool RelocateWindow(const uint32_t* in, uint64_t pc, Emit& e, std::string& why) {
    e.scratch = PickScratch(in, 4);
    for (int i = 0; i < 4; ++i) {
        const uint32_t insn = in[i];
        const uint64_t ipc = pc + 4 * i;
        if ((insn & 0x9F000000u) == 0x90000000u) { 
            const uint64_t immlo = (insn >> 29) & 3, immhi = (insn >> 5) & 0x7FFFF;
            const int64_t imm = SignExt((immhi << 2) | immlo, 21);
            e.movImm(insn & 31, (ipc & ~0xFFFull) + (static_cast<uint64_t>(imm) << 12));
        } else if ((insn & 0x9F000000u) == 0x10000000u) { 
            const uint64_t immlo = (insn >> 29) & 3, immhi = (insn >> 5) & 0x7FFFF;
            const int64_t imm = SignExt((immhi << 2) | immlo, 21);
            e.movImm(insn & 31, ipc + static_cast<uint64_t>(imm));
        } else if ((insn & 0x3B000000u) == 0x18000000u) { 
            if (insn & 0x04000000u) { why = "ldr SIMD literal at method start"; return false; }
            const int64_t imm = SignExt((insn >> 5) & 0x7FFFF, 19) * 4;
            const int rt = insn & 31, opc = insn >> 30;
            e.movImm(e.scratch, ipc + static_cast<uint64_t>(imm));
            if (opc == 0) e.put(0xB9400000u | (e.scratch << 5) | rt);
            else if (opc == 1) e.put(0xF9400000u | (e.scratch << 5) | rt);
            else if (opc == 2) e.put(0xB9800000u | (e.scratch << 5) | rt);
            else e.put(0xD503201Fu);
        } else if ((insn & 0xFC000000u) == 0x94000000u) { 
            why = "a call (bl) in the first 16 bytes of the method";
            return false;
        } else if ((insn & 0xFC000000u) == 0x14000000u) { 
            e.jumpAbs(ipc + static_cast<uint64_t>(SignExt(insn & 0x3FFFFFF, 26) * 4));
            return !e.over;
        } else if ((insn & 0xFF000010u) == 0x54000000u || (insn & 0x7E000000u) == 0x34000000u || (insn & 0x7E000000u) == 0x36000000u) {
            
            const bool tb = (insn & 0x7E000000u) == 0x36000000u;
            const int64_t imm = tb ? SignExt((insn >> 5) & 0x3FFF, 14) * 4 : SignExt((insn >> 5) & 0x7FFFF, 19) * 4;
            const uint64_t target = ipc + static_cast<uint64_t>(imm);
            const uint32_t takenLen = static_cast<uint32_t>(MovCount(target) + 1);
            uint32_t n = insn;
            if (tb) n = (n & ~(0x3FFFu << 5)) | (2u << 5);
            else n = (n & ~(0x7FFFFu << 5)) | (2u << 5);
            e.put(n);                               
            e.put(0x14000000u | (takenLen + 1));    
            e.jumpAbs(target);                      
        } else if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u || (insn & 0xFFFFFC1Fu) == 0xD61F0000u) {
            why = "return / br in the first 16 bytes of the method";
            return false;
        } else {
            e.put(insn);
        }
    }
    e.jumpAbs(pc + 16);
    return !e.over;
}



struct Pool { uint8_t* base; size_t used; size_t size; };
std::vector<Pool> g_pools;

bool Near(uint64_t a, uint64_t b) {
    const int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
    return d > -(100ll << 20) && d < (100ll << 20);
}

uint8_t* AllocStub(uint64_t near, size_t bytes) {
    bytes = (bytes + 15) & ~static_cast<size_t>(15);
    for (auto& p : g_pools) {
        if (p.used + bytes <= p.size && Near(reinterpret_cast<uint64_t>(p.base), near)) {
            uint8_t* r = p.base + p.used;
            p.used += bytes;
            return r;
        }
    }
    const size_t sz = 65536;
    for (int i = 1; i < 800; ++i) {
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            const int64_t hint = static_cast<int64_t>(near & ~0xFFFFull) + sgn * static_cast<int64_t>(i) * 0x40000;
            if (hint <= 0x10000) continue;
            void* m = mmap(reinterpret_cast<void*>(hint), sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (m == MAP_FAILED) continue;
            if (!Near(reinterpret_cast<uint64_t>(m), near)) { munmap(m, sz); continue; }
            g_pools.push_back({static_cast<uint8_t*>(m), bytes, sz});
            return static_cast<uint8_t*>(m);
        }
    }
    return nullptr;
}


uint8_t* AllocFar(size_t bytes) {
    static Pool far{nullptr, 0, 0};
    bytes = (bytes + 15) & ~static_cast<size_t>(15);
    if (bytes > 262144) return nullptr;
    if (!far.base || far.used + bytes > far.size) {
        const size_t sz = 262144;
        void* m = mmap(nullptr, sz, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return nullptr;
        far = {static_cast<uint8_t*>(m), 0, sz};
    }
    uint8_t* r = far.base + far.used;
    far.used += bytes;
    return r;
}


uint8_t* AllocAny(uint64_t addr, size_t bytes, bool& far) {
    far = false;
    uint8_t* st = AllocStub(addr, bytes);
    if (st) return st;
    far = true;
    return AllocFar(bytes);
}



thread_local sigjmp_buf* tl_jmp = nullptr;
struct sigaction g_oldSegv, g_oldBus;
bool g_guardInstalled = false;

void GuardHandler(int sig, siginfo_t* info, void* ctx) {
    if (tl_jmp) siglongjmp(*tl_jmp, 1);
    const struct sigaction& old = sig == SIGSEGV ? g_oldSegv : g_oldBus;
    if ((old.sa_flags & SA_SIGINFO) && old.sa_sigaction) { old.sa_sigaction(sig, info, ctx); return; }
    if (old.sa_handler && old.sa_handler != SIG_DFL && old.sa_handler != SIG_IGN) { old.sa_handler(sig); return; }
    signal(sig, SIG_DFL); 
}

void InstallGuard() {
    if (g_guardInstalled) return;
    g_guardInstalled = true;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = GuardHandler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_oldSegv);
    sigaction(SIGBUS, &sa, &g_oldBus);
}

template <class F>
bool Guarded(F&& f) {
    sigjmp_buf jb;
    if (sigsetjmp(jb, 0) == 0) { 
        tl_jmp = &jb;
        try {
            f();
        } catch (...) {
            tl_jmp = nullptr;
            return false;
        }
        tl_jmp = nullptr;
        return true;
    }
    tl_jmp = nullptr;
    return false;
}



struct CallHook {
    uint64_t dst;
    bool isStatic;
    std::string ret;
    std::vector<std::string> types;
    std::vector<Arg> args;
};


struct FieldSet {
    int offset = 0;
    int size = 4;
    uint8_t bytes[8] = {0};
};

struct Site {
    uint64_t addr = 0;
    std::string rva;
    uint32_t orig = 0;
    uint32_t origWin[4] = {0, 0, 0, 0}; 
    int id = 0;
    uint8_t* hookStub = nullptr;
    uint8_t* patchStub = nullptr;
    bool hookFar = false, patchFar = false; 
    bool wroteFar = false;                  
    std::atomic<int> flags{0}; 
    std::atomic<uint64_t> n{0};
    uint64_t sentN = ~0ull;
    std::set<uint64_t> seen;
    std::vector<CallHook> calls;
    std::vector<FieldSet> fields;
};

Site* g_byId[kMaxSites];
int g_nSites = 0;
std::map<std::string, Site*> g_sites;
thread_local bool tl_busy = false;

Site* GetSite(const std::string& rva, std::string& err) {
    auto it = g_sites.find(rva);
    if (it != g_sites.end()) return it->second;
    if (!Mod()) { err = "game module not found"; return nullptr; }
    if (g_nSites >= kMaxSites) { err = "too many methods"; return nullptr; }
    const uint64_t off = strtoull(rva.c_str(), nullptr, 16);
    if (off == 0 || off > (1ull << 32)) { err = "bad method offset"; return nullptr; }
    Site* s = new Site();
    s->rva = rva;
    s->addr = Mod() + off;
    
    InstallGuard();
    if (!Guarded([&] { memcpy(s->origWin, reinterpret_cast<void*>(s->addr), 16); })) {
        delete s;
        err = "the method address is not readable (0x" + rva + ")";
        return nullptr;
    }
    s->orig = s->origWin[0];
    s->id = g_nSites;
    g_byId[g_nSites++] = s;
    g_sites[rva] = s;
    return s;
}

bool BuildHookStub(Site* s, std::string& err) {
    const size_t size = static_cast<size_t>(gg_tramp_end - gg_tramp_begin);
    bool far = false;
    uint8_t* st = AllocAny(s->addr, size, far);
    if (!st) { err = "no executable memory for the hook"; return false; }
    memcpy(st, gg_tramp_begin, size);
    *reinterpret_cast<uint64_t*>(st + (gg_tramp_id - gg_tramp_begin)) = static_cast<uint64_t>(s->id);
    *reinterpret_cast<uint64_t*>(st + (gg_tramp_handler - gg_tramp_begin)) = reinterpret_cast<uint64_t>(&GgAgentHandler);
    uint32_t* slot = reinterpret_cast<uint32_t*>(st + (gg_tramp_slot - gg_tramp_begin));
    Emit e{slot, slot + kSlotInsns};
    std::string why;
    
    if (far) {
        if (!WindowSafe(s->origWin, why) || !RelocateWindow(s->origWin, s->addr, e, why)) {
            err = why.empty() ? "cannot relocate the first instructions" : why;
            return false;
        }
    } else if (!Relocate(s->orig, s->addr, e, why)) {
        err = why.empty() ? "cannot relocate the first instruction" : why;
        return false;
    }
    __builtin___clear_cache(reinterpret_cast<char*>(st), reinterpret_cast<char*>(st) + size);
    s->hookFar = far;
    s->hookStub = st;
    return true;
}

bool BranchTo(uint64_t from, uint8_t* stub, uint32_t& insn) {
    const int64_t d = reinterpret_cast<int64_t>(stub) - static_cast<int64_t>(from);
    if (d <= -(1ll << 27) || d >= (1ll << 27)) return false;
    insn = 0x14000000u | static_cast<uint32_t>((d >> 2) & 0x3FFFFFF);
    return true;
}


bool WriteWords(uint64_t addr, const uint32_t* w, int n, bool install) {
    const long ps = sysconf(_SC_PAGESIZE);
    const uintptr_t p0 = addr & ~(static_cast<uintptr_t>(ps) - 1);
    const uintptr_t p1 = (addr + 4 * n - 1) & ~(static_cast<uintptr_t>(ps) - 1);
    const size_t len = p1 - p0 + ps;
    if (mprotect(reinterpret_cast<void*>(p0), len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return false;
    auto* dst = reinterpret_cast<std::atomic<uint32_t>*>(addr);

    
    
    
    
    
    if (install) {
        for (int i = 1; i < n; ++i) dst[i].store(w[i], std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        __builtin___clear_cache(reinterpret_cast<char*>(addr + 4), reinterpret_cast<char*>(addr) + 4 * n);
        dst[0].store(w[0], std::memory_order_release);
        __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr) + 4);
    } else {
        
        
        dst[0].store(w[0], std::memory_order_release);
        __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr) + 4);
        for (int i = 1; i < n; ++i) dst[i].store(w[i], std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr) + 4 * n);
    }
    mprotect(reinterpret_cast<void*>(p0), len, PROT_READ | PROT_EXEC);
    return true;
}



bool ApplySite(Site* s, std::string& err) {
    uint32_t w[4] = {s->origWin[0], s->origWin[1], s->origWin[2], s->origWin[3]};
    uint8_t* stub = nullptr;
    bool far = false;
    if (s->patchStub) {
        stub = s->patchStub;
        far = s->patchFar;
    } else if (s->flags.load() != 0) {
        if (!s->hookStub && !BuildHookStub(s, err)) {
            s->flags.store(0); 
            return false;
        }
        stub = s->hookStub;
        far = s->hookFar;
    }
    int n = s->wroteFar ? 4 : 1;
    bool nowFar = false;
    if (stub && !far) {
        if (!BranchTo(s->addr, stub, w[0])) { err = "stub out of range"; return false; }
    } else if (stub) {
        const uint64_t a = reinterpret_cast<uint64_t>(stub);
        w[0] = 0x58000050u; w[1] = 0xD61F0200u; w[2] = static_cast<uint32_t>(a); w[3] = static_cast<uint32_t>(a >> 32);
        n = 4;
        nowFar = true;
    }
    if (!WriteWords(s->addr, w, n, stub != nullptr)) { err = "cannot write the method (mprotect failed)"; return false; }
    s->wroteFar = nowFar;
    return true;
}



}  

extern "C" void GgAgentHandler(uint64_t id, uint64_t* frame) {
    if (id >= static_cast<uint64_t>(kMaxSites)) return;
    Site* s = g_byId[id];
    if (!s) return;
    const int f = s->flags.load(std::memory_order_relaxed);
    if ((f & 1) && !tl_busy) s->n.fetch_add(1, std::memory_order_relaxed); 
    if (f & 64) ApiCallHit(s->addr, frame[0]); 
    if (f & 32) { 
        std::lock_guard<std::mutex> l(g_mu);
        for (const FieldSet& fs : s->fields)
            memcpy(reinterpret_cast<void*>(frame[0] + fs.offset), fs.bytes, fs.size);
    }
    if (f & 16) CollectHit(frame[0]);
    if (f & 24) TickHook();
    if (!(f & 6)) return;
    std::vector<CallHook> calls;
    bool report = false;
    const uint64_t self = frame[0];
    {
        std::lock_guard<std::mutex> l(g_mu);
        if ((f & 2) && s->seen.size() < 64 && s->seen.insert(self).second) report = true;
        if (f & 4) calls = s->calls;
    }
    if (report) out("THIS " + s->rva + " " + hex(self));
    if (calls.empty() || tl_busy) return;
    tl_busy = true;
    try {
        for (const CallHook& c : calls) {
            uint64_t ri = 0;
            double rd = 0;
            if (!CallGeneric(c.dst, c.isStatic, self, c.types, c.args, c.ret, ri, rd))
                out("ERR call " + hex(c.dst) + " from " + s->rva + ": too many arguments");
        }
    } catch (...) {
        
    }
    tl_busy = false;
}

namespace {



void Cmd_PatchOn(const std::vector<std::string>& p, const std::string& valueText) {
    std::string err;
    Site* s = GetSite(p[1], err);
    if (!s) { out("ERR patch: " + err); return; }
    const std::string ret = p[2];
    uint8_t* st = s->patchStub;
    bool far = s->patchFar;
    if (!st) st = AllocAny(s->addr, 64, far);
    if (!st) { out("ERR patch: no executable memory"); return; }
    if (far) {
        std::string why;
        if (!WindowSafe(s->origWin, why)) { out("ERR patch: " + why); return; }
    }
    uint32_t* code = reinterpret_cast<uint32_t*>(st);
    Emit e{code, code + 16};
    const uint32_t kRet = 0xD65F03C0u;
    if (ret == "void") {
        e.put(kRet);
    } else if (ret == "float" || ret == "double") {
        
        if (ret == "float") {
            const float f = static_cast<float>(strtod(valueText.c_str(), nullptr));
            uint32_t bits; memcpy(&bits, &f, 4);
            e.put(0x1C000040u); e.put(kRet); e.put(bits); e.put(0);
        } else {
            const double dv = strtod(valueText.c_str(), nullptr);
            uint64_t bits; memcpy(&bits, &dv, 8);
            e.put(0x5C000040u); e.put(kRet); e.put(static_cast<uint32_t>(bits)); e.put(static_cast<uint32_t>(bits >> 32));
        }
    } else {
        Arg a;
        if (!Convert(ret, valueText, a)) { out("ERR patch: bad value"); return; }
        const bool w = (ret == "bool" || ret == "int" || ret == "uint" || ret == "int16" || ret == "uint16" || ret == "int8" || ret == "uint8");
        e.movImm(0, w ? (a.i & 0xFFFFFFFFull) : a.i, w);
        e.put(kRet);
    }
    __builtin___clear_cache(reinterpret_cast<char*>(st), reinterpret_cast<char*>(st) + 64);
    s->patchStub = st;
    s->patchFar = far;
    if (!ApplySite(s, err)) { out("ERR patch: " + err); return; }
}

void Cmd_Unpatch(const std::string& rva) {
    auto it = g_sites.find(rva);
    if (it == g_sites.end() || !it->second->patchStub) return;
    Site* s = it->second;
    s->patchStub = nullptr; 
    std::string err;
    if (!ApplySite(s, err)) out("ERR unpatch: " + err);
}

void SetFlag(Site* s, int bit, bool on) {
    int f = s->flags.load();
    f = on ? (f | bit) : (f & ~bit);
    s->flags.store(f);
}

void Cmd_Trace(const std::string& rva, bool on) {
    std::string err;
    Site* s = GetSite(rva, err);
    if (!s) { if (on) out("ERR trace: " + err); return; }
    SetFlag(s, 1, on);
    s->n = 0;
    s->sentN = 0;
    if (!ApplySite(s, err)) { SetFlag(s, 1, false); out("ERR trace " + rva + ": " + err); return; }
}

void Cmd_HookThis(const std::string& rva) {
    std::string err;
    Site* s = GetSite(rva, err);
    if (!s) { out("ERR hook: " + err); return; }
    if (s->flags.load() & 2) {
        std::vector<uint64_t> seen;
        { std::lock_guard<std::mutex> l(g_mu); seen.assign(s->seen.begin(), s->seen.end()); }
        for (uint64_t a : seen) out("THIS " + rva + " " + hex(a));
        return;
    }
    SetFlag(s, 2, true);
    if (!ApplySite(s, err)) { SetFlag(s, 2, false); out("ERR hook " + rva + ": " + err); return; }
}

void Cmd_HookCall(const std::vector<std::string>& p, const std::string& valuesText) {
    
    if (p.size() < 6) { out("ERR hook: bad command"); return; }
    std::string err;
    Site* s = GetSite(p[1], err);
    if (!s) { out("ERR hook: " + err); return; }
    CallHook c;
    c.dst = Mod() + strtoull(p[2].c_str(), nullptr, 16);
    c.isStatic = p[3] == "1";
    c.ret = p[4];
    if (p[5] != "-") c.types = Split(p[5], ',');
    std::vector<std::string> values;
    if (valuesText != "-") values = Split(valuesText, ';');
    if (values.size() != c.types.size()) {
        out("ERR hook: " + std::to_string(c.types.size()) + " argument type(s), " + std::to_string(values.size()) + " value(s)");
        return;
    }
    for (size_t i = 0; i < values.size(); ++i) {
        Arg a;
        if (!Convert(c.types[i], values[i], a)) { out("ERR hook: bad value for argument " + std::to_string(i)); return; }
        c.args.push_back(a);
    }
    {
        std::lock_guard<std::mutex> l(g_mu);
        s->calls.push_back(c);
    }
    SetFlag(s, 4, true);
    if (!ApplySite(s, err)) { out("ERR hook " + p[1] + ": " + err); return; }
}

void Cmd_Unhook(const std::string& rva, bool alsoThis) {
    auto it = g_sites.find(rva);
    if (it == g_sites.end()) return;
    Site* s = it->second;
    {
        std::lock_guard<std::mutex> l(g_mu);
        s->calls.clear();
        if (alsoThis) s->seen.clear();
    }
    SetFlag(s, 4, false);
    if (alsoThis) SetFlag(s, 2, false);
    std::string err;
    ApplySite(s, err);
}

struct PendingCall { std::vector<std::string> p; std::string values; };
std::vector<PendingCall> g_pendingCalls;
std::mutex g_pendMu;

void DoCall(const std::vector<std::string>& p, const std::string& valuesText) {
    
    if (p.size() < 7) return;
    const std::string& key = p[1];
    if (!Mod()) { out("CALLRES " + key + " ошибка: нет модуля игры"); return; }
    const std::vector<std::string> types = p[5] == "-" ? std::vector<std::string>() : Split(p[5], ',');
    const std::vector<std::string> values = valuesText == "-" ? std::vector<std::string>() : Split(valuesText, ';');
    if (values.size() != types.size()) {
        out("CALLRES " + key + " ошибка: " + std::to_string(types.size()) + " тип(ов), " + std::to_string(values.size()) + " значений");
        return;
    }
    AttachThread();
    std::vector<Arg> args;
    for (size_t i = 0; i < values.size(); ++i) {
        Arg a;
        if (!Convert(types[i], values[i], a)) { out("CALLRES " + key + " ошибка: плохое значение аргумента " + std::to_string(i)); return; }
        args.push_back(a);
    }
    const bool isStatic = p[3] == "1";
    const uint64_t self = p[6] == "-" ? 0 : strtoull(p[6].c_str(), nullptr, 16);
    uint64_t ri = 0;
    double rd = 0;
    if (!CallGeneric(Mod() + strtoull(p[2].c_str(), nullptr, 16), isStatic, self, types, args, p[4], ri, rd)) {
        out("CALLRES " + key + " ошибка: слишком много аргументов");
        return;
    }
    out("CALLRES " + key + " " + FormatResult(p[4], ri, rd));
}



struct V3 { float x, y, z; };
typedef void* (*FMain)(void*);
typedef V3 (*FW2s)(void*, V3, void*);
typedef void* (*FTr)(void*, void*);
typedef V3 (*FPos)(void*, void*);
typedef int (*FPix)(void*, void*);

typedef void* (*FName)(void*, void*);

struct EspObj { uint64_t addr; bool on; };

struct Esp {
    bool on = false;
    FMain main = nullptr; FW2s w2s = nullptr; FTr tr = nullptr; FPos pos = nullptr; FPix pw = nullptr; FPix ph = nullptr;
    FName name = nullptr;
    uint64_t klass = 0;
    std::vector<EspObj> objs;
    uint64_t lastNames = 0;
    bool namesNow = false;
    Site* tickSite = nullptr;
    uint64_t startedMs = 0;
    bool warned = false;
    bool hookMode = false;           
    bool finderMode = false;         
    void* (*getType)(uint64_t, void*) = nullptr;               
    void* (*find)(void*, uint64_t, uint64_t, uint64_t) = nullptr; 
    int findArgs = 1;                                             
    uint64_t klassAddr = 0, lastFind = 0;
    bool finderBad = false, finderSaid = false;
    int finderFails = 0;
    std::vector<std::string> tickList; 
    size_t tickIdx = 0;
    std::string tickKey;
    uint64_t tickSince = 0, tickHits0 = 0;
    bool tickChecked = false;
    std::vector<Site*> hookSites;
    uint64_t lastState = 0;
    std::string lastStateLine;
} g_esp;
std::mutex g_espMu; 

void Cmd_EspOff() {
    g_esp.on = false; 
    std::lock_guard<std::mutex> l(g_espMu);
    for (Site* h : g_esp.hookSites) {
        SetFlag(h, 16, false);
        std::string err;
        ApplySite(h, err);
    }
    g_esp.hookSites.clear();
    g_esp.hookMode = false;
    g_esp.finderMode = false;
    g_esp.tickKey.clear();
    g_esp.tickList.clear();
    if (g_esp.tickSite) {
        SetFlag(g_esp.tickSite, 8, false);
        std::string err;
        ApplySite(g_esp.tickSite, err);
        g_esp.tickSite = nullptr;
    }
}






bool InstallTickLocked() {
    while (g_esp.tickIdx < g_esp.tickList.size()) {
        std::string err;
        Site* ts = GetSite(g_esp.tickList[g_esp.tickIdx], err);
        if (ts) {
            SetFlag(ts, 8, true);
            if (ApplySite(ts, err)) {
                g_esp.tickSite = ts;
                g_esp.tickSince = NowMs();
                g_esp.tickHits0 = g_tickHits.load();
                g_esp.tickChecked = false;
                return true;
            }
            SetFlag(ts, 8, false);
        }
        ++g_esp.tickIdx;
    }
    return false;
}

void RotateTickLocked(const std::string& why) {
    out("esp: frame method " + (g_esp.tickIdx < g_esp.tickList.size() ? g_esp.tickList[g_esp.tickIdx] : std::string("?")) + " " + why);
    if (g_esp.tickSite) {
        SetFlag(g_esp.tickSite, 8, false);
        std::string e2;
        ApplySite(g_esp.tickSite, e2);
        g_esp.tickSite = nullptr;
    }
    ++g_esp.tickIdx;
    if (!InstallTickLocked()) {
        g_esp.on = false;
        out("ERR esp: no safe frame method (every candidate is called too often or never)");
    }
}

void Cmd_EspSet(const std::vector<std::string>& p) {
    if (!Mod() || p.size() < 10) { out("ERR esp: bad command"); return; }
    if (g_esp.hookMode) Cmd_EspOff();
    std::lock_guard<std::mutex> l(g_espMu);
    const bool sameTick = g_esp.on && !g_esp.hookMode && g_esp.tickKey == p[8];
    if (!sameTick) {
        if (g_esp.tickSite) {
            SetFlag(g_esp.tickSite, 8, false);
            std::string e2;
            ApplySite(g_esp.tickSite, e2);
            g_esp.tickSite = nullptr;
        }
        g_esp.tickKey = p[8];
        g_esp.tickList = Split(p[8], ',');
        g_esp.tickIdx = 0;
        g_esp.startedMs = NowMs();
        g_esp.warned = false;
        if (!InstallTickLocked()) { out("ERR esp: no frame method to run in"); g_esp.on = false; return; }
    }
    auto fn = [&](const std::string& rva) { return reinterpret_cast<void*>(Mod() + strtoull(rva.c_str(), nullptr, 16)); };
    g_esp.main = reinterpret_cast<FMain>(fn(p[1]));
    g_esp.w2s = reinterpret_cast<FW2s>(fn(p[2]));
    g_esp.tr = p[3] == "-" ? nullptr : reinterpret_cast<FTr>(fn(p[3]));
    g_esp.pos = reinterpret_cast<FPos>(fn(p[4]));
    g_esp.pw = p[5] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[5]));
    g_esp.ph = p[6] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[6]));
    g_esp.name = p[7] == "-" ? nullptr : reinterpret_cast<FName>(fn(p[7]));
    g_esp.klass = strtoull(p[9].c_str(), nullptr, 16);
    g_esp.objs.clear();
    if (p.size() > 10) {
        for (const std::string& a : Split(p[10], ',')) {
            if (a.empty()) continue;
            const bool on = a[0] == '+';
            g_esp.objs.push_back({strtoull(a.c_str() + (on ? 1 : 0), nullptr, 16), on});
        }
    }
    g_esp.namesNow = true;
    g_esp.on = true;
}



void Cmd_EspFind(const std::vector<std::string>& p) {
    if (!Mod() || p.size() < 13) { out("ERR esp: bad command"); return; }
    Cmd_EspOff();
    ResetCollect();
    std::lock_guard<std::mutex> l(g_espMu);
    auto fn = [&](const std::string& rva) { return reinterpret_cast<void*>(Mod() + strtoull(rva.c_str(), nullptr, 16)); };
    g_esp.main = reinterpret_cast<FMain>(fn(p[1]));
    g_esp.w2s = reinterpret_cast<FW2s>(fn(p[2]));
    g_esp.tr = p[3] == "-" ? nullptr : reinterpret_cast<FTr>(fn(p[3]));
    g_esp.pos = reinterpret_cast<FPos>(fn(p[4]));
    g_esp.pw = p[5] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[5]));
    g_esp.ph = p[6] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[6]));
    g_esp.name = p[7] == "-" ? nullptr : reinterpret_cast<FName>(fn(p[7]));
    g_esp.klass = 0; 
    g_esp.klassAddr = strtoull(p[9].c_str(), nullptr, 16);
    g_esp.getType = reinterpret_cast<void* (*)(uint64_t, void*)>(fn(p[10]));
    g_esp.find = reinterpret_cast<void* (*)(void*, uint64_t, uint64_t, uint64_t)>(fn(p[11]));
    g_esp.findArgs = atoi(p[12].c_str());
    if (g_esp.findArgs < 1 || g_esp.findArgs > 3) g_esp.findArgs = 1;
    g_esp.objs.clear();
    g_esp.namesNow = true;
    g_esp.lastFind = 0;
    g_esp.finderBad = false;
    g_esp.finderSaid = false;
    g_esp.finderFails = 0;
    g_esp.hookMode = true;
    g_esp.finderMode = true;
    g_esp.tickKey = p[8];
    g_esp.tickList = Split(p[8], ',');
    g_esp.tickIdx = 0;
    g_esp.startedMs = NowMs();
    g_esp.warned = false;
    if (!InstallTickLocked()) { out("ERR esp: no frame method to run in"); g_esp.on = false; g_esp.finderMode = false; g_esp.hookMode = false; return; }
    g_esp.on = true;
}




void Cmd_EspHook(const std::vector<std::string>& p) {
    if (!Mod() || p.size() < 9) { out("ERR esp: bad command"); return; }
    Cmd_EspOff();
    ResetCollect();
    std::vector<Site*> sites;
    std::string err;
    for (const std::string& rva : Split(p[8], ',')) {
        if (rva.empty()) continue;
        Site* h = GetSite(rva, err);
        if (!h) { out("ERR esp: " + err); continue; }
        sites.push_back(h);
    }
    if (sites.empty()) { out("ERR esp: no method to hook (" + err + ")"); return; }
    {
        std::lock_guard<std::mutex> l(g_espMu);
        auto fn = [&](const std::string& rva) { return reinterpret_cast<void*>(Mod() + strtoull(rva.c_str(), nullptr, 16)); };
        g_esp.main = reinterpret_cast<FMain>(fn(p[1]));
        g_esp.w2s = reinterpret_cast<FW2s>(fn(p[2]));
        g_esp.tr = p[3] == "-" ? nullptr : reinterpret_cast<FTr>(fn(p[3]));
        g_esp.pos = reinterpret_cast<FPos>(fn(p[4]));
        g_esp.pw = p[5] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[5]));
        g_esp.ph = p[6] == "-" ? nullptr : reinterpret_cast<FPix>(fn(p[6]));
        g_esp.name = p[7] == "-" ? nullptr : reinterpret_cast<FName>(fn(p[7]));
        g_esp.klass = 0;
        g_esp.objs.clear();
        g_esp.namesNow = true;
        g_esp.startedMs = NowMs();
        g_esp.warned = false;
        g_esp.lastStateLine.clear();
        g_esp.hookMode = true;
        g_esp.hookSites = sites;
        g_esp.on = true;
    }
    for (Site* h : sites) {
        SetFlag(h, 16, true);
        if (!ApplySite(h, err)) { SetFlag(h, 16, false); out("ERR esp hook " + h->rva + ": " + err); }
    }
}

void Cmd_EspTog(const std::string& a) {
    const uint64_t addr = strtoull(a.c_str(), nullptr, 16);
    g_all.store(false);
    for (int i = 0; i < kSlots; ++i)
        if (g_slots[i].addr.load() == addr) { g_slots[i].on.store(g_slots[i].on.load() ? 0 : 1); break; }
}

void Cmd_EspAll(bool v) {
    g_all.store(v);
    for (int i = 0; i < kSlots; ++i) {
        if (g_slots[i].addr.load() != 0) g_slots[i].on.store(v ? 1 : 0);
    }
}

std::set<uint64_t> g_badObjs; 


bool EspAliveRaw(uint64_t o) {
    const volatile uint64_t* h = reinterpret_cast<const volatile uint64_t*>(o);
    if (g_esp.klass && h[0] != g_esp.klass) return false;
    return h[2] != 0;
}

std::string CleanName(const std::string& q) {
    std::string r;
    for (char c : q) {
        if (static_cast<unsigned char>(c) <= 0x20 || c == ':' || c == '=' || c == '|') c = '_';
        r += c;
        if (r.size() >= 28) break;
    }
    return r.empty() ? "_" : r;
}

uint64_t NowUs() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000 + ts.tv_nsec / 1000;
}

struct EspCache { V3 s; uint64_t at; };
std::map<uint64_t, EspCache> g_espCache;       
std::map<uint64_t, uint64_t> g_nameAt;         
size_t g_espRr = 0;                            


void EspNamesStep(uint64_t now) {
    if (!g_esp.name) return;
    std::string line = "ESPN";
    int done = 0;
    for (const EspObj& e : g_esp.objs) {
        if (done >= 4) break;
        if (g_badObjs.count(e.addr)) continue;
        auto it = g_nameAt.find(e.addr);
        if (it != g_nameAt.end() && now - it->second < 4000) continue;
        g_nameAt[e.addr] = now;
        ++done;
        void* s = nullptr;
        std::string t;
        bool alive = true;
        if (!Guarded([&] {
                if (!EspAliveRaw(e.addr)) { alive = false; return; }
                s = g_esp.name(reinterpret_cast<void*>(e.addr), nullptr);
                if (s) t = ReadManagedString(s);
            })) { g_badObjs.insert(e.addr); continue; }
        if (!alive || !s) { g_nameAt.erase(e.addr); continue; } 
        if (t.size() >= 2 && t.front() == '"') t = t.substr(1, t.size() - 2);
        line += " " + hex(e.addr) + "=" + CleanName(t);
    }
    if (line.size() > 4) out(line);
}



void FinderRun() {
    if (g_esp.finderBad) return;
    std::vector<uint64_t> found;
    void* type = nullptr;
    void* arr = nullptr;
    int64_t count = -1;
    
    
    uint64_t back = 0;
    const bool ok = Guarded([&] {
        const volatile uint64_t* c = reinterpret_cast<const volatile uint64_t*>(g_esp.klassAddr);
        back = c[5]; 
        type = g_esp.getType(g_esp.klassAddr + 0x20, nullptr);
        if (!type) return;
        
        
        arr = g_esp.find(type, 0, 0, 0);
        if (!arr) return;
        const volatile uint64_t* a = reinterpret_cast<const volatile uint64_t*>(arr);
        const uint64_t raw = a[3]; 
        count = static_cast<int64_t>(raw > 1500 ? 1500 : raw);
        for (int64_t i = 0; i < count; ++i) { const uint64_t o = a[4 + i]; if (o >= 0x10000) found.push_back(o); }
    });
    if (!ok) { out("ERR esp: the Unity object lookup crashed and was stopped"); g_esp.finderBad = true; return; }
    if (!g_esp.finderSaid) { 
        g_esp.finderSaid = true;
        out("esp finder: byval_arg.data=0x" + hex(back) + " (class 0x" + hex(g_esp.klassAddr) + "), Type=0x" + hex(reinterpret_cast<uint64_t>(type)) +
            ", array=0x" + hex(reinterpret_cast<uint64_t>(arr)) + ", objects=" + std::to_string(count));
    }
    if (!type || !arr) {
        
        if (++g_esp.finderFails >= 3) {
            g_esp.finderBad = true;
            out("ESPFAIL Unity did not return the objects (Type=" + std::string(type ? "ok" : "null") + ", array=" +
                std::string(arr ? "ok" : "null") + ")");
        }
        return;
    }
    g_esp.finderFails = 0;
    const uint64_t now = g_clockMs.load(std::memory_order_relaxed);
    for (uint64_t o : found) CollectHit(o);
    
    
    for (int i = 0; i < kSlots; ++i) {
        const uint64_t a = g_slots[i].addr.load(std::memory_order_relaxed);
        if (!a) continue;
        if (g_slots[i].seen.load(std::memory_order_relaxed) == now) continue;
        bool still = false;
        for (uint64_t o : found) if (o == a) { still = true; break; }
        if (!still) { g_slots[i].on.store(0); g_slots[i].addr.store(0); }
    }
}














struct ApiFns {
    uint64_t classGetType = 0;   
    bool done = false;
};
ApiFns g_api;


struct ModRange { uint64_t start = 0, end = 0; };

int ModRangeCb(dl_phdr_info* info, size_t, void* data) {
    auto* r = static_cast<std::pair<const char*, ModRange*>*>(data);
    if (!info->dlpi_name || !strstr(info->dlpi_name, r->first)) return 0;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr)& p = info->dlpi_phdr[i];
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_X)) continue;
        const uint64_t s = info->dlpi_addr + p.p_vaddr;
        if (!r->second->start || s < r->second->start) r->second->start = s;
        if (s + p.p_memsz > r->second->end) r->second->end = s + p.p_memsz;
    }
    return 1;
}

ModRange ModuleText(const char* name) {
    ModRange r;
    std::pair<const char*, ModRange*> a{name, &r};
    dl_iterate_phdr(ModRangeCb, &a);
    return r;
}







void FindApiByCode() {
    if (g_api.done) return;
    g_api.done = true;
    ModRange m = ModuleText("libil2cpp.so");
    if (!m.start) m = ModuleText("libunity.so");
    if (!m.start) { out("api scan: no module"); return; }

    constexpr uint32_t kRet = 0xD65F03C0u;
    constexpr uint32_t kAddX0_10 = 0x91004000u;   

    const uint32_t* code = reinterpret_cast<const uint32_t*>(m.start);
    const size_t n = static_cast<size_t>(m.end - m.start) / 4;
    std::vector<uint64_t> getType;
    int tinyNear = 0;
    InstallGuard();
    const bool ok = Guarded([&] {
        for (size_t i = 1; i + 1 < n; ++i) {
            if (code[i] != kAddX0_10 || code[i + 1] != kRet) continue;
            if (code[i - 1] != kRet) continue;        
            if (getType.size() < 32) getType.push_back(m.start + i * 4);
        }
        
        
        
        
        if (!getType.empty()) {
            std::vector<int> callers(getType.size(), 0);
            for (size_t i = 0; i < n; ++i) {
                const uint32_t w = code[i];
                if ((w & 0xFC000000u) != 0x94000000u && (w & 0xFC000000u) != 0x14000000u) continue;
                int64_t imm = w & 0x03FFFFFFu;
                if (imm & 0x02000000) imm -= 0x04000000;
                const uint64_t t = m.start + i * 4 + static_cast<uint64_t>(imm * 4);
                for (size_t k = 0; k < getType.size(); ++k) if (getType[k] == t) ++callers[k];
            }
            size_t bestK = 0;
            for (size_t k = 1; k < getType.size(); ++k) if (callers[k] > callers[bestK]) bestK = k;
            tinyNear = callers[bestK];
            std::swap(getType[0], getType[bestK]);
        }
    });
    if (!ok) { out("api scan: crashed, skipped"); return; }
    if (getType.empty()) { out("api scan: class_get_type not found"); return; }
    g_api.classGetType = getType[0];
    char b[220];
    snprintf(b, sizeof(b), "api scan: class_get_type rva 0x%s (%zu candidate(s), %d caller(s) inside the lib)",
             hex(getType[0] - m.start).c_str(), getType.size(), tinyNear);
    out(b);
    g_watchWanted.store(true);   
    
    out("APIFN class_get_type " + hex(getType[0] - m.start) + " " + std::to_string(getType.size()) + " " + std::to_string(tinyNear));
    for (size_t i = 1; i < getType.size() && i < 4; ++i)
        out("api scan: other candidate rva 0x" + hex(getType[i] - m.start));
}








void ApiProbeAll(uint64_t klass, const std::string& wantName) {
    FindApiByCode();
    if (klass < 0x10000) { out("APITEST all - bad class address"); return; }
    ModRange m = ModuleText("libil2cpp.so");
    if (!m.start) m = ModuleText("libunity.so");
    if (!m.start) { out("APITEST all - no module"); return; }
    InstallGuard();

    
    
    
    uint32_t nameOff = 0;
    std::string nameGot;
    std::vector<std::string> seenStrings;
    for (uint32_t off = 8; off <= 0x80 && !nameOff; off += 8) {
        Guarded([&] {
            const volatile uint64_t* c = reinterpret_cast<const volatile uint64_t*>(klass);
            const uint64_t p = c[off / 8];
            if (p < 0x10000) return;
            const unsigned char* sv = reinterpret_cast<const unsigned char*>(p);
            std::string t;
            bool ok = true;
            size_t k = 0;
            for (; k < 64; ++k) {
                const unsigned char ch = sv[k];
                if (!ch) break;                        
                if (ch < 0x20 || ch == 0x7F) { ok = false; break; } 
                t += static_cast<char>(ch);
            }
            
            
            if (!ok || k >= 64 || t.size() < 2) return;
            if (!wantName.empty() && t != wantName) {
                
                if (seenStrings.size() < 8) seenStrings.push_back("+" + hex(off) + "=\"" + t + "\"");
                if (t.rfind(wantName, 0) != 0 && wantName.rfind(t, 0) != 0) return;
            }
            nameOff = off; nameGot = t;
        });
    }
    if (!nameOff && !wantName.empty()) {
        std::string saw;
        for (const auto& x : seenStrings) saw += " " + x;
        out("api probe: expected class name \"" + wantName + "\", strings in the class:" + (saw.empty() ? " none" : saw));
    }
    if (!nameOff) {
        
        std::string dump;
        for (uint32_t off = 0; off <= 0x80; off += 8) {
            Guarded([&] {
                const volatile uint64_t* c = reinterpret_cast<const volatile uint64_t*>(klass);
                const uint64_t v = c[off / 8];
                dump += " +" + hex(off) + "=" + hex(v);
                if (v >= 0x10000) {
                    const unsigned char* sv = reinterpret_cast<const unsigned char*>(v);
                    std::string t, raw;
                    for (size_t k = 0; k < 12; ++k) {
                        const unsigned char ch = sv[k];
                        t += (ch >= 0x20 && ch < 0x7F) ? static_cast<char>(ch) : '?';
                        char hb[4];
                        snprintf(hb, sizeof(hb), "%02x", ch);
                        raw += hb;
                    }
                    dump += "(\"" + t + "\" " + raw + ")";
                }
            });
        }
        out("APITEST class name - not found; class 0x" + hex(klass) + dump);
        return;
    }
    out("api probe: class name at +0x" + hex(nameOff) + " = \"" + nameGot + "\"");

    
    const uint32_t* code = reinterpret_cast<const uint32_t*>(m.start);
    const size_t n = static_cast<size_t>(m.end - m.start) / 4;
    constexpr uint32_t kRet = 0xD65F03C0u;
    const uint64_t wantPtr = reinterpret_cast<const volatile uint64_t*>(klass)[nameOff / 8];

    std::vector<uint64_t> cands;
    Guarded([&] {
        for (size_t i = 1; i + 1 < n; ++i) {
            if (code[i + 1] != kRet || code[i - 1] != kRet) continue;
            
            if ((code[i] & 0xFFC003FFu) != 0xF9400000u) continue;
            if (((code[i] >> 10) & 0xFFF) * 8 != nameOff) continue;
            if (cands.size() < 200) cands.push_back(m.start + i * 4);
        }
    });
    out("api probe: " + std::to_string(cands.size()) + " candidate(s) reading +0x" + hex(nameOff));

    uint64_t nameFn = 0;
    for (uint64_t fn : cands) {
        uint64_t r = 0;
        if (!Guarded([&] { r = reinterpret_cast<uint64_t (*)(uint64_t)>(fn)(klass); })) continue;
        if (r == wantPtr) { nameFn = fn; break; }
    }
    if (nameFn) {
        out("APIFN class_get_name " + hex(nameFn - m.start) + " " + std::to_string(cands.size()) + " 0");
        out("APITEST class_get_name ok returned \"" + nameGot + "\"");
    } else if (!cands.empty()) {
        out("APITEST class_get_name bad none of " + std::to_string(cands.size()) + " candidate(s) returned the name");
    } else {
        out("APITEST class_get_name bad no candidate reads +0x" + hex(nameOff));
    }
}









std::vector<uint64_t> ModuleExports(const char* want) {
    struct Ctx { const char* want; std::vector<uint64_t>* out; } ctx{want, nullptr};
    std::vector<uint64_t> fns;
    ctx.out = &fns;
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* data) -> int {
        auto* c = static_cast<Ctx*>(data);
        if (!info->dlpi_name || !strstr(info->dlpi_name, c->want)) return 0;
        const ElfW(Dyn)* dyn = nullptr;
        for (int i = 0; i < info->dlpi_phnum; ++i)
            if (info->dlpi_phdr[i].p_type == PT_DYNAMIC)
                dyn = reinterpret_cast<const ElfW(Dyn)*>(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
        if (!dyn) return 1;
        const ElfW(Sym)* sym = nullptr;
        const uint32_t* hash = nullptr;      
        const uint32_t* gnu = nullptr;
        for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; ++d) {
            if (d->d_tag == DT_SYMTAB) sym = reinterpret_cast<const ElfW(Sym)*>(d->d_un.d_ptr);
            else if (d->d_tag == DT_HASH) hash = reinterpret_cast<const uint32_t*>(d->d_un.d_ptr);
            else if (d->d_tag == DT_GNU_HASH) gnu = reinterpret_cast<const uint32_t*>(d->d_un.d_ptr);
        }
        if (!sym) return 1;
        size_t count = 0;
        if (hash) {
            count = hash[1];                 
        } else if (gnu) {
            
            const uint32_t nbuckets = gnu[0], symoffset = gnu[1], bloomSize = gnu[2];
            const uint32_t* buckets = gnu + 4 + bloomSize * (sizeof(size_t) / 4);
            uint32_t last = 0;
            for (uint32_t i = 0; i < nbuckets; ++i) if (buckets[i] > last) last = buckets[i];
            if (last < symoffset) { count = symoffset; }
            else {
                const uint32_t* chain = buckets + nbuckets;
                uint32_t idx = last;
                while (!(chain[idx - symoffset] & 1)) ++idx;
                count = idx + 1;
            }
        }
        if (count < 2 || count > 200000) return 1;
        for (size_t i = 0; i < count; ++i) {
            if (ELF64_ST_TYPE(sym[i].st_info) != STT_FUNC || !sym[i].st_value) continue;
            c->out->push_back(info->dlpi_addr + sym[i].st_value);
        }
        return 1;
    }, &ctx);
    std::sort(fns.begin(), fns.end());
    fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
    return fns;
}


bool ReadName(uint64_t p, std::string& out) {
    if (p < 0x10000) return false;
    bool ok = false;
    std::string t;
    Guarded([&] {
        const unsigned char* s = reinterpret_cast<const unsigned char*>(p);
        size_t k = 0;
        for (; k < 128; ++k) {
            const unsigned char ch = s[k];
            if (!ch) break;
            if (ch < 0x20 || ch == 0x7F) return;
            t += static_cast<char>(ch);
        }
        if (k < 128 && !t.empty()) ok = true;
    });
    if (ok) out = t;
    return ok;
}



void Cmd_NameApi(const std::vector<std::string>& p) {
    if (p.size() < 3) { out("ERR nameapi: bad command"); return; }
    const uint64_t klass = strtoull(p[1].c_str(), nullptr, 16);
    const std::string wantName = p[2];
    const std::string wantNs = p.size() > 3 && p[3] != "-" ? p[3] : std::string();
    const uint64_t wantParent = p.size() > 4 && p[4] != "-" ? strtoull(p[4].c_str(), nullptr, 16) : 0;
    if (klass < 0x10000) { out("ERR nameapi: bad class"); return; }

    const char* mod = FindModule("libil2cpp.so") ? "libil2cpp.so" : "libunity.so";
    std::vector<uint64_t> fns = ModuleExports(mod);
    ModRange m = ModuleText(mod);
    out("nameapi: " + std::to_string(fns.size()) + " exported function(s) in " + mod +
        ", probing with class 0x" + hex(klass) + " (\"" + wantName + "\")");
    if (fns.empty()) { out("ERR nameapi: this module exports nothing to probe"); return; }

    InstallGuard();
    struct Found { const char* api; uint64_t fn; std::string got; };
    std::vector<Found> found;
    auto already = [&](const char* api) {
        for (const auto& f : found) if (strcmp(f.api, api) == 0) return true;
        return false;
    };

    for (uint64_t fn : fns) {
        if (fn < m.start || fn >= m.end) continue;
        uint64_t r = 0;
        if (!Guarded([&] { r = reinterpret_cast<uint64_t (*)(uint64_t)>(fn)(klass); })) continue;
        if (!r) continue;
        
        if (r == klass + 0x10 && !already("class_get_type")) { found.push_back({"class_get_type", fn, "0x" + hex(r)}); continue; }
        if (wantParent && r == wantParent && !already("class_get_parent")) { found.push_back({"class_get_parent", fn, "0x" + hex(r)}); continue; }
        std::string sv;
        if (!ReadName(r, sv)) continue;
        if (sv == wantName && !already("class_get_name")) { found.push_back({"class_get_name", fn, sv}); continue; }
        if (!wantNs.empty() && sv == wantNs && !already("class_get_namespace")) { found.push_back({"class_get_namespace", fn, sv}); continue; }
    }

    for (const auto& f : found) {
        out(std::string("APIFN ") + f.api + " " + hex(f.fn - m.start) + " 1 0");
        out(std::string("APITEST ") + f.api + " ok returned \"" + f.got + "\"");
    }
    out("nameapi: identified " + std::to_string(found.size()) + " function(s) by their answers");
    out("APIDONE " + std::to_string(found.size()));
}










struct ApiCall {
    std::atomic<uint64_t> fn{0};       
    std::atomic<uint64_t> arg0{0};     
    std::atomic<uint64_t> ret{0};      
    std::atomic<uint32_t> hits{0};
};
constexpr int kApiSlots = 512;
ApiCall g_apiCalls[kApiSlots];
std::atomic<int> g_apiCallN{0};
std::atomic<bool> g_apiWatch{false};


void ApiCallHit(uint64_t fn, uint64_t a0) {
    if (!g_apiWatch.load(std::memory_order_relaxed)) return;
    for (int i = 0; i < g_apiCallN.load(std::memory_order_relaxed) && i < kApiSlots; ++i) {
        if (g_apiCalls[i].fn.load(std::memory_order_relaxed) == fn) {
            g_apiCalls[i].hits.fetch_add(1, std::memory_order_relaxed);
            if (!g_apiCalls[i].arg0.load(std::memory_order_relaxed)) g_apiCalls[i].arg0.store(a0, std::memory_order_relaxed);
            return;
        }
    }
    const int k = g_apiCallN.fetch_add(1, std::memory_order_relaxed);
    if (k >= kApiSlots) return;
    g_apiCalls[k].fn.store(fn, std::memory_order_relaxed);
    g_apiCalls[k].arg0.store(a0, std::memory_order_relaxed);
    g_apiCalls[k].hits.store(1, std::memory_order_relaxed);
}


void Cmd_WatchApi() {
    
    if (!FindModule("libil2cpp.so") && !FindModule("libunity.so")) {
        g_watchWanted.store(true);
        out("watchapi: the game's code is not loaded yet, will start when it is");
        return;
    }
    const char* mod = FindModule("libil2cpp.so") ? "libil2cpp.so" : "libunity.so";
    std::vector<uint64_t> fns = ModuleExports(mod);
    ModRange m = ModuleText(mod);
    
    
    if (fns.empty() && m.start) {
        const uint32_t* code = reinterpret_cast<const uint32_t*>(m.start);
        const size_t n = static_cast<size_t>(m.end - m.start) / 4;
        constexpr uint32_t kRet = 0xD65F03C0u;
        InstallGuard();
        Guarded([&] {
            size_t fnStart = 0;
            for (size_t i = 0; i < n && fns.size() < kApiSlots; ++i) {
                if (code[i] != kRet) continue;
                const size_t len = i - fnStart + 1;
                const uint64_t fa = m.start + fnStart * 4;
                
                if (len <= 3 && len >= 1) fns.push_back(fa);
                fnStart = i + 1;
            }
        });
        out("watchapi: no export table, took " + std::to_string(fns.size()) + " short function(s) from the code instead");
    }
    if (fns.empty()) {
        out("watchapi: nothing to watch in " + std::string(mod) + " (module 0x" + hex(m.start) + "-0x" + hex(m.end) + ")");
        return;
    }
    int hooked = 0;
    std::string err;
    for (uint64_t fn : fns) {
        if (fn < m.start || fn >= m.end) continue;
        if (hooked >= kApiSlots) break;
        Site* s = GetSite(hex(fn - m.start), err);
        if (!s) continue;
        SetFlag(s, 64, true);               
        if (ApplySite(s, err)) ++hooked; else SetFlag(s, 64, false);
    }
    g_apiWatch.store(true);
    out("watchapi: watching " + std::to_string(hooked) + " exported function(s) of " + mod);
}


void Cmd_ApiDump(const std::vector<std::string>& p) {
    const uint64_t klass = p.size() > 1 ? strtoull(p[1].c_str(), nullptr, 16) : 0;
    const std::string wantName = p.size() > 2 ? p[2] : std::string();
    const std::string wantNs = p.size() > 3 && p[3] != "-" ? p[3] : std::string();
    const char* mod = FindModule("libil2cpp.so") ? "libil2cpp.so" : "libunity.so";
    ModRange m = ModuleText(mod);
    const int n = std::min(g_apiCallN.load(), kApiSlots);
    out("apidump: " + std::to_string(n) + " exported function(s) were actually called by the game");
    if (!n) { out("apidump: nothing recorded - press ЗАПУСК so the agent is in from the start"); return; }

    
    std::vector<std::pair<uint32_t, int>> byHits;
    for (int i = 0; i < n; ++i) byHits.push_back({g_apiCalls[i].hits.load(), i});
    std::sort(byHits.rbegin(), byHits.rend());
    for (size_t k = 0; k < byHits.size() && k < 12; ++k) {
        const ApiCall& c = g_apiCalls[byHits[k].second];
        out("apicall rva 0x" + hex(c.fn.load() - m.start) + " calls=" + std::to_string(c.hits.load()) +
            " firstArg=0x" + hex(c.arg0.load()));
    }
    
    if (klass >= 0x10000 && !wantName.empty()) {
        InstallGuard();
        for (int i = 0; i < n; ++i) {
            const uint64_t fn = g_apiCalls[i].fn.load();
            uint64_t r = 0;
            if (!Guarded([&] { r = reinterpret_cast<uint64_t (*)(uint64_t)>(fn)(klass); })) continue;
            if (!r) continue;
            std::string sv;
            if (r == klass + 0x10) { out("APIFN class_get_type " + hex(fn - m.start) + " 1 " + std::to_string(g_apiCalls[i].hits.load())); continue; }
            if (ReadName(r, sv)) {
                if (sv == wantName) out("APIFN class_get_name " + hex(fn - m.start) + " 1 " + std::to_string(g_apiCalls[i].hits.load()));
                else if (!wantNs.empty() && sv == wantNs) out("APIFN class_get_namespace " + hex(fn - m.start) + " 1 " + std::to_string(g_apiCalls[i].hits.load()));
            }
        }
    }
}



void Cmd_ApiTest(const std::string& klassHex, const std::string& wantName) {
    FindApiByCode();
    const uint64_t klass = strtoull(klassHex.c_str(), nullptr, 16);
    if (!g_api.classGetType) { out("APITEST class_get_type - not found"); return; }
    if (klass < 0x10000) { out("APITEST class_get_type - bad class address"); return; }
    uint64_t got = 0;
    InstallGuard();
    const bool ok = Guarded([&] {
        auto f = reinterpret_cast<uint64_t (*)(uint64_t)>(g_api.classGetType);
        got = f(klass);
    });
    if (!ok) { out("APITEST class_get_type crash"); return; }
    const bool right = got == klass + 0x10;
    out(std::string("APITEST class_get_type ") + (right ? "ok" : "bad") + " returned 0x" + hex(got) +
        " expected 0x" + hex(klass + 0x10));
    ApiProbeAll(klass, wantName);
}




struct SceneCfg {
    void* (*getType)(uint64_t, void*) = nullptr;
    void* (*find)(void*, uint64_t, uint64_t, uint64_t) = nullptr;
    FName name = nullptr;
    void* (*getTr)(void*, void*) = nullptr;
    void* (*getParent)(void*, void*) = nullptr;
    uint8_t (*getActive)(void*, void*) = nullptr;
    uint64_t goKlass = 0;
    bool want = false;
} g_scene;

void SceneRun() {
    if (!g_scene.want) return;
    g_scene.want = false;
    std::vector<uint64_t> objs;
    bool ok = Guarded([&] {
        void* t = g_scene.getType(g_scene.goKlass + 0x20, nullptr);
        if (!t) return;
        void* arr = g_scene.find(t, 0, 0, 0);
        if (!arr) return;
        const volatile uint64_t* a = reinterpret_cast<const volatile uint64_t*>(arr);
        uint64_t n = a[3];
        if (n > 4000) n = 4000;
        for (uint64_t i = 0; i < n; ++i) { const uint64_t o = a[4 + i]; if (o >= 0x10000) objs.push_back(o); }
    });
    if (!ok || objs.empty()) { out(ok ? "SCNEND" : "ERR scene: Unity did not answer"); return; }
    for (uint64_t o : objs) {
        std::string nm = "?";
        uint64_t parent = 0;
        int active = 1;
        Guarded([&] {
            if (!EspAliveRaw(o)) return;
            void* sv = g_scene.name(reinterpret_cast<void*>(o), nullptr);
            if (sv) {
                nm = ReadManagedString(sv);
                if (nm.size() >= 2 && nm.front() == '"') nm = nm.substr(1, nm.size() - 2);
                nm = CleanName(nm);
            }
            if (g_scene.getActive) active = g_scene.getActive(reinterpret_cast<void*>(o), nullptr) ? 1 : 0;
            if (g_scene.getTr && g_scene.getParent) {
                void* tr = g_scene.getTr(reinterpret_cast<void*>(o), nullptr);
                if (tr) {
                    void* par = g_scene.getParent(tr, nullptr);
                    
                    if (par) parent = *reinterpret_cast<volatile uint64_t*>(reinterpret_cast<uint64_t>(par) + 0x30);
                }
            }
        });
        out("SCN " + hex(o) + " " + hex(parent) + " " + std::to_string(active) + " " + nm);
    }
    out("SCNEND");
}

void Cmd_Scene(const std::vector<std::string>& p) {
    if (!Mod() || p.size() < 7) { out("ERR scene: bad command"); return; }
    auto fn = [&](const std::string& rva) { return reinterpret_cast<void*>(Mod() + strtoull(rva.c_str(), nullptr, 16)); };
    g_scene.getType = reinterpret_cast<void* (*)(uint64_t, void*)>(fn(p[1]));
    g_scene.find = reinterpret_cast<void* (*)(void*, uint64_t, uint64_t, uint64_t)>(fn(p[2]));
    g_scene.goKlass = strtoull(p[3].c_str(), nullptr, 16);
    g_scene.name = reinterpret_cast<FName>(fn(p[4]));
    g_scene.getTr = p[5] == "-" ? nullptr : reinterpret_cast<void* (*)(void*, void*)>(fn(p[5]));
    g_scene.getParent = p[6] == "-" ? nullptr : reinterpret_cast<void* (*)(void*, void*)>(fn(p[6]));
    g_scene.getActive = p.size() > 7 && p[7] != "-" ? reinterpret_cast<uint8_t (*)(void*, void*)>(fn(p[7])) : nullptr;
    g_scene.want = true; 
}

void EspTick(uint64_t now) {
    if (!g_esp.on) return;
    if (g_scene.want) { AttachThread(); SceneRun(); }
    if (g_esp.finderMode && now - g_esp.lastFind >= 1000) {
        g_esp.lastFind = now;
        AttachThread();
        FinderRun();
    }
    if (g_esp.hookMode) {
        g_esp.objs.clear();
        for (int i = 0; i < kSlots; ++i) {
            Slot& sl = g_slots[i];
            const uint64_t a = sl.addr.load(std::memory_order_relaxed);
            if (!a) continue;
            const uint64_t seen = sl.seen.load(std::memory_order_relaxed);
            if (now - seen > 5000) { 
                g_nameAt.erase(a); g_espCache.erase(a);
                sl.on.store(0);
                sl.addr.store(0);
                continue;
            }
            if (now - seen <= 1500) g_esp.objs.push_back({a, sl.on.load(std::memory_order_relaxed) != 0});
        }
        std::sort(g_esp.objs.begin(), g_esp.objs.end(), [](const EspObj& x, const EspObj& y) { return x.addr < y.addr; });
    }
    InstallGuard();
    void* cam = nullptr;
    int w = 0, h = 0;
    if (!Guarded([&] { cam = g_esp.main(nullptr); if (cam) { w = g_esp.pw ? g_esp.pw(cam, nullptr) : 0; h = g_esp.ph ? g_esp.ph(cam, nullptr) : 0; } })) cam = nullptr;
    if (!cam) { out("ESP 0 0"); return; } 

    
    
    const uint64_t t0 = NowUs();
    const size_t n = g_esp.objs.size();
    std::string line = "ESP " + std::to_string(w) + " " + std::to_string(h);
    size_t visited = 0;
    for (; visited < n; ++visited) {
        if (visited > 0 && NowUs() - t0 > 2500) break;
        const EspObj& e = g_esp.objs[(g_espRr + visited) % n];
        if (!e.on || g_badObjs.count(e.addr)) continue;
        V3 wp{0, 0, 0}, s{0, 0, 0};
        int state = 0; 
        if (!Guarded([&] {
                if (!EspAliveRaw(e.addr)) { state = 1; return; }
                void* t = g_esp.tr ? g_esp.tr(reinterpret_cast<void*>(e.addr), nullptr) : reinterpret_cast<void*>(e.addr);
                if (!t) { state = 1; return; }
                wp = g_esp.pos(t, nullptr);
                s = g_esp.w2s(cam, wp, nullptr);
                state = 2;
            })) {
            g_badObjs.insert(e.addr);
            out("esp: object 0x" + hex(e.addr) + " does not answer, skipped");
            continue;
        }
        if (state == 1) { g_espCache.erase(e.addr); continue; }
        g_espCache[e.addr] = {s, now};
        static int dbg = 0;
        static uint64_t lastDbg = 0;
        if (dbg < 3 && now - lastDbg > 2500) { 
            ++dbg;
            lastDbg = now;
            char d[220];
            snprintf(d, sizeof(d), "esp check: camera 0x%s %dx%d, object 0x%s at (%.1f %.1f %.1f) -> screen (%.1f %.1f) depth %.1f",
                     hex(reinterpret_cast<uint64_t>(cam)).c_str(), w, h, hex(e.addr).c_str(), wp.x, wp.y, wp.z, s.x, s.y, s.z);
            out(d);
        }
    }
    if (n) g_espRr = (g_espRr + visited) % n;
    for (const EspObj& e : g_esp.objs) {
        if (!e.on) continue;
        auto c = g_espCache.find(e.addr);
        if (c == g_espCache.end() || now - c->second.at > 400) continue;
        char b[96];
        snprintf(b, sizeof(b), " %s:%.1f:%.1f:%.1f", hex(e.addr).c_str(), c->second.s.x, c->second.s.y, c->second.s.z);
        line += b;
    }
    out(line);
    if (g_esp.hookMode && now - g_esp.lastState >= 250) {
        
        g_esp.lastState = now;
        std::string st = std::string("ESPL all=") + (g_all.load() ? "1" : "0");
        for (const EspObj& e : g_esp.objs) st += " " + hex(e.addr) + (e.on ? ":1" : ":0");
        if (st != g_esp.lastStateLine) { g_esp.lastStateLine = st; out(st); }
    }
    EspNamesStep(now);
}


void TickHook() {
    if (tl_busy) return;
    g_tickHits.fetch_add(1, std::memory_order_relaxed);
    const uint64_t now = g_clockMs.load(std::memory_order_relaxed); 
    g_tickSeen.store(now, std::memory_order_relaxed);
    if (now - g_lastTick.load(std::memory_order_relaxed) < 25) return;
    g_lastTick.store(now, std::memory_order_relaxed);
    tl_busy = true;
    try {
        RunPendingCalls();
        std::unique_lock<std::mutex> l(g_espMu, std::try_to_lock);
        if (l.owns_lock() && g_esp.on) EspTick(now);
    } catch (...) {
    }
    tl_busy = false;
}

void RunPendingCalls() {
    std::vector<PendingCall> todo;
    {
        std::lock_guard<std::mutex> l(g_pendMu);
        todo.swap(g_pendingCalls);
    }
    for (const PendingCall& c : todo) DoCall(c.p, c.values);
}



void Cmd_Call(const std::vector<std::string>& p, const std::string& valuesText) {
    if (NowMs() - g_tickSeen.load() < 1500) {
        std::lock_guard<std::mutex> l(g_pendMu);
        g_pendingCalls.push_back({p, valuesText});
        return;
    }
    DoCall(p, valuesText);
}


void Cmd_SetField(const std::vector<std::string>& p) {
    if (p.size() < 4) { out("ERR setfield: bad command"); return; }
    std::string err;
    Site* s = GetSite(p[1], err);
    if (!s) { out("ERR setfield: " + err); return; }
    FieldSet fs;
    fs.offset = static_cast<int>(strtoul(p[2].c_str(), nullptr, 16));
    const std::string& hx = p[3];
    if (fs.offset < 0 || fs.offset > 0x10000 || hx.size() % 2 || hx.size() > 16) { out("ERR setfield: bad offset or value"); return; }
    fs.size = static_cast<int>(hx.size() / 2);
    for (int i = 0; i < fs.size; ++i) fs.bytes[i] = static_cast<uint8_t>(strtoul(hx.substr(i * 2, 2).c_str(), nullptr, 16));
    {
        std::lock_guard<std::mutex> l(g_mu);
        bool replaced = false;
        for (FieldSet& old : s->fields) if (old.offset == fs.offset) { old = fs; replaced = true; break; }
        if (!replaced) s->fields.push_back(fs);
    }
    SetFlag(s, 32, true);
    if (!ApplySite(s, err)) { SetFlag(s, 32, false); out("ERR setfield: " + err); }
}

void Cmd_SetFieldOff(const std::string& rva) {
    auto it = g_sites.find(rva);
    if (it == g_sites.end()) return;
    Site* s = it->second;
    {
        std::lock_guard<std::mutex> l(g_mu);
        s->fields.clear();
    }
    SetFlag(s, 32, false);
    std::string err;
    ApplySite(s, err);
}

void Cmd_WriteStr(const std::string& fieldHex, const std::string& text) {
    void* s = NewString(text);
    if (!s) { out("ERR WRITESTR: il2cpp_string_new not found"); return; }
    *reinterpret_cast<void**>(strtoull(fieldHex.c_str(), nullptr, 16)) = s;
    out("string written");
}




extern "C" __attribute__((noinline, used)) int GgSelfTarget(int x) {
    asm volatile("");
    return x * 3 + 1;
}

void SelfTest() {
    typedef int (*F)(int);
    F volatile f = &GgSelfTarget;
    const int before = f(5) + f(6); 
    if (g_nSites >= kMaxSites) return;
    Site* s = new Site();
    s->addr = reinterpret_cast<uint64_t>(&GgSelfTarget);
    memcpy(s->origWin, reinterpret_cast<void*>(s->addr), 16);
    s->orig = s->origWin[0];
    s->id = g_nSites;
    s->rva = "selftest";
    g_byId[g_nSites++] = s;
    std::string err, report;

    s->flags.store(1);
    const bool hookWritten = ApplySite(s, err);
    const int r1 = f(5);
    const uint64_t hits = s->n.load();
    const bool hookOk = hookWritten && r1 == 16 && hits >= 1;
    report += std::string("hook ") + (hookOk ? "OK" : "FAILED (written=" + std::to_string(hookWritten) + " result=" + std::to_string(r1) +
                                                          " hits=" + std::to_string(hits) + (err.empty() ? "" : " " + err) + ")");

    s->flags.store(0);
    
    
    
    
    
    bool far = false;
    uint8_t* st = AllocAny(s->addr, 64, far);
    bool patchOk = false;
    int r2 = -1;
    if (st) {
        uint32_t* code = reinterpret_cast<uint32_t*>(st);
        Emit e{code, code + 8};
        e.movImm(0, 77, true);
        e.put(0xD65F03C0u);
        __builtin___clear_cache(reinterpret_cast<char*>(st), reinterpret_cast<char*>(st) + 64);
        s->patchStub = st;
        s->patchFar = far;   
        err.clear();
        const bool written = ApplySite(s, err);
        r2 = f(5);
        patchOk = written && r2 == 77;
        report += std::string(", patch ") + (patchOk ? "OK" : "FAILED (written=" + std::to_string(written) + " result=" + std::to_string(r2) + (err.empty() ? "" : " " + err) + ")");
    } else {
        report += ", patch FAILED (no executable memory at all)";
    }
    s->patchStub = nullptr;
    err.clear();
    ApplySite(s, err);
    const int after = f(5);
    report += std::string(", restore ") + (after == 16 && before == 35 ? "OK" : "FAILED (result=" + std::to_string(after) + ")");
    out("self-test: " + report);
    if (!hookOk || !patchOk)
        out("self-test: the emulator does not run code changed at run time, hooks will not fire here");
}




void Il2cppProbe() {
    static bool done = false;
    if (done) return;
    done = true;
    static const char* names[] = {"il2cpp_domain_get", "il2cpp_get_corlib", "il2cpp_gc_get_heap_size", "il2cpp_gc_get_used_size"};
    void* h = dlopen("libil2cpp.so", RTLD_NOW | RTLD_NOLOAD);
    for (const char* n : names) {
        void* fn = h ? dlsym(h, n) : nullptr;
        if (!fn) continue;
        typedef void* (*F)();
        F volatile f = reinterpret_cast<F>(fn);
        f(); f(); 
        if (g_nSites >= kMaxSites) return;
        Site* st = new Site();
        st->addr = reinterpret_cast<uint64_t>(fn);
        memcpy(st->origWin, reinterpret_cast<void*>(st->addr), 16);
        st->orig = st->origWin[0];
        st->id = g_nSites;
        st->rva = "probe";
        g_byId[g_nSites++] = st;
        st->flags.store(1);
        std::string err;
        const bool written = ApplySite(st, err);
        if (!written) { st->flags.store(0); continue; } 
        f();
        const uint64_t hits = st->n.load();
        st->flags.store(0);
        std::string err2;
        ApplySite(st, err2);
        out(std::string("libil2cpp patch test (") + n + "): " + (written && hits >= 1 ? "OK, patches in the game's code take effect"
            : "FAILED (written=" + std::to_string(written) + " hits=" + std::to_string(hits) + (err.empty() ? "" : " " + err) +
              "), the emulator ignores changes in the game's code"));
        return;
    }
}

void Handle(const std::string& line) {
    const std::vector<std::string> p = Split(line, ' ');
    const std::string& c = p[0];
    auto rest = [&](size_t from) {
        std::string r;
        for (size_t i = from; i < p.size(); ++i) { if (i > from) r += ' '; r += p[i]; }
        return r;
    };
    if (c == "PING") out("PONG");
    else if (c == "SELFTEST") SelfTest();
    else if (c == "HOOKTHIS" && p.size() >= 2) Cmd_HookThis(p[1]);
    else if (c == "HOOKCALL") Cmd_HookCall(p, rest(6).empty() ? "-" : rest(6));
    else if (c == "UNHOOK" && p.size() >= 2) Cmd_Unhook(p[1], true);
    else if (c == "UNHOOKCALL" && p.size() >= 2) Cmd_Unhook(p[1], false);
    else if (c == "CALL") Cmd_Call(p, rest(7).empty() ? "-" : rest(7));
    else if (c == "PATCH" && p.size() >= 3) Cmd_PatchOn(p, rest(3));
    else if (c == "UNPATCH" && p.size() >= 2) Cmd_Unpatch(p[1]);
    else if (c == "TRACE" && p.size() >= 2) Cmd_Trace(p[1], true);
    else if (c == "UNTRACE" && p.size() >= 2) Cmd_Trace(p[1], false);
    else if (c == "TRACERESET" && p.size() >= 2) { auto it = g_sites.find(p[1]); if (it != g_sites.end()) it->second->n = 0; }
    else if (c == "WRITESTR" && p.size() >= 2) Cmd_WriteStr(p[1], rest(2));
    else if (c == "ESPSET") Cmd_EspSet(p);
    else if (c == "ESPOFF") Cmd_EspOff();
    else if (c == "ESPHOOK") Cmd_EspHook(p);
    else if (c == "ESPFIND") Cmd_EspFind(p);
    else if (c == "SCENE") Cmd_Scene(p);
    else if (c == "APITEST" && p.size() >= 2) Cmd_ApiTest(p[1], p.size() > 2 ? rest(2) : std::string());
    else if (c == "NAMEAPI") Cmd_NameApi(p);
    else if (c == "WATCHAPI") Cmd_WatchApi();
    else if (c == "APIDUMP") Cmd_ApiDump(p);
    else if (c == "APISCAN") { g_api.done = false; FindApiByCode(); }
    else if (c == "SETFIELD") Cmd_SetField(p);
    else if (c == "SETFIELDOFF" && p.size() >= 2) Cmd_SetFieldOff(p[1]);
    else if (c == "ESPTOG" && p.size() >= 2) Cmd_EspTog(p[1]);
    else if (c == "ESPALL" && p.size() >= 2) Cmd_EspAll(p[1] == "1");
    else out("ERR unknown command: " + c);
}



void EarlyNote(const std::string& msg) {
    
    
    static std::string notePath;
    if (notePath.empty()) {
        char cmd[256] = {0};
        const int c = open("/proc/self/cmdline", O_RDONLY);
        if (c >= 0) {
            const ssize_t n = read(c, cmd, sizeof(cmd) - 1);
            close(c);
            if (n > 0) {
                std::string pkg = cmd;
                const size_t colon = pkg.find(':');
                if (colon != std::string::npos) pkg.resize(colon);
                if (!pkg.empty() && pkg.find('.') != std::string::npos) {
                    
                    
                    
                    notePath = "/data/data/" + pkg + "/ggagent/boot.txt";
                    if (access(("/data/data/" + pkg + "/ggagent").c_str(), W_OK) != 0)
                        notePath = "/data/user/0/" + pkg + "/ggagent/boot.txt";
                }
            }
        }
        if (notePath.empty()) notePath = "/data/local/tmp/ggagent_boot.txt";
    }
    const int fd = open(notePath.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0666);
    if (fd < 0) return;
    const std::string line = msg + "\n";
    (void)!write(fd, line.data(), line.size());
    close(fd);
}

void* Worker(void*) {
    EarlyNote("agent: constructor ran, pid=" + std::to_string(getpid()));
    
    
    
    
    const bool alreadyRunning = FindModule("libil2cpp.so") || FindModule("libunity.so");
    if (!alreadyRunning) {
        for (int i = 0; i < 1250 && !FindModule("libil2cpp.so") && !FindModule("libunity.so"); ++i) usleep(20000);
        sleep(4);   
    }
    const char* dir = getenv("GGAGENT_DIR");
    if (!g_dir.empty()) {
        
    } else if (dir && *dir) {
        g_dir = dir;
    } else {
        char cmd[256] = {0};
        const int fd = open("/proc/self/cmdline", O_RDONLY);
        if (fd < 0) { EarlyNote("agent: cannot read /proc/self/cmdline"); return nullptr; }
        const ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n <= 0) { EarlyNote("agent: empty cmdline"); return nullptr; }
        std::string pkg = cmd;
        const size_t colon = pkg.find(':');
        if (colon != std::string::npos) pkg.resize(colon); 
        if (pkg.empty() || pkg.find('.') == std::string::npos) { EarlyNote("agent: not an app process (" + pkg + ")"); return nullptr; }
        g_dir = "/data/data/" + pkg + "/ggagent";
        
        struct stat dst{};
        if (stat(g_dir.c_str(), &dst) != 0 && stat(("/data/user/0/" + pkg).c_str(), &dst) == 0)
            g_dir = "/data/user/0/" + pkg + "/ggagent";
    }
    EarlyNote("agent: channel dir = " + g_dir);
    mkdir(g_dir.c_str(), 0777);
    g_outFd = open((g_dir + "/out").c_str(), O_WRONLY | O_APPEND | O_CREAT, 0666);
    if (g_outFd < 0) { EarlyNote("agent: cannot open " + g_dir + "/out (errno " + std::to_string(errno) + ")"); return nullptr; }
    EarlyNote("agent: channel open, talking now");
    
    
    out("agent alive: pid=" + std::to_string(getpid()) + ", dir=" + g_dir);
    const int cmdFd = open((g_dir + "/cmd").c_str(), O_RDONLY | O_CREAT, 0666);
    if (cmdFd < 0) { out("ERR cannot open the command file"); return nullptr; }

    out("script loaded, arch=arm64, pid=" + std::to_string(getpid()));

    off_t off = 0;
    std::string pending;
    uint64_t lastTrace = 0;
    while (true) {
        char buf[4096];
        ssize_t n;
        while ((n = pread(cmdFd, buf, sizeof(buf), off)) > 0) {
            off += n;
            pending.append(buf, static_cast<size_t>(n));
        }
        size_t nl;
        while ((nl = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, nl);
            pending.erase(0, nl + 1);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (!line.empty()) Handle(line);
        }
        const uint64_t now = NowMs();
        g_clockMs.store(now, std::memory_order_relaxed);
        if (g_watchWanted.load() && (FindModule("libil2cpp.so") || FindModule("libunity.so"))) {
            g_watchWanted.store(false);
            Cmd_WatchApi();
        }
        if (now - lastTrace >= 100) {
            lastTrace = now;
            for (int i = 0; i < g_nSites; ++i) {
                Site* s = g_byId[i];
                if ((s->flags.load() & 1) && s->n.load() > 0 && s->n.load() != s->sentN) { 
                    s->sentN = s->n.load();
                    out("TRACE " + s->rva + " " + std::to_string(s->sentN) + " 0");
                }
            }
        }
        if (g_esp.on && (g_esp.finderMode || !g_esp.hookMode) && !g_esp.tickChecked) {
            
            
            std::lock_guard<std::mutex> l(g_espMu);
            if (g_esp.on && (g_esp.finderMode || !g_esp.hookMode) && !g_esp.tickChecked) {
                const uint64_t dt = now - g_esp.tickSince, hits = g_tickHits.load() - g_esp.tickHits0;
                if (dt >= 120 && hits * 1000 / dt > 1500) RotateTickLocked("is called " + std::to_string(hits * 1000 / dt) + " times a second: too hot for a frame hook");
                else if (dt >= 5000 && hits == 0) RotateTickLocked("is never called");
                else if (dt >= 120 && hits > 0) g_esp.tickChecked = true;
            }
        }
        if (g_esp.on && g_esp.hookMode && !g_esp.finderMode && !g_esp.warned && now - g_esp.startedMs > 5000 && g_tickSeen.load() < g_esp.startedMs) {
            g_esp.warned = true;
            out("ERR esp: the game does not call the per-frame method, so nothing can be drawn (pick another one)");
        }
        usleep(3000);
    }
    return nullptr;
}

}  





static void StartOnce();
static void GgAgentInit() { StartOnce(); }


__attribute__((constructor))
static void GgAgentInitCtor() {
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    const uintptr_t self = reinterpret_cast<uintptr_t>(&GgAgentInitCtor);
    bool isFakeLib = false;
    {
        FILE* f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                uintptr_t lo = 0, hi = 0;
                if (sscanf(line, "%zx-%zx", &lo, &hi) != 2) continue;
                if (self < lo || self >= hi) continue;      
                
                if (strstr(line, "libmain.so")) isFakeLib = true;      
                break;
            }
            fclose(f);
        }
    }
    if (isFakeLib) GgAgentInit();
    
}










static std::atomic<bool> g_started{false};

static void StartOnce() {
    bool expected = false;
    if (!g_started.compare_exchange_strong(expected, true)) return;  
    pthread_t th;
    const int rc = pthread_create(&th, nullptr, Worker, nullptr);
    if (rc == 0) pthread_detach(th);
    else EarlyNote("agent: pthread_create failed rc=" + std::to_string(rc));
}

static void ChannelNote(const char* msg);
static void GgAgentSigStart(int) { ChannelNote("GG|start signal received"); StartOnce(); }




static char g_injectedDir[256] = {0};




static void ChannelNote(const char* msg) {
    std::string dir = g_injectedDir[0] ? std::string(g_injectedDir) : std::string();
    std::vector<std::string> paths;
    if (!dir.empty()) paths.push_back(dir + "/out");
    char cmd[256] = {0};
    const int c = open("/proc/self/cmdline", O_RDONLY);
    if (c >= 0) { (void)!read(c, cmd, sizeof(cmd) - 1); close(c); }
    std::string pkg = cmd;
    const size_t colon = pkg.find(':');
    if (colon != std::string::npos) pkg.resize(colon);
    if (!pkg.empty() && pkg.find('.') != std::string::npos) {
        paths.push_back("/data/data/" + pkg + "/ggagent/out");
        paths.push_back("/data/user/0/" + pkg + "/ggagent/out");
    }
    for (const std::string& p : paths) {
        const int fd = open(p.c_str(), O_WRONLY | O_APPEND);
        if (fd < 0) continue;
        const std::string line = std::string(msg) + "\n";
        (void)!write(fd, line.data(), line.size());
        close(fd);
        return;
    }
}


extern "C" __attribute__((visibility("default"))) void gg_agent_set_dir(const char* d) {
    if (!d || !*d) return;
    snprintf(g_injectedDir, sizeof(g_injectedDir), "%s", d);
    g_dir = g_injectedDir;
    ChannelNote("GG|agent reached: channel handed over");
}

extern "C" __attribute__((visibility("default"))) void gg_agent_start() {
    EarlyNote("gg_agent_start called");
    struct sigaction sa{};
    sa.sa_handler = GgAgentSigStart;
    sa.sa_flags = SA_RESTART;   
    sigemptyset(&sa.sa_mask);
    const int rc = sigaction(SIGUSR1, &sa, nullptr);
    
    
    sigset_t un;
    sigemptyset(&un);
    sigaddset(&un, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &un, nullptr);
    ChannelNote(rc == 0 ? "GG|agent armed, waiting for the start signal"
                        : "GG|agent could not arm its start signal");
}


extern "C" __attribute__((visibility("default"))) void gg_agent_start_now() { StartOnce(); }

#else  

__attribute__((constructor))
static void GgAgentInit() {}

extern "C" __attribute__((visibility("default"))) void gg_agent_start() {}

#endif
