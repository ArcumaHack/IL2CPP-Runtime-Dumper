#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <grp.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <memory>
#include <chrono>
#include <thread>
#include <mutex>
#include <functional>
#include <unordered_set>
#include <map>
#include <set>
#include "il2cpp_context.h"
#include "process_list.h"
#include "zygote_hook.h"
#include "ptrace_inject.h"
#include "ipc_protocol.h"
#include <atomic>
#include <future>
#include <cinttypes>
#include <algorithm>
#include <cerrno>









static std::unique_ptr<Il2CppContext> g_ctx;




#ifdef GG_BUILD_STAMP
#define GG_DAEMON_STAMP GG_BUILD_STAMP
#else
#define GG_DAEMON_STAMP __DATE__ " " __TIME__
#endif
static bool g_storageGroupsOk = false;

static std::string g_hkPkg;
static std::string g_hkDir;
static size_t g_hkOutOff = 0;
static std::mutex g_hkMu; 




static std::unordered_map<uint64_t, std::string> g_dumpCache;
static const void* g_dumpCacheOwner = nullptr;


static std::string g_dumpFullText;
static bool g_dumpFullReady = false;
static uint64_t g_lastDecryptedBufferStart = 0;
static uint64_t g_lastDecryptedBufferEnd = 0;

static std::string ReadLine(int fd) {
    std::string line;
    char c;
    while (read(fd, &c, 1) == 1) {
        if (c == '\n') break;
        line.push_back(c);
    }
    return line;
}

static void WriteLine(int fd, const std::string& s) {
    std::string withNewline = s + "\n";
    write(fd, withNewline.data(), withNewline.size());
}

static std::string DecodeStringFromPtr(MemoryIO& mem, uint64_t ptr) {
    if (ptr < 0x1000) return "";

    
    
    
    
    
    
    int32_t length = 0;
    if (mem.Read(ptr + 0x10, &length, sizeof(length)) && length > 0 && length <= 1024) {
        std::vector<uint16_t> utf16(length);
        if (mem.Read(ptr + 0x14, utf16.data(), length * 2)) {
            bool validUtf16 = true;
            std::string utf8;
            utf8.reserve(length * 2);
            for (int32_t i = 0; i < length; ++i) {
                uint16_t ch = utf16[i];
                if (ch == 0) { validUtf16 = false; break; }
                if (ch < 0x80) {
                    if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') {
                        validUtf16 = false; break;
                    }
                    utf8.push_back(static_cast<char>(ch));
                } else if (ch < 0x800) {
                    utf8.push_back(static_cast<char>(0xC0 | (ch >> 6)));
                    utf8.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
                } else {
                    utf8.push_back(static_cast<char>(0xE0 | (ch >> 12)));
                    utf8.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
                    utf8.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
                }
            }
            if (validUtf16 && !utf8.empty()) {
                return utf8;
            }
        }
    }

    
    std::string cstr = mem.ReadCString(ptr, 512);
    if (!cstr.empty() && cstr.length() >= 1) {
        bool printable = true;
        for (unsigned char c : cstr) {
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                printable = false;
                break;
            }
        }
        if (printable) {
            return cstr;
        }
    }

    
    for (int off = 0; off <= 16; off += 8) {
        uint64_t inner = 0;
        if (mem.Read(ptr + off, &inner, sizeof(inner)) && inner >= 0x1000 && inner != ptr) {
            int32_t innerLen = 0;
            if (mem.Read(inner + 0x10, &innerLen, sizeof(innerLen)) && innerLen > 0 && innerLen <= 512) {
                std::vector<uint16_t> utf16(innerLen);
                if (mem.Read(inner + 0x14, utf16.data(), innerLen * 2)) {
                    std::string utf8;
                    bool valid = true;
                    for (int32_t i = 0; i < innerLen; ++i) {
                        uint16_t ch = utf16[i];
                        if (ch == 0 || (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')) { valid = false; break; }
                        if (ch < 0x80) utf8.push_back(static_cast<char>(ch));
                        else break;
                    }
                    if (valid && !utf8.empty()) return utf8;
                }
            }

            std::string innerCStr = mem.ReadCString(inner, 512);
            if (innerCStr.length() >= 2) {
                bool printable = true;
                for (unsigned char c : innerCStr) {
                    if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                        printable = false;
                        break;
                    }
                }
                if (printable) return innerCStr;
            }
        }
    }

    return "";
}

static void HandleClient(int clientFd) {
    while (true) {
        std::string cmdLine = ReadLine(clientFd);
        if (cmdLine.empty()) break; 

        std::istringstream iss(cmdLine);
        std::string cmd;
        iss >> cmd;

        if (cmd == "PING") {
            WriteLine(clientFd, "OK");
            WriteLine(clientFd, "pong");
            WriteLine(clientFd, "END");

        } else if (cmd == "LIST_PROCESSES") {
            WriteLine(clientFd, "OK");
            for (const auto& p : ListProcesses()) {
                if (p.cmdline.find('.') != std::string::npos) {
                    WriteLine(clientFd, std::to_string(p.pid) + ":" + p.cmdline);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "ATTACH") {
            int pid;
            iss >> pid;
            g_ctx.reset();
            g_ctx = std::make_unique<Il2CppContext>();
            bool is64 = IsProcess64Bit(pid);
            std::string error;
            if (g_ctx->Initialize(pid, is64, error)) {
                WriteLine(clientFd, "OK");
            } else {
                WriteLine(clientFd, "ERR " + error);
                g_ctx.reset();
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "ATTACH_ENCRYPTED") {
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            int pid;
            std::string probeClassName;
            iss >> pid >> probeClassName;
            std::string hexStart, hexEnd;
            if (iss >> hexStart >> hexEnd) {
                g_lastDecryptedBufferStart = strtoull(hexStart.c_str(), nullptr, 16);
                g_lastDecryptedBufferEnd = strtoull(hexEnd.c_str(), nullptr, 16);
            }
            g_ctx.reset();
            g_ctx = std::make_unique<Il2CppContext>();
            if (g_lastDecryptedBufferStart != 0 && g_lastDecryptedBufferEnd != 0) {
                g_ctx->SetDecryptedMetadataRange(g_lastDecryptedBufferStart, g_lastDecryptedBufferEnd);
            }
            bool is64 = IsProcess64Bit(pid);
            std::string error;
            if (g_ctx->InitializeForEncryptedMetadata(pid, is64, probeClassName, error)) {
                WriteLine(clientFd, "OK");
                
                
                
                
                if (!g_ctx->moduleDiag_.empty()) {
                    WriteLine(clientFd, "[DIAG] " + g_ctx->moduleDiag_);
                }
                if (!g_ctx->stringTableDiag_.empty()) {
                    WriteLine(clientFd, "[DIAG] " + g_ctx->stringTableDiag_);
                }
                
                
                
                
                
                
                
                
                
                
                
            } else {
                WriteLine(clientFd, "ERR " + error);
                g_ctx.reset();
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "DETACH") {
            g_ctx.reset();
            WriteLine(clientFd, "OK");
            WriteLine(clientFd, "END");

        } else if (cmd == "DEBUG_INFO") {
            std::string probeClassName;
            iss >> probeClassName;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                std::string info = g_ctx->DebugInfo(probeClassName);
                std::istringstream infoStream(info);
                std::string infoLine;
                while (std::getline(infoStream, infoLine)) {
                    WriteLine(clientFd, infoLine);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "CAPTURE_STRINGS") {
            std::string hexFileOffset;
            int durationSeconds = 15;
            iss >> hexFileOffset >> durationSeconds;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                uint64_t fileOffset = strtoull(hexFileOffset.c_str(), nullptr, 16);
                if (durationSeconds <= 0 || durationSeconds > 120) durationSeconds = 15; 
                WriteLine(clientFd, "OK");
                
                
                
                
                
                auto strings = g_ctx->CaptureDecryptedStrings(fileOffset, durationSeconds, 10000,
                    [&](const std::string& msg) {
                        std::string d = msg;
                        for (char& c : d) {
                            if (c == '\n' || c == '\r') c = ' ';
                        }
                        WriteLine(clientFd, "[DIAG] " + d);
                    });
                for (std::string s : strings) {
                    for (char& c : s) {
                        if (c == '\n' || c == '\r') c = ' ';
                    }
                    if (s == "END") s = "END_";
                    WriteLine(clientFd, s);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "LAUNCH_AND_CAPTURE") {
            std::string packageName, hexFileOffset;
            int durationSeconds = 15;
            iss >> packageName >> hexFileOffset >> durationSeconds;
            if (durationSeconds <= 0 || durationSeconds > 120) durationSeconds = 15;

            WriteLine(clientFd, "OK");
            WriteLine(clientFd, "[DIAG] ggcore daemon build: " GG_DAEMON_STAMP);

            
            system(("setprop wrap." + packageName + " \"\" 2>/dev/null").c_str());
            remove("/data/local/tmp/ggspy_wrap.sh");
            remove("/data/local/tmp/ggspy_strings.txt");

            
            std::string forceStopCmd = "am force-stop " + packageName;
            system(forceStopCmd.c_str());
            std::this_thread::sleep_for(std::chrono::milliseconds(300));

            
            std::string amOutputFile = "/data/local/tmp/ggnative_am_start_output.txt";
            std::string resolveCmd = "cmd package resolve-activity --brief " + packageName +
                                      " > " + amOutputFile + " 2>&1";
            system(resolveCmd.c_str());
            std::string resolvedComponent;
            {
                FILE* f = fopen(amOutputFile.c_str(), "r");
                if (f) {
                    char line[512];
                    while (fgets(line, sizeof(line), f)) {
                        std::string l(line);
                        while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
                        if (l.find(packageName) != std::string::npos && l.find('/') != std::string::npos) {
                            resolvedComponent = l;
                        }
                    }
                    fclose(f);
                }
            }

            std::string startCmd;
            if (!resolvedComponent.empty()) {
                startCmd = "am start -n " + resolvedComponent + " > " + amOutputFile + " 2>&1";
            } else {
                startCmd = "am start -a android.intent.action.MAIN "
                           "-c android.intent.category.LAUNCHER -p " + packageName +
                           " > " + amOutputFile + " 2>&1";
            }
            int startResult = system(startCmd.c_str());
            remove(amOutputFile.c_str());

            WriteLine(clientFd, "[DIAG] App launched (exit=" + std::to_string(startResult) + "). Polling for fresh pid...");

            
            pid_t targetPid = -1;
            auto pidDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
            while (std::chrono::steady_clock::now() < pidDeadline) {
                targetPid = FindPidByPackage(packageName);
                if (targetPid > 0) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }

            if (targetPid <= 0) {
                WriteLine(clientFd, "ERR process never appeared for " + packageName);
                WriteLine(clientFd, "END");
                continue;
            }

            WriteLine(clientFd, "[DIAG] Target pid=" + std::to_string(targetPid) + " acquired. Polling for libil2cpp.so...");

            
            uint64_t il2cppStart = 0;
            uint64_t fileOffsetVal = strtoull(hexFileOffset.c_str(), nullptr, 16);
            auto mapsDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(15000);
            MemoryIO mem;
            mem.Attach(targetPid);
            
            
            
            
            
            
            bool ptraceOk = false;

            MapsScanner maps(targetPid);
            while (std::chrono::steady_clock::now() < mapsDeadline) {
                maps.Refresh();
                auto regions = maps.FindByPathContains("libil2cpp.so");
                for (const auto& r : regions) {
                    if (r.end - r.start >= 10 * 1024 * 1024) { 
                        il2cppStart = r.start;
                        break;
                    }
                }
                if (il2cppStart != 0) {
                    
                    
                    
                    
                    
                    
                    
                    
                    
                    ptraceOk = mem.EnsurePtraceAttachStopped();
                    if (ptraceOk) {
                        WriteLine(clientFd, "[DIAG] libil2cpp.so mapped! PTRACE-attached and frozen in ptrace-stop (POKETEXT-capable)...");
                    } else {
                        kill(targetPid, SIGSTOP);
                        WriteLine(clientFd, "[DIAG] libil2cpp.so mapped! Froze with SIGSTOP (ptrace attach failed — pwrite fallback)...");
                    }
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }

            if (il2cppStart == 0) {
                kill(targetPid, SIGCONT);
                std::string sampleLibs;
                int count = 0;
                for (const auto& r : maps.Regions()) {
                    if (!r.pathname.empty() && r.pathname[0] == '/' && count++ < 5) {
                        if (!sampleLibs.empty()) sampleLibs += ", ";
                        size_t slash = r.pathname.rfind('/');
                        sampleLibs += (slash != std::string::npos) ? r.pathname.substr(slash + 1) : r.pathname;
                    }
                }
                WriteLine(clientFd, "ERR libil2cpp.so not found within 15s in pid=" + std::to_string(targetPid) +
                                     " (" + std::to_string(maps.Regions().size()) + " mappings, e.g. [" + sampleLibs + "])");
                WriteLine(clientFd, "END");
                continue;
            }

            uint64_t il2cppBaseAny = il2cppStart;
            for (const auto& r : maps.FindByPathContains("libil2cpp.so")) {
                char mBuf[256];
                snprintf(mBuf, sizeof(mBuf), "[DIAG] map: 0x%" PRIx64 "-0x%" PRIx64 " (size=%zu KB) %c%c%c",
                         r.start, r.end, static_cast<size_t>((r.end - r.start) / 1024),
                         r.readable ? 'r' : '-', r.writable ? 'w' : '-', r.executable ? 'x' : '-');
                WriteLine(clientFd, mBuf);
            }

            uint64_t nominalAddress = il2cppBaseAny + fileOffsetVal;
            uint64_t hookAddress = nominalAddress;
            uint8_t originalBytes[4] = {0};
            mem.Read(nominalAddress, originalBytes, 4);

            uint32_t rawInsn = 0;
            memcpy(&rawInsn, originalBytes, 4);

            bool isB = ((rawInsn & 0xfc000000) == 0x14000000);
            bool isMovW0W1 = (rawInsn == 0x2a0103e0);
            bool isMovX1X0 = (rawInsn == 0xaa0003e1);
            bool isKnownOpcode = isB || isMovW0W1 || isMovX1X0;

            if (!isKnownOpcode) {
                
                const int deltas[] = {-0x1000, 0x1000, -0x2000, 0x2000};
                for (int d : deltas) {
                    uint8_t cur[4] = {0};
                    if (mem.Read(nominalAddress + d, cur, 4)) {
                        uint32_t curInsn = 0;
                        memcpy(&curInsn, cur, 4);
                        if (((curInsn & 0xfc000000) == 0x14000000) ||
                            (curInsn == 0x2a0103e0) ||
                            (curInsn == 0xaa0003e1)) {
                            hookAddress = nominalAddress + d;
                            memcpy(originalBytes, cur, 4);
                            break;
                        }
                    }
                }
            }

            uint64_t runtimeAddress = hookAddress;

            char targetMsg[256];
            snprintf(targetMsg, sizeof(targetMsg),
                     "[DIAG] Hook target: 0x%" PRIx64 " (nominal=0x%" PRIx64 ", offset=0x%" PRIx64 ", delta=%+" PRId64 ", opcode: %02x %02x %02x %02x)",
                     runtimeAddress, nominalAddress, runtimeAddress - il2cppBaseAny,
                     static_cast<int64_t>(runtimeAddress - nominalAddress),
                     originalBytes[0], originalBytes[1], originalBytes[2], originalBytes[3]);
            WriteLine(clientFd, targetMsg);

            for (int d = -16; d <= 16; d += 4) {
                uint8_t insn[4] = {0};
                if (mem.Read(runtimeAddress + d, insn, 4)) {
                    uint32_t curInsn = 0;
                    memcpy(&curInsn, insn, 4);
                    char extra[64] = "";
                    if ((curInsn & 0xfc000000) == 0x14000000) {
                        int32_t imm26 = static_cast<int32_t>(curInsn & 0x03ffffff);
                        if (imm26 & 0x02000000) imm26 |= 0xfc000000;
                        uint64_t dest = static_cast<uint64_t>(static_cast<int64_t>(runtimeAddress + d) + (static_cast<int64_t>(imm26) * 4));
                        snprintf(extra, sizeof(extra), " [b 0x%" PRIx64 "]", dest);
                    } else if (curInsn == 0x2a0103e0) {
                        snprintf(extra, sizeof(extra), " [mov w0, w1]");
                    } else if (curInsn == 0xaa0003e1) {
                        snprintf(extra, sizeof(extra), " [mov x1, x0]");
                    }

                    char dBuf[128];
                    snprintf(dBuf, sizeof(dBuf), "[DIAG] insn at %+d (0x%" PRIx64 "): %02x %02x %02x %02x%s%s",
                             d, runtimeAddress + d, insn[0], insn[1], insn[2], insn[3],
                             (d == 0) ? " <== HOOK TARGET" : "", extra);
                    WriteLine(clientFd, dBuf);
                }
            }

            
            maps.Refresh();
            uint64_t caveAddr = 0;
            constexpr size_t kCaveSize = 128;

            for (const auto& r : maps.FindByPathContains("libil2cpp.so")) {
                int64_t diff = static_cast<int64_t>(r.start) - static_cast<int64_t>(runtimeAddress);
                if (diff < -120LL * 1024 * 1024 || diff > 120LL * 1024 * 1024) continue;

                constexpr size_t kChunk = 4096;
                std::vector<uint8_t> chunk(kChunk);
                uint64_t scanLimit = std::min(r.end, r.start + 5 * 1024 * 1024);
                for (uint64_t a = r.start + 0x10000; a + kCaveSize <= scanLimit; a += kChunk) {
                    if (!mem.Read(a, chunk.data(), kChunk)) continue;
                    size_t zeroRun = 0;
                    for (size_t ci = 0; ci < kChunk; ++ci) {
                        if (chunk[ci] == 0) {
                            zeroRun++;
                            if (zeroRun >= kCaveSize) {
                                uint64_t candidate = a + ci + 1 - kCaveSize;
                                if ((candidate % 8) != 0) candidate += (8 - (candidate % 8));
                                if (candidate + kCaveSize <= a + kChunk) {
                                    caveAddr = candidate;
                                    break;
                                }
                            }
                        } else {
                            zeroRun = 0;
                        }
                    }
                    if (caveAddr != 0) break;
                }
                if (caveAddr != 0) break;
            }

            
            if (caveAddr == 0) {
                for (const auto& r : maps.FindByPathContains("libil2cpp.so")) {
                    if (r.end - r.start >= 0x10000) {
                        caveAddr = (r.end - 512) & ~0x7ULL;
                        break;
                    }
                }
            }

            
            
            
            uint64_t bufferAddr = 0;
            std::string bufRegionName;

            maps.Refresh();
            for (const auto& r : maps.Regions()) {
                if (!r.writable || r.executable) continue;
                if (r.start < 0x100000000ULL) continue; 
                if (r.pathname.find("/dev/") != std::string::npos ||
                    r.pathname.find("ashmem") != std::string::npos ||
                    r.pathname.find("dalvik") != std::string::npos ||
                    r.pathname.find("boot.art") != std::string::npos) continue;

                if (r.end - r.start < 0x8000) continue;

                uint64_t candidate = (r.end - 4096) & ~0x7ULL;
                uint32_t testHeader[2] = {0, 450};
                if (mem.Write(candidate, testHeader, sizeof(testHeader))) {
                    uint32_t verifyHeader[2] = {0xdead, 0xbeef};
                    if (mem.Read(candidate, verifyHeader, sizeof(verifyHeader)) &&
                        verifyHeader[0] == 0 && verifyHeader[1] == 450) {
                        std::vector<uint8_t> zeroBuf(4096, 0);
                        memcpy(zeroBuf.data(), testHeader, sizeof(testHeader));
                        mem.Write(candidate, zeroBuf.data(), zeroBuf.size());
                        bufferAddr = candidate;
                        bufRegionName = r.pathname.empty() ? "[anon:high_mem]" : r.pathname;
                        break;
                    }
                }
            }

            if (bufferAddr == 0) {
                
                for (const auto& r : maps.Regions()) {
                    if (r.writable && !r.executable && r.start >= 0x100000000ULL && (r.end - r.start >= 0x4000)) {
                        uint64_t candidate = (r.end - 4096) & ~0x7ULL;
                        uint32_t testHeader[2] = {0, 450};
                        if (mem.Write(candidate, testHeader, sizeof(testHeader))) {
                            std::vector<uint8_t> zeroBuf(4096, 0);
                            memcpy(zeroBuf.data(), testHeader, sizeof(testHeader));
                            mem.Write(candidate, zeroBuf.data(), zeroBuf.size());
                            bufferAddr = candidate;
                            bufRegionName = r.pathname.empty() ? "[anon]" : r.pathname;
                            break;
                        }
                    }
                }
            }

            if (caveAddr == 0 || bufferAddr == 0) {
                kill(targetPid, SIGCONT);
                WriteLine(clientFd, "ERR could not locate suitable code cave (" +
                                     std::to_string(caveAddr) + ") or data buffer (" +
                                     std::to_string(bufferAddr) + ")");
                WriteLine(clientFd, "END");
                continue;
            }

            char hexBuf[128];
            snprintf(hexBuf, sizeof(hexBuf), "[DIAG] Code cave=0x%" PRIx64 ", Data buffer=0x%" PRIx64 " in %s",
                     caveAddr, bufferAddr, bufRegionName.c_str());
            WriteLine(clientFd, hexBuf);

            
            
            
            
            
            
            
            
            
            
            
            
            
            
            

            uint32_t targetInsn = 0;
            memcpy(&targetInsn, originalBytes, 4);

            uint64_t returnAddr = runtimeAddress + 4;
            uint32_t displacedInsn = targetInsn;

            if ((targetInsn & 0xfc000000) == 0x14000000) {
                int32_t imm26 = static_cast<int32_t>(targetInsn & 0x03ffffff);
                if (imm26 & 0x02000000) {
                    imm26 |= 0xfc000000;
                }
                int64_t offset = static_cast<int64_t>(imm26) * 4;
                returnAddr = static_cast<uint64_t>(static_cast<int64_t>(runtimeAddress) + offset);
                displacedInsn = 0xd503201f; 
                char jmpMsg[128];
                snprintf(jmpMsg, sizeof(jmpMsg), "[DIAG] Target is branch B; trampoline jumps directly to 0x%" PRIx64, returnAddr);
                WriteLine(clientFd, jmpMsg);
            }

            uint32_t stage1Insns[8] = {
                0xd10043ff,    
                0xf90003fe,    
                0x1000011e,    
                displacedInsn, 
                0x58000090,    
                0xd61f0200,    
                0xd503201f,    
                0xd503201f     
            };

            uint32_t stage2Insns[18] = {
                0xd10083ff, 
                0xa9000be1, 
                0xa90113e3, 
                0x580001e1, 
                0x29400c22, 
                0x6b03005f, 
                0x540000ca, 
                0x11000444, 
                0xb9000024, 
                0x2a0203e2, 
                0x91002024, 
                0xf8227880, 
                0xa9400be1, 
                0xa94113e3, 
                0x910083ff, 
                0xf94003fe, 
                0x910043ff, 
                0xd65f03c0  
            };

            std::vector<uint8_t> trampolineBytes(120, 0);
            memcpy(trampolineBytes.data() + 0x00, stage1Insns, sizeof(stage1Insns));
            memcpy(trampolineBytes.data() + 0x20, &returnAddr, sizeof(returnAddr));
            memcpy(trampolineBytes.data() + 0x28, stage2Insns, sizeof(stage2Insns));
            memcpy(trampolineBytes.data() + 0x70, &bufferAddr, sizeof(bufferAddr));

            
            if (ptraceOk) {
                mem.WriteCodeViaPtrace(caveAddr, trampolineBytes.data(), trampolineBytes.size());
            } else {
                mem.Write(caveAddr, trampolineBytes.data(), trampolineBytes.size());
            }

            
            
            
            
            
            int64_t branchOffset = static_cast<int64_t>(caveAddr) - static_cast<int64_t>(runtimeAddress);
            int32_t imm26 = static_cast<int32_t>((branchOffset >> 2) & 0x03FFFFFF);
            uint32_t branchInsn = 0x14000000 | static_cast<uint32_t>(imm26);
            bool codeWritten = false;
            if (ptraceOk) {
                codeWritten = mem.WriteCodeViaPtrace(runtimeAddress, &branchInsn, 4);
                if (!codeWritten) {
                    WriteLine(clientFd, "[DIAG] WriteCodeViaPtrace failed (errno=" + std::to_string(errno) + ")");
                }
            }
            if (!codeWritten) {
                mem.Write(runtimeAddress, &branchInsn, 4);
            }
            WriteLine(clientFd, std::string("[DIAG] Branch written via ") +
                                 (codeWritten ? "PTRACE_POKETEXT (translator-visible path)" :
                                                "/proc/mem pwrite (ptrace unavailable — may be invisible to Houdini)"));

            
            
            
            
            
            
            
            if (ptraceOk) {
                ptrace(PTRACE_DETACH, targetPid, nullptr, nullptr);
            } else {
                kill(targetPid, SIGCONT);
            }
            WriteLine(clientFd, "[DIAG] Trampoline planted; process resumed (" +
                                 std::string(ptraceOk ? "PTRACE_DETACH" : "SIGCONT") +
                                 "). Catching il2cpp_init...");

            
            std::vector<std::string> strings;
            std::unordered_set<std::string> seen;
            uint32_t lastReportedCount = 0;
            int consecutiveIdle = 0;
            auto captureDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(durationSeconds);
            auto lastHeartbeat = std::chrono::steady_clock::now();

            while (std::chrono::steady_clock::now() < captureDeadline) {
                if (std::chrono::steady_clock::now() - lastHeartbeat >= std::chrono::seconds(2)) {
                    uint32_t c = 0;
                    mem.Read(bufferAddr, &c, sizeof(c));
                    char hbBuf[128];
                    snprintf(hbBuf, sizeof(hbBuf), "[DIAG] ...waiting (hits count=%u, captured strings=%zu)",
                             c, strings.size());
                    WriteLine(clientFd, hbBuf);
                    lastHeartbeat = std::chrono::steady_clock::now();
                }
                uint32_t currentCount = 0;
                if (mem.Read(bufferAddr, &currentCount, sizeof(currentCount))) {
                    if (currentCount > 450) currentCount = 450;
                    if (currentCount > lastReportedCount) {
                        for (uint32_t i = lastReportedCount; i < currentCount; ++i) {
                            uint64_t ptr = 0;
                            if (mem.Read(bufferAddr + 8 + (i * 8), &ptr, sizeof(ptr)) && ptr >= 0x1000) {
                                std::string s = DecodeStringFromPtr(mem, ptr);
                                if (!s.empty()) {
                                    if (seen.insert(s).second) {
                                        strings.push_back(s);
                                        for (char& c : s) { if (c == '\n' || c == '\r') c = ' '; }
                                        WriteLine(clientFd, s);
                                    }
                                } else {
                                    uint8_t raw[16] = {0};
                                    mem.Read(ptr, raw, sizeof(raw));
                                    char rawBuf[128];
                                    snprintf(rawBuf, sizeof(rawBuf), "[DIAG] Hit #%u: ptr=0x%" PRIx64 " raw=[%02x %02x %02x %02x %02x %02x %02x %02x]",
                                             i, ptr, raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]);
                                    WriteLine(clientFd, rawBuf);
                                }
                            }
                        }
                        lastReportedCount = currentCount;
                        consecutiveIdle = 0;
                    } else {
                        consecutiveIdle++;
                        if (!strings.empty() && consecutiveIdle >= 40) { 
                            WriteLine(clientFd, "[DIAG] Capture completed early: 4s silence after receiving " +
                                                 std::to_string(strings.size()) + " unique strings.");
                            break;
                        }
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }

            
            mem.Write(runtimeAddress, originalBytes, 4);
            std::vector<uint8_t> zeroCave(kCaveSize, 0);
            mem.Write(caveAddr, zeroCave.data(), zeroCave.size());

            WriteLine(clientFd, "[DIAG] Restored original opcode. Total captured: " +
                                 std::to_string(strings.size()) + " unique strings.");
            WriteLine(clientFd, "END");

        } else if (cmd == "SPY_LAUNCH") {
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            std::string packageName, hexVaddr, ggspySrc;
            int durationSeconds = 15;
            iss >> packageName >> hexVaddr >> durationSeconds >> ggspySrc;
            if (durationSeconds <= 0 || durationSeconds > 120) durationSeconds = 15;

            WriteLine(clientFd, "OK");
            WriteLine(clientFd, "[DIAG] ggcore daemon build: " GG_DAEMON_STAMP);

            
            system(("setprop wrap." + packageName + " \"\" 2>/dev/null").c_str());
            remove("/data/local/tmp/ggspy_wrap.sh");
            remove("/data/local/tmp/ggspy_strings.txt");
            remove("/data/local/tmp/libggspy.so");

            
            
            {
                std::string cpCmd = "cat '" + ggspySrc + "' > /data/local/tmp/libggspy.so 2>/dev/null";
                system(cpCmd.c_str());
                system("chmod 644 /data/local/tmp/libggspy.so 2>/dev/null");
                
                system("chcon u:object_r:apk_data_file:s0 /data/local/tmp/libggspy.so 2>/dev/null");
            }
            {
                struct stat st{};
                if (stat("/data/local/tmp/libggspy.so", &st) != 0 || st.st_size == 0) {
                    WriteLine(clientFd, "ERR failed to stage libggspy.so from [" + ggspySrc + "]");
                    WriteLine(clientFd, "END");
                    continue;
                }
                WriteLine(clientFd, "[DIAG] Staged libggspy.so (" + std::to_string(st.st_size) + " bytes) to /data/local/tmp");
            }

            
            
            
            
            {
                FILE* w = fopen("/data/local/tmp/ggspy_wrap.sh", "w");
                if (!w) {
                    WriteLine(clientFd, "ERR could not write ggspy_wrap.sh");
                    WriteLine(clientFd, "END");
                    continue;
                }
                fprintf(w, "#!/system/bin/sh\n");
                fprintf(w, "export LD_PRELOAD=/data/local/tmp/libggspy.so\n");
                fprintf(w, "export GGSPY_OFFSET=%s\n", hexVaddr.c_str());
                fprintf(w, "export GGSPY_LIB=libil2cpp.so\n");
                fprintf(w, "exec \"$@\"\n");
                fclose(w);
                system("chmod 755 /data/local/tmp/ggspy_wrap.sh 2>/dev/null");
                system("chcon u:object_r:shell_data_file:s0 /data/local/tmp/ggspy_wrap.sh 2>/dev/null");
            }
            WriteLine(clientFd, "[DIAG] wrap.sh written (LD_PRELOAD=libggspy.so, GGSPY_OFFSET=0x" + hexVaddr + ")");

            
            
            
            
            int spyFd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (spyFd < 0) {
                WriteLine(clientFd, "ERR could not create spy socket");
                WriteLine(clientFd, "END");
                continue;
            }
            {
                sockaddr_un saddr{};
                saddr.sun_family = AF_UNIX;
                const char* spyName = "ggnative_spy_socket";
                saddr.sun_path[0] = '\0';
                strncpy(saddr.sun_path + 1, spyName, sizeof(saddr.sun_path) - 2);
                socklen_t slen = sizeof(saddr.sun_family) + 1 + strlen(spyName);
                if (bind(spyFd, reinterpret_cast<sockaddr*>(&saddr), slen) != 0) {
                    WriteLine(clientFd, "ERR could not bind spy socket (errno=" + std::to_string(errno) + ")");
                    close(spyFd);
                    WriteLine(clientFd, "END");
                    continue;
                }
                listen(spyFd, 4);
            }
            WriteLine(clientFd, "[DIAG] Spy socket listening (abstract:ggnative_spy_socket). Launching " + packageName + "...");

            
            system(("setprop wrap." + packageName + " /data/local/tmp/ggspy_wrap.sh").c_str());
            {
                std::string forceStop = "am force-stop " + packageName;
                system(forceStop.c_str());
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                std::string amOut = "/data/local/tmp/ggnative_spy_am.txt";
                std::string resolveCmd = "cmd package resolve-activity --brief " + packageName +
                                          " > " + amOut + " 2>&1";
                system(resolveCmd.c_str());
                std::string comp;
                FILE* f = fopen(amOut.c_str(), "r");
                if (f) {
                    char line[512];
                    while (fgets(line, sizeof(line), f)) {
                        std::string l(line);
                        while (!l.empty() && (l.back()=='\n'||l.back()=='\r')) l.pop_back();
                        if (l.find(packageName)!=std::string::npos && l.find('/')!=std::string::npos) comp = l;
                    }
                    fclose(f);
                }
                remove(amOut.c_str());
                std::string startCmd = comp.empty()
                    ? ("am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p " + packageName)
                    : ("am start -n " + comp);
                system((startCmd + " > /dev/null 2>&1").c_str());
            }
            WriteLine(clientFd, "[DIAG] Launched. Reading captured strings from the injected hook for " +
                                 std::to_string(durationSeconds) + "s (play the game now)...");

            
            
            
            
            {
                std::unordered_set<std::string> seen;
                std::vector<std::string> collected;
                auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(durationSeconds);
                auto lastBeat = std::chrono::steady_clock::now();
                std::vector<int> conns;
                bool everConnected = false;

                
                int flags = fcntl(spyFd, F_GETFL, 0);
                fcntl(spyFd, F_SETFL, flags | O_NONBLOCK);

                while (std::chrono::steady_clock::now() < deadline) {
                    int c = accept(spyFd, nullptr, nullptr);
                    if (c >= 0) {
                        int cf = fcntl(c, F_GETFL, 0);
                        fcntl(c, F_SETFL, cf | O_NONBLOCK);
                        conns.push_back(c);
                        everConnected = true;
                    }
                    
                    for (int cfd : conns) {
                        while (true) {
                            uint32_t len = 0;
                            ssize_t n = recv(cfd, &len, sizeof(len), 0);
                            if (n != (ssize_t)sizeof(len)) break;
                            if (len == 0 || len > 4096) break;
                            std::string s(len, '\0');
                            size_t got = 0;
                            bool ok = true;
                            while (got < len) {
                                ssize_t r = recv(cfd, &s[got], len - got, 0);
                                if (r <= 0) { ok = false; break; }
                                got += (size_t)r;
                            }
                            if (!ok) break;
                            for (char& ch : s) { if (ch=='\n'||ch=='\r') ch=' '; }
                            if (seen.insert(s).second) {
                                collected.push_back(s);
                                WriteLine(clientFd, s);
                            }
                        }
                    }
                    auto now = std::chrono::steady_clock::now();
                    if (now - lastBeat >= std::chrono::seconds(2)) {
                        WriteLine(clientFd, "[DIAG] ...listening (connected=" +
                                             std::string(everConnected ? "yes" : "no") +
                                             ", unique strings=" + std::to_string(collected.size()) + ")");
                        lastBeat = now;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }

                for (int cfd : conns) close(cfd);
                close(spyFd);

                
                
                {
                    FILE* ff = fopen("/data/local/tmp/ggspy_strings.txt", "r");
                    if (ff) {
                        char line[4096];
                        while (fgets(line, sizeof(line), ff)) {
                            std::string l(line);
                            while (!l.empty() && (l.back()=='\n'||l.back()=='\r')) l.pop_back();
                            if (!l.empty() && seen.insert(l).second) {
                                collected.push_back(l);
                                WriteLine(clientFd, l);
                            }
                        }
                        fclose(ff);
                    }
                }

                if (!everConnected) {
                    WriteLine(clientFd, "[DIAG] Companion never connected — injection may have failed "
                                         "(check that wrap.<pkg> took effect and libggspy.so loaded). "
                                         "Total from fallback file: " + std::to_string(collected.size()));
                }
                WriteLine(clientFd, "[DIAG] Capture window ended. Total unique strings: " +
                                     std::to_string(collected.size()));
            }

            
            system(("setprop wrap." + packageName + " \"\"").c_str());
            WriteLine(clientFd, "[DIAG] Cleared wrap." + packageName + " (normal launches restored).");
            WriteLine(clientFd, "END");

        } else if (cmd == "DECRYPT_METADATA") {
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            std::string packageName, hexRawPtr, hexStringsPtr;
            int waitMs = 3000;
            iss >> packageName >> hexRawPtr >> hexStringsPtr >> waitMs;
            
            
            
            
            
            
            
            if (waitMs <= 0 || waitMs > 120000) waitMs = 3000;
            
            g_lastDecryptedBufferStart = 0;
            g_lastDecryptedBufferEnd = 0;

            WriteLine(clientFd, "OK");
            WriteLine(clientFd, "[DIAG] ggcore daemon build: " GG_DAEMON_STAMP);

            std::string forceStopCmd = "am force-stop " + packageName;
            system(forceStopCmd.c_str());
            std::this_thread::sleep_for(std::chrono::milliseconds(300));

            std::string amOutputFile = "/data/local/tmp/ggnative_decrypt_am.txt";
            std::string resolveCmd = "cmd package resolve-activity --brief " + packageName +
                                      " > " + amOutputFile + " 2>&1";
            system(resolveCmd.c_str());
            std::string resolvedComponent;
            {
                FILE* f = fopen(amOutputFile.c_str(), "r");
                if (f) {
                    char line[512];
                    while (fgets(line, sizeof(line), f)) {
                        std::string l(line);
                        while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
                        if (l.find(packageName) != std::string::npos && l.find('/') != std::string::npos) {
                            resolvedComponent = l;
                        }
                    }
                    fclose(f);
                }
            }
            remove(amOutputFile.c_str());
            std::string startCmd = resolvedComponent.empty()
                ? ("am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p " + packageName)
                : ("am start -n " + resolvedComponent);
            system((startCmd + " > /dev/null 2>&1").c_str());
            WriteLine(clientFd, "[DIAG] Launched " + packageName + ". Polling for pid...");

            pid_t targetPid = -1;
            auto pidDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (std::chrono::steady_clock::now() < pidDeadline) {
                targetPid = FindPidByPackage(packageName);
                if (targetPid > 0) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (targetPid <= 0) {
                WriteLine(clientFd, "ERR process never appeared for " + packageName);
                WriteLine(clientFd, "END");
                continue;
            }
            WriteLine(clientFd, "[DIAG] pid=" + std::to_string(targetPid) + ". Polling every 10ms (up to " +
                                 std::to_string(waitMs) + "ms) for the decrypt-metadata routine to run at startup...");

            
            
            
            
            MemoryIO mem;
            if (!mem.Attach(targetPid)) {
                WriteLine(clientFd, "ERR failed to attach to pid " + std::to_string(targetPid));
                WriteLine(clientFd, "END");
                continue;
            }

            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            MapsScanner maps(targetPid);
            PatternScan scanner(mem, targetPid);
            std::string matchedAnchor;
            uint64_t anchorHitAddr = 0;
            auto pollDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs);
            int pollCount = 0;
            constexpr uint64_t kMaxBytesPerAttempt = 256ull * 1024 * 1024;
            uint64_t resumeRegionStart = 0; 
            
            
            uint64_t fileMetaStart = 0, fileMetaEnd = 0;

            while (std::chrono::steady_clock::now() < pollDeadline) {
                ++pollCount;
                maps.Refresh();

                
                
                
                
                {
                    auto metaRegions = maps.FindByPathContains("global-metadata");
                    uint32_t magic = 0;
                    if (!metaRegions.empty() && mem.Read(metaRegions.front().start, &magic, 4) && magic == 0xFAB11BAF) {
                        fileMetaStart = metaRegions.front().start;
                        fileMetaEnd = metaRegions.front().end;
                        for (const auto& r : metaRegions) {
                            fileMetaStart = std::min(fileMetaStart, r.start);
                            fileMetaEnd = std::max(fileMetaEnd, r.end);
                        }
                        anchorHitAddr = fileMetaStart;
                        matchedAnchor = "global-metadata.dat mapping";
                        break;
                    }
                }

                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                
                uint64_t scannedThisAttempt = 0;
                int regionIndex = -1;
                size_t anchorCandidates = 0;
                size_t anchorRejected = 0;
                uint64_t firstRejectedAnchor = 0;
                int eligibleRegionCount = 0;
                
                
                
                
                
                auto eligible = [](const MemoryRegion& r) {
                    if (!r.readable || r.executable) return false;
                    if (r.start < 0x100000000ULL) return false; 
                    if (r.writable) return true;
                    return r.pathname.empty() || r.pathname.find("libunity") != std::string::npos;
                };
                
                
                
                
                std::vector<MemoryRegion> ordered;
                for (const auto& r : maps.Regions())
                    if (eligible(r) && !r.writable && r.pathname.empty()) ordered.push_back(r);
                for (const auto& r : maps.Regions())
                    if (eligible(r) && !(!r.writable && r.pathname.empty())) ordered.push_back(r);
                eligibleRegionCount = static_cast<int>(ordered.size());
                
                
                
                
                
                
                if (resumeRegionStart && std::none_of(ordered.begin(), ordered.end(),
                        [&](const MemoryRegion& r) { return r.start == resumeRegionStart; }))
                    resumeRegionStart = 0;
                int resumeRegionIndex = 0;
                if (resumeRegionStart) {
                    auto next = std::find_if(ordered.begin(), ordered.end(),
                        [&](const MemoryRegion& r) { return r.start == resumeRegionStart; });
                    resumeRegionIndex = static_cast<int>(next - ordered.begin());
                }
                
                
                
                
                
                
                
                
                
                
                
                auto looksLikeRealMetadata = [&](uint64_t hitAddr) -> bool {
                    constexpr size_t kCtxRadius = 4096;
                    uint64_t ctxStart = (hitAddr > kCtxRadius) ? (hitAddr - kCtxRadius) : 0;
                    std::vector<uint8_t> ctx(kCtxRadius * 2);
                    size_t got = mem.ReadPartial(ctxStart, ctx.data(), ctx.size());
                    if (got == 0) return false;
                    std::string blob(reinterpret_cast<char*>(ctx.data()), got);
                    return blob.find("System.") != std::string::npos ||
                           blob.find("UnityEngine.") != std::string::npos ||
                           blob.find("get_") != std::string::npos ||
                           blob.find("set_") != std::string::npos;
                };

                for (const auto& r : ordered) {
                    ++regionIndex;
                    if (regionIndex < resumeRegionIndex) continue; 
                    if (scannedThisAttempt >= kMaxBytesPerAttempt) break;
                    scannedThisAttempt += (r.end - r.start);
                    resumeRegionIndex = regionIndex + 1; 
                    resumeRegionStart = resumeRegionIndex < eligibleRegionCount
                        ? ordered[resumeRegionIndex].start : 0;

                    auto hits = scanner.FindString(".ctor", r.start, r.end, 16);
                    for (uint64_t h : hits) {
                        ++anchorCandidates;
                        if (looksLikeRealMetadata(h)) {
                            anchorHitAddr = h;
                            matchedAnchor = ".ctor";
                            break;
                        }
                        ++anchorRejected;
                        if (!firstRejectedAnchor) firstRejectedAnchor = h;
                    }
                    if (anchorHitAddr != 0) {
                        break;
                    }
                }
                if (anchorHitAddr != 0) break;

                WriteLine(clientFd, "[DIAG] anchor scan: candidates=" + std::to_string(anchorCandidates) +
                                     ", rejected=" + std::to_string(anchorRejected) +
                                     ", first rejected=0x" + [&]{ char b[24]; snprintf(b, sizeof(b), "%" PRIx64, firstRejectedAnchor); return std::string(b); }() +
                                     ", next region=" + std::to_string(resumeRegionIndex));

                WriteLine(clientFd, "[DIAG] ...poll " + std::to_string(pollCount) + ": scanned ~" +
                                     std::to_string(scannedThisAttempt / (1024 * 1024)) + "MiB (regions up to #" +
                                     std::to_string(resumeRegionIndex) + "), no hit yet");
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }

            WriteLine(clientFd, "[DIAG] after " + std::to_string(pollCount) + " polls: anchor '" + matchedAnchor +
                                 "' found at 0x" + [&]{ char b[24]; snprintf(b, sizeof(b), "%" PRIx64, anchorHitAddr); return std::string(b); }());

            if (anchorHitAddr == 0) {
                WriteLine(clientFd, "ERR metadata anchor not found anywhere in readable "
                                     "process memory within " + std::to_string(waitMs) + "ms — metadata may "
                                     "not have decrypted/loaded yet (try a larger waitMs).");
                WriteLine(clientFd, "END");
                continue;
            }

            if (fileMetaStart != 0) {
                g_lastDecryptedBufferStart = fileMetaStart;
                g_lastDecryptedBufferEnd = fileMetaEnd;
            } else if (const auto* reg = maps.FindContaining(anchorHitAddr)) {
                g_lastDecryptedBufferStart = reg->start;
                g_lastDecryptedBufferEnd = reg->end;
            } else {
                g_lastDecryptedBufferStart = (anchorHitAddr > 0x800000) ? (anchorHitAddr - 0x800000) : 0;
                g_lastDecryptedBufferEnd = anchorHitAddr + 0x800000;
            }
            char rBuf[160];
            snprintf(rBuf, sizeof(rBuf), "[DIAG] Metadata string range: 0x%" PRIx64 " - 0x%" PRIx64 " (%" PRIu64 "KB, %s)",
                     g_lastDecryptedBufferStart, g_lastDecryptedBufferEnd,
                     (g_lastDecryptedBufferEnd - g_lastDecryptedBufferStart) / 1024,
                     fileMetaStart != 0 ? "plain file" : "decrypted in heap");
            WriteLine(clientFd, rBuf);
            
            
            
            WriteLine(clientFd, "END");

        } else if (cmd == "FIND_CLASS") {
            std::string className;
            iss >> className;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                for (const auto& c : g_ctx->FindClassByName(className)) {
                    std::ostringstream line;
                    line << std::hex << c.classAddress << std::dec << "|"
                         << c.classNameSpace << "|" << c.className << "|" << c.imageName << "|"
                         << c.instanceSize << "|" << c.token;
                    WriteLine(clientFd, line.str());
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "QUICK_FILTER_NAMES") {
            
            
            
            
            
            
            std::vector<std::string> names;
            std::string name;
            while (iss >> name) names.push_back(name);
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                for (const auto& n : g_ctx->QuickFilterPresentNames(names)) {
                    WriteLine(clientFd, n);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "CLASS_INDEX") {
            
            
            
            
            std::string arg;
            iss >> arg;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                const auto& index = g_ctx->BuildClassIndex(arg == "rebuild");
                char hexBuf[24];
                for (const auto& e : index) {
                    snprintf(hexBuf, sizeof(hexBuf), "%" PRIx64, e.classAddress);
                    WriteLine(clientFd, std::string(hexBuf) + "|" + e.classNameSpace + "|" + e.className + "|" + e.imageName);
                }
                WriteLine(clientFd, "[DIAG] " + g_ctx->classIndexDiag_);
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "SEARCH_MEMBERS") {
            
            
            
            std::string kind, cs, image, query;
            iss >> kind >> cs >> image;
            std::getline(iss, query);
            if (!query.empty() && query[0] == ' ') query.erase(0, 1);
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                const bool methods = kind == "m", caseSens = cs == "1";
                auto lower = [](std::string s) { for (auto& c : s) c = static_cast<char>(tolower((unsigned char)c)); return s; };
                const std::string q = caseSens ? query : lower(query);
                const auto& index = g_ctx->BuildClassIndex(false);
                size_t hits = 0;
                char hexBuf[24];
                for (const auto& e : index) {
                    if (image != "*" && e.imageName != image) continue;
                    std::string matches;
                    std::unordered_set<std::string> seenNames; 
                    for (const auto& n : g_ctx->GetMemberNames(e.classAddress, methods)) {
                        if ((caseSens ? n : lower(n)).find(q) == std::string::npos) continue;
                        if (!seenNames.insert(n).second) continue;
                        if (!matches.empty()) matches += ",";
                        matches += n;
                    }
                    if (matches.empty()) continue;
                    snprintf(hexBuf, sizeof(hexBuf), "%" PRIx64, e.classAddress);
                    WriteLine(clientFd, std::string(hexBuf) + "|" + e.classNameSpace + "|" + e.className + "|" +
                                        e.imageName + "|" + matches);
                    if (++hits >= 2000) break;
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "LIST_CLASSES") {
            
            
            
            
            
            size_t maxResults = 2000;
            std::string maxResultsStr;
            if (iss >> maxResultsStr) {
                size_t parsed = strtoull(maxResultsStr.c_str(), nullptr, 10);
                if (parsed > 0) maxResults = parsed;
            }
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                auto entries = g_ctx->EnumerateAllClasses(maxResults);
                if (!g_ctx->classListDiag_.empty()) {
                    WriteLine(clientFd, "[DIAG] " + g_ctx->classListDiag_);
                }
                for (const auto& e : entries) {
                    std::ostringstream line;
                    line << std::hex << e.classAddress << std::dec << "|"
                         << e.typeDefIndex << "|" << e.classNameSpace << "|" << e.className;
                    WriteLine(clientFd, line.str());
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "GET_METHODS") {
            std::string hexAddr;
            iss >> hexAddr;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                uint64_t addr = strtoull(hexAddr.c_str(), nullptr, 16);
                auto clsOpt = g_ctx->FindClassByAddress(addr);
                WriteLine(clientFd, "OK");
                if (clsOpt) {
                    for (const auto& m : g_ctx->GetClassMethods(*clsOpt)) {
                        WriteLine(clientFd, m.methodName + "|" + std::to_string(m.paramCount) + "|" +
                                             (m.isStatic ? "1" : "0"));
                    }
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "GET_FIELDS") {
            std::string hexAddr;
            iss >> hexAddr;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                uint64_t addr = strtoull(hexAddr.c_str(), nullptr, 16);
                auto clsOpt = g_ctx->FindClassByAddress(addr);
                WriteLine(clientFd, "OK");
                if (clsOpt) {
                    for (const auto& fld : g_ctx->GetClassFields(*clsOpt)) {
                        WriteLine(clientFd, fld.fieldName + "|" + std::to_string(fld.offset) + "|" +
                                             (fld.isStatic ? "1" : "0"));
                    }
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "DUMP_CLASS") {
            std::string hexAddr;
            iss >> hexAddr;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                try {
                    uint64_t addr = strtoull(hexAddr.c_str(), nullptr, 16);
                    if (g_dumpCacheOwner == g_ctx.get()) {
                        auto hit = g_dumpCache.find(addr);
                        if (hit != g_dumpCache.end()) {
                            WriteLine(clientFd, "OK");
                            std::string text = hit->second;
                            
                            if (text.size() > 49152) {
                                size_t cut = text.rfind('\n', 49152);
                                text.resize(cut == std::string::npos ? 49152 : cut);
                                text += "\n\t// ... [Truncated to prevent UI OOM crash]\n}\n";
                            }
                            std::istringstream cs(text);
                            std::string cl;
                            while (std::getline(cs, cl)) WriteLine(clientFd, cl);
                            WriteLine(clientFd, "END");
                            continue;
                        }
                    }
                    auto clsOpt = g_ctx->FindClassByAddress(addr);
                    if (clsOpt) {
                        WriteLine(clientFd, "OK");
                        std::string dump = g_ctx->DumpClassAsCSharp(*clsOpt);
                        std::istringstream stream(dump);
                        std::string line;
                        while (std::getline(stream, line)) {
                            WriteLine(clientFd, line);
                        }
                        if (!g_ctx->parameterTableDiag_.empty())
                            WriteLine(clientFd, "[DIAG] " + g_ctx->parameterTableDiag_);
                        if (!g_ctx->metaFieldsDiag_.empty())
                            WriteLine(clientFd, "[DIAG] " + g_ctx->metaFieldsDiag_ +
                                      (g_ctx->typesDiag_.empty() ? "" : " | " + g_ctx->typesDiag_) +
                                      (g_ctx->fieldOffsetsDiag_.empty() ? "" : " | " + g_ctx->fieldOffsetsDiag_));
                    } else {
                        WriteLine(clientFd, "ERR class not found at " + hexAddr);
                    }
                } catch (const std::exception& ex) {
                    WriteLine(clientFd, std::string("ERR C++ exception: ") + ex.what());
                } catch (...) {
                    WriteLine(clientFd, "ERR unknown C++ exception in DumpClass");
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "FIND_INSTANCES") {
            std::string hexAddr, mode;
            size_t maxN = 40;
            iss >> hexAddr >> maxN >> mode;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                WriteLine(clientFd, "OK");
                for (uint64_t a : g_ctx->FindInstances(strtoull(hexAddr.c_str(), nullptr, 16), std::min<size_t>(maxN, 200), mode == "fast")) {
                    char b[32];
                    snprintf(b, sizeof(b), "%llx", static_cast<unsigned long long>(a));
                    WriteLine(clientFd, b);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_PREPARE") {
            
            
            
            std::string pkg;
            iss >> pkg;
            std::lock_guard<std::mutex> hl(g_hkMu);
            if (pkg.empty()) {
                WriteLine(clientFd, "ERR usage: HK_PREPARE <package>");
            } else {
                g_hkPkg = pkg;
                
                
                {
                    struct stat bs{};
                    const std::string alt = "/data/user/0/" + pkg;
                    g_hkDir = (stat(alt.c_str(), &bs) == 0 && S_ISDIR(bs.st_mode))
                                  ? alt + "/ggagent"
                                  : "/data/data/" + pkg + "/ggagent";
                }
                g_hkOutOff = 0;
                
                uid_t u = 0;
                {
                    struct stat ds{};
                    if (stat(("/data/data/" + pkg).c_str(), &ds) == 0) u = ds.st_uid;
                }
                mkdir(g_hkDir.c_str(), 0777);
                chmod(g_hkDir.c_str(), 0777);
                int made = 0;
                for (const char* n : {"cmd", "out", "boot.txt"}) {
                    const std::string p = g_hkDir + "/" + n;
                    const int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
                    if (fd < 0) continue;
                    close(fd);
                    chmod(p.c_str(), 0666);
                    if (u) chown(p.c_str(), u, u);
                    ++made;
                }
                if (u) chown(g_hkDir.c_str(), u, u);
                system(("chcon -R u:object_r:app_data_file:s0 '" + g_hkDir + "' 2>/dev/null").c_str());
                WriteLine(clientFd, "OK");
                WriteLine(clientFd, "agent channel: " + g_hkDir + " (" + std::to_string(made) + "/3 files)");
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_INSTALL" || cmd == "HK_UNINSTALL") {
            
            
            
            const bool install = cmd == "HK_INSTALL";
            std::string pkg, stage;
            iss >> pkg >> stage;
            WriteLine(clientFd, "OK");
            if (pkg.empty() || (install && stage.empty())) {
                WriteLine(clientFd, "ERR usage: HK_INSTALL <package> <stage dir> / HK_UNINSTALL <package>");
            } else {
                
                std::string baseApk;
                if (FILE* pp = popen(("pm path " + pkg + " 2>/dev/null | head -1").c_str(), "r")) {
                    char b[512];
                    if (fgets(b, sizeof(b), pp)) baseApk = b;
                    pclose(pp);
                }
                while (!baseApk.empty() && (baseApk.back() == '\n' || baseApk.back() == '\r')) baseApk.pop_back();
                if (baseApk.rfind("package:", 0) == 0) baseApk = baseApk.substr(8);
                const size_t slash = baseApk.rfind('/');
                if (slash == std::string::npos) {
                    WriteLine(clientFd, "ERR package " + pkg + " is not installed");
                } else {
                    const std::string appDir = baseApk.substr(0, slash);
                    struct Abi { const char* libDir; const char* apkAbi; };
                    static const Abi abis[] = {{"arm64", "arm64-v8a"}, {"arm", "armeabi-v7a"}, {"x86_64", "x86_64"}, {"x86", "x86"}};
                    int done = 0;
                    for (const Abi& a : abis) {
                        const std::string libDir = appDir + "/lib/" + a.libDir;
                        const std::string mainSo = libDir + "/libmain.so", realSo = libDir + "/librealmain.so";
                        struct stat st{};
                        const bool hasMain = stat(mainSo.c_str(), &st) == 0;
                        const bool hasReal = stat(realSo.c_str(), &st) == 0;
                        if (!hasMain && !hasReal) continue;
                        if (!install) {
                            if (hasReal) {
                                system(("mv -f '" + realSo + "' '" + mainSo + "'").c_str());
                                WriteLine(clientFd, std::string("[") + a.libDir + "] original libmain.so restored");
                                ++done;
                            } else {
                                WriteLine(clientFd, std::string("[") + a.libDir + "] nothing to restore");
                            }
                            continue;
                        }
                        const std::string agent = stage + "/" + a.apkAbi + "/libggagent.so";
                        if (stat(agent.c_str(), &st) != 0 || st.st_size == 0) {
                            WriteLine(clientFd, std::string("[") + a.libDir + "] no agent build for this ABI in " + agent);
                            continue;
                        }
                        if (!hasReal) {
                            
                            system(("cp -f '" + mainSo + "' /data/local/tmp/ggagent_orig_" + pkg + "_" + a.libDir + "_libmain.so 2>/dev/null").c_str());
                            system(("mv -f '" + mainSo + "' '" + realSo + "'").c_str());
                        }
                        
                        system(("rm -f '" + mainSo + "'; cp -f '" + agent + "' '" + mainSo + "' && chmod 755 '" + mainSo + "' && "
                                "chown $(stat -c %u:%g '" + realSo + "') '" + mainSo + "' 2>/dev/null; chcon --reference='" + realSo + "' '" + mainSo + "' 2>/dev/null").c_str());
                        struct stat st2{};
                        if (stat(mainSo.c_str(), &st2) == 0 && st2.st_size == st.st_size) {
                            WriteLine(clientFd, std::string("[") + a.libDir + "] agent installed as libmain.so (original: librealmain.so)");
                            ++done;
                        } else {
                            WriteLine(clientFd, std::string("[") + a.libDir + "] ERROR: copying the agent failed");
                        }
                    }
                    if (done == 0) WriteLine(clientFd, "ERR no lib/<abi>/libmain.so found in " + appDir + "/lib (does this game keep its libs inside the APK?)");
                    else WriteLine(clientFd, install ? "Done. Start the game again (ЗАПУСК): the agent loads with it." : "Done.");
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_INJECT") {
            
            
            
            std::string pkg, stage;
            iss >> pkg >> stage;
            if (!pkg.empty()) g_hkPkg = pkg;   
            WriteLine(clientFd, "OK");
            if (pkg.empty() || stage.empty()) {
                WriteLine(clientFd, "ERR usage: HK_INJECT <package> <stage dir>");
            } else {
                int pid = 0;
                for (const auto& pr : ListProcesses()) if (pr.cmdline == pkg) { pid = pr.pid; break; }
                if (!pid) {
                    WriteLine(clientFd, "ERR the game is not running - start it first");
                } else {
                    const bool is64 = IsProcess64Bit(pid);
                    const std::string abi = is64 ? "arm64-v8a" : "armeabi-v7a";
                    const std::string src = stage + "/" + abi + "/libggagent.so";
                    struct stat st{};
                    if (!is64) {
                        WriteLine(clientFd, "ERR the game runs 32-bit; the agent's hooks are 64-bit only");
                    } else if (stat(src.c_str(), &st) != 0 || st.st_size == 0) {
                        WriteLine(clientFd, "ERR no agent build for " + abi);
                    } else {
                        
                        
                        
                        std::string dst;
                        {
                            std::string baseApk;
                            if (FILE* pp = popen(("pm path " + pkg + " 2>/dev/null | head -1").c_str(), "r")) {
                                char b[512]; if (fgets(b, sizeof(b), pp)) baseApk = b; pclose(pp);
                            }
                            while (!baseApk.empty() && (baseApk.back()=='\n'||baseApk.back()=='\r')) baseApk.pop_back();
                            if (baseApk.rfind("package:",0)==0) baseApk=baseApk.substr(8);
                            const size_t sl = baseApk.rfind('/');
                            if (sl != std::string::npos) {
                                const std::string libDir = baseApk.substr(0, sl) + "/lib/arm64";
                                struct stat tst{};
                                if (stat(libDir.c_str(), &tst) == 0)
                                    dst = libDir + "/libggagent.so";
                            }
                        }
                        if (dst.empty())
                            dst = "/data/data/" + pkg + "/ggagent/libggagent.so";
                        
                        uid_t gameUid = 0;
                        {
                            char sPath[64];
                            snprintf(sPath, sizeof(sPath), "/proc/%d/status", pid);
                            if (FILE* sf = fopen(sPath, "r")) {
                                char buf[128];
                                while (fgets(buf, sizeof(buf), sf)) {
                                    unsigned u1{}, u2{};
                                    if (sscanf(buf, "Uid: %u %u", &u1, &u2) >= 1) { gameUid = u1; break; }
                                }
                                fclose(sf);
                            }
                        }
                        
                        
                        std::string agentDirForGame;
                        
                        
                        
                        
                        {
                            
                            
                            
                            
                            
                            std::string base;
                            {
                                const std::string cands[] = {
                                    "/data/user/0/" + pkg,
                                    "/data/data/" + pkg,
                                    "/proc/" + std::to_string(pid) + "/root/data/user/0/" + pkg,
                                    "/proc/" + std::to_string(pid) + "/root/data/data/" + pkg,
                                };
                                struct stat bs{};
                                for (const std::string& c : cands)
                                    if (stat(c.c_str(), &bs) == 0 && S_ISDIR(bs.st_mode)) { base = c; break; }
                            }
                            if (base.empty()) base = "/data/data/" + pkg;   
                            const std::string d = base + "/ggagent";
                            std::string why;
                            if (mkdir(d.c_str(), 0777) != 0 && errno != EEXIST)
                                why = "mkdir failed (errno " + std::to_string(errno) + ")";
                            chmod(d.c_str(), 0777);
                            int made = 0;
                            for (const char* n : {"cmd", "out", "boot.txt"}) {
                                const std::string p = d + "/" + n;
                                const int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
                                if (fd < 0) {
                                    if (why.empty()) why = std::string(n) + ": errno " + std::to_string(errno);
                                    continue;
                                }
                                close(fd);
                                chmod(p.c_str(), 0666);
                                if (gameUid) chown(p.c_str(), gameUid, gameUid);
                                ++made;
                            }
                            if (gameUid) chown(d.c_str(), gameUid, gameUid);
                            
                            system(("chcon -R u:object_r:app_data_file:s0 '" + d + "' 2>/dev/null").c_str());

                            
                            
                            agentDirForGame = d;
                            const std::string pfx = "/proc/" + std::to_string(pid) + "/root";
                            if (agentDirForGame.rfind(pfx, 0) == 0) agentDirForGame = agentDirForGame.substr(pfx.size());

                            std::lock_guard<std::mutex> l(g_hkMu);
                            g_hkDir = d;
                            g_hkOutOff = 0;
                            WriteLine(clientFd, "[DIAG] agent channel: " + d + " (" + std::to_string(made) +
                                                "/3 files" + (why.empty() ? "" : ", " + why) + ")");
                        }
                        system(("cat '" + src + "' > '" + dst + "' 2>/dev/null; chmod 755 '" + dst + "'").c_str());
                        if (gameUid) {
                            chown(dst.c_str(), gameUid, gameUid);
                        } else {
                            system(("u=$(stat -c %u /data/data/" + pkg + " 2>/dev/null); [ -n \"$u\" ] && chown $u:$u '" + dst + "' 2>/dev/null").c_str());
                        }
                        
                        system(("chcon --reference=$(ls '" + dst.substr(0, dst.rfind('/')) + "'/*.so 2>/dev/null | head -1) '" + dst + "' 2>/dev/null || "
                                "chcon u:object_r:apk_data_file:s0 '" + dst + "' 2>/dev/null").c_str());
                        WriteLine(clientFd, "[DIAG] agent placed at: " + dst);
                        if (stat(dst.c_str(), &st) != 0 || st.st_size == 0) {
                            WriteLine(clientFd, "ERR cannot put the agent where the game can read it");
                        } else {
                            MemoryIO mem;
                            std::string err;
                            if (!mem.Attach(pid)) {
                                WriteLine(clientFd, "ERR cannot attach to pid " + std::to_string(pid));
                            } else if (!PtraceInjectLibrary(mem, pid, dst, err, agentDirForGame)) {
                                WriteLine(clientFd, "ERR " + err);
                            } else {
                                WriteLine(clientFd, "agent injected into pid " + std::to_string(pid) + " (no restart needed)");
                                
                                if (!err.empty()) WriteLine(clientFd, err);
                            }
                            
                            {
                                std::string info = "[DIAG] staged agent: ";
                                if (FILE* pp = popen(("ls -lZ '" + dst + "' 2>&1").c_str(), "r")) {
                                    char b[512];
                                    if (fgets(b, sizeof(b), pp)) info += b;
                                    pclose(pp);
                                }
                                while (!info.empty() && (info.back() == '\n' || info.back() == '\r')) info.pop_back();
                                if (gameUid) info += " (game uid=" + std::to_string(gameUid) + ")";
                                WriteLine(clientFd, info);
                            }
                            mem.Detach();
                        }
                    }
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_BOOTLOG") {
            
            
            
            WriteLine(clientFd, "OK");
            std::string best;
            time_t bestAt = 0;
            {
                std::vector<std::string> cands;
                if (!g_hkPkg.empty()) {
                    cands.push_back("/data/data/" + g_hkPkg + "/ggagent/boot.txt");
                    cands.push_back("/data/user/0/" + g_hkPkg + "/ggagent/boot.txt");
                    cands.push_back("/data/data/" + g_hkPkg + "/ggagent_boot.txt");
                }
                cands.push_back("/data/local/tmp/ggagent_boot.txt");
                for (const std::string& c : cands) {
                    struct stat bs{};
                    if (stat(c.c_str(), &bs) != 0 || bs.st_size == 0) continue;
                    if (best.empty() || bs.st_mtime >= bestAt) { best = c; bestAt = bs.st_mtime; }
                }
            }
            if (!best.empty()) {
                
                
                std::vector<std::string> lines;
                if (FILE* f = fopen(best.c_str(), "r")) {
                    char b[512];
                    while (fgets(b, sizeof(b), f)) {
                        std::string l = b;
                        while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
                        if (!l.empty()) lines.push_back(l);
                    }
                    fclose(f);
                }
                size_t from = 0;
                for (size_t i = lines.size(); i-- > 0;)
                    if (lines[i].find("gg_agent_start called") != std::string::npos ||
                        lines[i].find("GgAgentInit called") != std::string::npos) { from = i; break; }
                for (size_t i = from; i < lines.size(); ++i) WriteLine(clientFd, lines[i]);
            } else {
                WriteLine(clientFd, "(the agent wrote nothing: its constructor never ran)");
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_SEND") {
            std::string rest;
            std::getline(iss, rest);
            while (!rest.empty() && rest.front() == ' ') rest.erase(rest.begin());
            std::lock_guard<std::mutex> hl(g_hkMu);
            if (g_hkDir.empty()) {
                WriteLine(clientFd, "ERR agent not prepared");
            } else {
                FILE* f = fopen((g_hkDir + "/cmd").c_str(), "a");
                if (!f) {
                    WriteLine(clientFd, "ERR cannot open the agent command file");
                } else {
                    fputs((rest + "\n").c_str(), f);
                    fclose(f);
                    WriteLine(clientFd, "OK");
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_POLL") {
            std::lock_guard<std::mutex> hl(g_hkMu);
            if (g_hkDir.empty()) {
                WriteLine(clientFd, "ERR agent not prepared");
            } else {
                std::string data;
                if (FILE* f = fopen((g_hkDir + "/out").c_str(), "rb")) {
                    fseek(f, 0, SEEK_END);
                    const long size = ftell(f);
                    if (size < static_cast<long>(g_hkOutOff)) g_hkOutOff = 0; 
                    fseek(f, static_cast<long>(g_hkOutOff), SEEK_SET);
                    char buf[4096];
                    size_t n;
                    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.append(buf, n);
                    fclose(f);
                }
                const size_t last = data.rfind('\n');
                WriteLine(clientFd, "OK");
                if (last != std::string::npos) {
                    g_hkOutOff += last + 1;
                    std::istringstream ls(data.substr(0, last));
                    std::string l;
                    while (std::getline(ls, l)) if (!l.empty()) WriteLine(clientFd, l);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_READSTR") {
            
            std::string hexAddr;
            iss >> hexAddr;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                const uint64_t a = strtoull(hexAddr.c_str(), nullptr, 16);
                int32_t len = 0;
                std::string text;
                if (a < 0x1000 || g_ctx->ReadBytesPartial(a + 0x10, &len, 4) != 4) {
                    text = "";
                } else if (len < 0 || len > 2000) {
                    text = "<" + std::to_string(len) + ">";
                } else if (len > 0) {
                    std::vector<uint16_t> u(len);
                    const size_t got = g_ctx->ReadBytesPartial(a + 0x14, u.data(), static_cast<size_t>(len) * 2) / 2;
                    for (size_t i = 0; i < got; ++i) {
                        const uint16_t c = u[i];
                        if (c < 0x20) text += ' ';
                        else if (c < 0x80) text += static_cast<char>(c);
                        else if (c < 0x800) { text += static_cast<char>(0xC0 | (c >> 6)); text += static_cast<char>(0x80 | (c & 0x3F)); }
                        else { text += static_cast<char>(0xE0 | (c >> 12)); text += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); text += static_cast<char>(0x80 | (c & 0x3F)); }
                    }
                }
                WriteLine(clientFd, "OK");
                WriteLine(clientFd, text);
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "HK_WRITESTR") {
            
            
            std::string hexField, text;
            iss >> hexField;
            std::getline(iss, text);
            while (!text.empty() && text.front() == ' ') text.erase(text.begin());
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else {
                const uint64_t field = strtoull(hexField.c_str(), nullptr, 16);
                uint64_t obj = 0;
                int32_t len = 0;
                std::vector<uint16_t> u16;
                for (size_t i = 0; i < text.size();) { 
                    const unsigned char c = static_cast<unsigned char>(text[i]);
                    if (c < 0x80) { u16.push_back(c); i += 1; }
                    else if ((c & 0xE0) == 0xC0 && i + 1 < text.size()) { u16.push_back(((c & 0x1F) << 6) | (text[i + 1] & 0x3F)); i += 2; }
                    else if ((c & 0xF0) == 0xE0 && i + 2 < text.size()) { u16.push_back(((c & 0x0F) << 12) | ((text[i + 1] & 0x3F) << 6) | (text[i + 2] & 0x3F)); i += 3; }
                    else { u16.push_back('?'); i += 1; }
                }
                if (g_ctx->ReadBytesPartial(field, &obj, 8) != 8 || obj < 0x1000 || g_ctx->ReadBytesPartial(obj + 0x10, &len, 4) != 4 || len < 0 || len > 100000) {
                    WriteLine(clientFd, "ERR the field does not hold a string object");
                } else if (static_cast<int32_t>(u16.size()) > len) {
                    WriteLine(clientFd, "ERR new text is longer than the current string (" + std::to_string(len) + " chars)");
                } else {
                    const int32_t n = static_cast<int32_t>(u16.size());
                    u16.push_back(0);
                    if (!g_ctx->WriteBytes(obj + 0x14, u16.data(), u16.size() * 2) || !g_ctx->WriteBytes(obj + 0x10, &n, 4)) {
                        WriteLine(clientFd, "ERR write failed");
                    } else {
                        WriteLine(clientFd, "OK");
                        WriteLine(clientFd, "string written");
                    }
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "READ_MEM") {
            std::string hexAddr;
            size_t n = 0;
            iss >> hexAddr >> n;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else if (n == 0 || n > 4096) {
                WriteLine(clientFd, "ERR bad length");
            } else {
                std::vector<uint8_t> buf(n);
                const size_t got = g_ctx->ReadBytesPartial(strtoull(hexAddr.c_str(), nullptr, 16), buf.data(), n);
                if (got == 0) {
                    WriteLine(clientFd, "ERR memory not readable at that address");
                } else {
                    static const char* d = "0123456789abcdef";
                    std::string hex;
                    for (size_t i = 0; i < got; ++i) { hex += d[buf[i] >> 4]; hex += d[buf[i] & 15]; }
                    WriteLine(clientFd, "OK");
                    WriteLine(clientFd, hex);
                }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "WRITE_MEM") {
            std::string hexAddr, hex;
            iss >> hexAddr >> hex;
            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
            } else if (hex.empty() || hex.size() % 2 != 0 || hex.size() > 128) {
                WriteLine(clientFd, "ERR bad data");
            } else {
                std::vector<uint8_t> bytes;
                auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
                bool ok = true;
                for (size_t i = 0; i < hex.size(); i += 2) {
                    const int a = nib(hex[i]), b = nib(hex[i + 1]);
                    if (a < 0 || b < 0) { ok = false; break; }
                    bytes.push_back(static_cast<uint8_t>(a * 16 + b));
                }
                if (!ok) WriteLine(clientFd, "ERR bad hex");
                else if (!g_ctx->WriteBytes(strtoull(hexAddr.c_str(), nullptr, 16), bytes.data(), bytes.size())) WriteLine(clientFd, "ERR write failed");
                else { WriteLine(clientFd, "OK"); WriteLine(clientFd, "written " + std::to_string(bytes.size()) + " byte(s)"); }
            }
            WriteLine(clientFd, "END");

        } else if (cmd == "DUMP_ALL") {
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            std::string outPath;
            iss >> outPath;
            if (outPath.empty()) outPath = "/sdcard/Download/dump.cs";

            if (!g_ctx) {
                WriteLine(clientFd, "ERR not attached");
                WriteLine(clientFd, "END");
                continue;
            }

            WriteLine(clientFd, "OK");

            
            
            std::string stagedFor;
            
            const bool memOnly = (outPath == "-");
            if (g_dumpCacheOwner != g_ctx.get()) { g_dumpCache.clear(); g_dumpFullText.clear(); g_dumpFullReady = false; g_dumpCacheOwner = g_ctx.get(); }
            FILE* f = memOnly ? nullptr : fopen(outPath.c_str(), "w");
            
            
            
            
            if (!f && !memOnly) {
                
                
                stagedFor = outPath;
                outPath = "/data/local/tmp/ggnative_dump_staged.cs";
                WriteLine(clientFd, "[DIAG] '" + stagedFor + "' not writable here (errno=" +
                                     std::to_string(errno) + ") — staging via " + outPath +
                                     ", the app will copy it there when the dump finishes");
                f = fopen(outPath.c_str(), "w");
            }
            if (!f && !memOnly) {
                WriteLine(clientFd, "ERR failed to open " + outPath + " for writing (errno=" +
                                     std::to_string(errno) + ", storage groups " +
                                     (g_storageGroupsOk ? "joined" : "NOT joined") + ")");
                WriteLine(clientFd, "END");
                continue;
            }

            if (g_dumpFullReady && g_dumpCacheOwner == g_ctx.get()) {
                
                WriteLine(clientFd, "PROGRESS 60");
                if (f) { fwrite(g_dumpFullText.data(), 1, g_dumpFullText.size(), f); fclose(f); }
                if (!stagedFor.empty()) {
                    WriteLine(clientFd, "STAGED " + outPath + " " + stagedFor);
                    WriteLine(clientFd, "[DIAG] not writable from the daemon — asking the app to copy");
                }
                WriteLine(clientFd, "PROGRESS 100");
                WriteLine(clientFd, "[DIAG] Done: dump taken from the data already loaded in memory (" + std::to_string(g_dumpFullText.size() >> 10) + " KB) -> " + outPath);
                WriteLine(clientFd, "END");
                continue;
            }
            g_dumpFullText.clear();
            g_dumpFullReady = false;
            WriteLine(clientFd, "[DIAG] Building class index...");
            const auto& index = g_ctx->BuildClassIndex(false);
            WriteLine(clientFd, "[DIAG] " + g_ctx->classIndexDiag_);
            WriteLine(clientFd, "PROGRESS 4");
            g_ctx->RefreshHandleIndex();
            g_ctx->ResetParameterSolveBudget();
            if (!g_ctx->handleIndexDiag_.empty())
                WriteLine(clientFd, "[DIAG] " + g_ctx->handleIndexDiag_);

            
            
            
            
            
            
            
            
            
            
            
            
            
            
            if (!g_ctx->ParameterNamesCalibrated()) {
                WriteLine(clientFd, "[DIAG] Warming up parameter-name calibration...");
                size_t warmed = 0;
                const auto warmStart = std::chrono::steady_clock::now();
                
                
                
                std::vector<Il2CppContext::ClassIndexEntry> warmOrder;
                warmOrder.reserve(index.size());
                for (const auto& e : index)
                    if (e.imageName.find("Assembly-CSharp") != std::string::npos) warmOrder.push_back(e);
                for (const auto& e : index)
                    if (e.imageName.find("Assembly-CSharp") == std::string::npos) warmOrder.push_back(e);
                for (const auto& entry : warmOrder) {
                    
                    
                    if (g_ctx->ParameterNamesCalibrated() && g_ctx->ParameterNamesWork()) break;
                    auto clsOpt = g_ctx->FindClassByAddress(entry.classAddress);
                    if (!clsOpt) continue;
                    try {
                        g_ctx->GetClassMethods(*clsOpt);
                    } catch (...) {
                        continue;
                    }
                    
                    
                    
                    
                    
                    
                    
                    
                    if (warmed % 8 == 0)
                        WriteLine(clientFd, "PROGRESS " + std::to_string(4 + static_cast<int>(16 * std::min<size_t>(warmed, 400) / 400)));
                    if (++warmed >= 400) break;
                    
                    
                    if (std::chrono::steady_clock::now() - warmStart > std::chrono::seconds(25)) break;

                }
                WriteLine(clientFd, g_ctx->ParameterNamesCalibrated()
                    ? "[DIAG] Parameter names calibrated after " + std::to_string(warmed) + " class(es) — " + g_ctx->parameterTableDiag_
                    : "[DIAG] Parameter-name calibration did not succeed after " + std::to_string(warmed) +
                      " class(es) — dump will use argN placeholders [" + g_ctx->ParameterSolversDiag() + "] (" +
                      (g_ctx->parameterTableDiag_.empty()
                           
                           
                           ? "solve never ran: stringTable=" +
                                 std::string(g_ctx->StringTableCalibrated() ? "ok" : "NOT calibrated") +
                                 ", multi-param anchors=" + std::to_string(g_ctx->MultiParamAnchorCount()) +
                                 ", method groups=" + std::to_string(g_ctx->MethodGroupCount())
                           : g_ctx->parameterTableDiag_) +
                      (g_ctx->decryptedGlobalsDiag_.empty() ? "" : "; " + g_ctx->decryptedGlobalsDiag_) + ")");
            }

            WriteLine(clientFd, "[DIAG] Dumping " + std::to_string(index.size()) + " classes to " + outPath);

            
            
            
            
            std::vector<ClassInfo> classes;
            std::map<int32_t, std::string> images; 
            std::map<uint64_t, int32_t> imgStart;  
            {
                
                
                
                std::set<std::pair<uint64_t, uint32_t>> seen;
                
                
                
                const auto prepStart = std::chrono::steady_clock::now();
                auto lastPrepReport = prepStart;
                size_t prepDone = 0;
                for (const auto& entry : index) {
                    if (++prepDone % 64 == 0) {
                        const auto now = std::chrono::steady_clock::now();
                        if (now - lastPrepReport >= std::chrono::seconds(2)) {
                            lastPrepReport = now;
                            WriteLine(clientFd, "[DIAG] ...resolving classes " + std::to_string(prepDone) + "/" +
                                                std::to_string(index.size()));
                        }
                    }
                    auto clsOpt = g_ctx->FindClassByAddress(entry.classAddress);
                    if (!clsOpt) continue;
                    const auto& c = *clsOpt;
                    if (!c.className.empty() && c.className.back() == ']') continue;
                    const uint64_t img = g_ctx->ClassImageAddr(c.classAddress);
                    if ((c.token >> 24) == 0x02 && !seen.insert({img, c.token}).second) continue;
                    if (!imgStart.count(img)) {
                        Il2CppContext::ImageMeta im;
                        bool ok = g_ctx->GetImageMeta(img, im);
                        imgStart[img] = ok ? im.typeStart : -1;
                        if (ok) images.emplace(im.typeStart, im.name);
                    }
                    classes.push_back(c);
                }
                
                
                std::stable_sort(classes.begin(), classes.end(), [&](const ClassInfo& a, const ClassInfo& b) {
                    const bool ka = imgStart[g_ctx->ClassImageAddr(a.classAddress)] >= 0;
                    const bool kb = imgStart[g_ctx->ClassImageAddr(b.classAddress)] >= 0;
                    if (ka != kb) return ka;
                    if (!ka && a.imageName != b.imageName) return a.imageName < b.imageName;
                    return a.typeDefIndex < b.typeDefIndex;
                });
                const auto prepMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - prepStart).count();
                WriteLine(clientFd, "PROGRESS 26");
                WriteLine(clientFd, "[DIAG] Class resolve pass: " + std::to_string(classes.size()) + " kept of " +
                                    std::to_string(index.size()) + " in " + std::to_string(prepMs) + "ms");
            }
            {
                std::ostringstream hdr;
                hdr << "// Generated by Arcuma\n";
                hdr << "// Classes: " << classes.size() << "\n";
                int n = 0;
                for (const auto& [start, name] : images)
                    hdr << "// Image " << n++ << ": " << name << " - " << start << "\n";
                std::string h = hdr.str();
                if (f) fwrite(h.data(), 1, h.size(), f);
                g_dumpFullText += h;
            }

            
            
            
            
            std::map<int32_t, int> imageNo;
            { int n = 0; for (const auto& kv : images) imageNo[kv.first] = n++; }
            uint64_t curImage = ~0ull;

            size_t dumped = 0, failed = 0, emptyBodies = 0, emptyPseudo = 0, emptyLazy = 0, emptyZero = 0;
            const auto writeStart = std::chrono::steady_clock::now();
            auto lastProgress = writeStart;
            auto lastPct = writeStart;
            for (const auto& cls : classes) {
                const uint64_t img = g_ctx->ClassImageAddr(cls.classAddress);
                if (img != curImage) {
                    curImage = img;
                    const int32_t start = imgStart[img];
                    std::string mark = start >= 0
                        ? "\n// Image " + std::to_string(imageNo[start]) + ": " + images[start] + " - " + std::to_string(start) + "\n"
                        : "\n// Image ?: " + cls.imageName + "\n";
                    if (f) fwrite(mark.data(), 1, mark.size(), f);
                    g_dumpFullText += mark;
                }
                std::string dump;
                try {
                    dump = g_ctx->DumpClassAsCSharp(cls, true);
                } catch (...) {
                    ++failed;
                    continue;
                }
                
                if (dump.size() > 3 && dump.compare(dump.size() - 3, 3, "{}\n") == 0) {
                    ++emptyBodies;
                    const std::string ed = g_ctx->EmptyClassDiag(cls);
                    size_t& cnt = ed[0] == 'P' ? emptyPseudo : ed[0] == 'L' ? emptyLazy : emptyZero;
                    if (++cnt <= (ed[0] == 'P' ? 0u : 4u)) WriteLine(clientFd, "[DIAG] empty class " + ed);
                }
                if (f) fwrite(dump.data(), 1, dump.size(), f); 
                g_dumpCache[cls.classAddress] = dump;
                g_dumpFullText += dump;
                ++dumped;

                
                
                auto now = std::chrono::steady_clock::now();
                if (now - lastPct > std::chrono::milliseconds(400)) {
                    lastPct = now;
                    WriteLine(clientFd, "PROGRESS " + std::to_string(26 + static_cast<int>(74 * dumped / std::max<size_t>(1, classes.size()))));
                }
                if (now - lastProgress > std::chrono::milliseconds(2000)) {
                    WriteLine(clientFd, "[DIAG] ...dumped " + std::to_string(dumped) + "/" +
                                         std::to_string(classes.size()) + " (" + std::to_string(failed) + " failed)");
                    lastProgress = now;
                }
            }
            if (f) fclose(f);
            g_dumpFullReady = true;

            
            
            
            
            if (!stagedFor.empty()) {
                const size_t slash = stagedFor.find_last_of('/');
                const std::string dstDir = slash == std::string::npos ? "/" : stagedFor.substr(0, slash);
                const std::string inner =
                    "mkdir -p \"" + dstDir + "\" && cat \"" + outPath + "\" > \"" + stagedFor + "\"";
                
                const std::string attempts[] = {
                    "su -c '" + inner + "' 2>/dev/null",
                    "sh -c '" + inner + "' 2>/dev/null",
                };
                
                
                
                (void)attempts;
                WriteLine(clientFd, "STAGED " + outPath + " " + stagedFor);
                WriteLine(clientFd, "[DIAG] not writable from the daemon — asking the app to copy");
            }

            const auto writeMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - writeStart).count();
            WriteLine(clientFd, "[DIAG] Done: " + std::to_string(dumped) + " classes written, " +
                                 std::to_string(failed) + " failed/skipped in " + std::to_string(writeMs) +
                                 "ms -> " + outPath);
            WriteLine(clientFd, "[DIAG] classes with an empty body: " + std::to_string(emptyBodies) + " of " + std::to_string(dumped) +
                                 " (P no TypeDef/generic parameter or pointer: " + std::to_string(emptyPseudo) +
                                 ", L members not created yet by the game: " + std::to_string(emptyLazy) +
                                 ", Z real class without members: " + std::to_string(emptyZero) + ")");
            WriteLine(clientFd, "[DIAG] " + g_ctx->MetadataLayoutDiag());
            if (!g_ctx->rawFieldDiag_.empty()) WriteLine(clientFd, "[DIAG] " + g_ctx->rawFieldDiag_);
            WriteLine(clientFd, "[DIAG] parameter names: " + std::to_string(g_ctx->paramMethodsNamed_) + " method(s) with real names, " +
                                 std::to_string(g_ctx->paramMethodsArg_) + " still argN (" +
                                 (g_ctx->ParameterNamesCalibrated() ? "table found" : "NO table found") + ")");
            WriteLine(clientFd, "[DIAG] time spent (inclusive, calls nest):" + g_ctx->TimingReport());
            if (!g_ctx->fieldOffsetsDiag_.empty())
                WriteLine(clientFd, "[DIAG] " + g_ctx->fieldOffsetsDiag_);
            if (!g_ctx->decryptedGlobalsDiag_.empty())
                WriteLine(clientFd, "[DIAG] " + g_ctx->decryptedGlobalsDiag_);
            WriteLine(clientFd, "END");

        } else {
            WriteLine(clientFd, "ERR unknown command: " + cmd);
            WriteLine(clientFd, "END");
        }
    }
}

#include <csignal>

int main() {
    signal(SIGPIPE, SIG_IGN);

    
    
    
    
    
    
    
    const gid_t storageGroups[] = {1015, 1023, 1078, 9997};
    g_storageGroupsOk = setgroups(sizeof(storageGroups) / sizeof(storageGroups[0]), storageGroups) == 0;

    int serverFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (serverFd < 0) return 1;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    
    
    addr.sun_path[0] = '\0';
    strncpy(addr.sun_path + 1, ipc::kSocketName, sizeof(addr.sun_path) - 2);
    socklen_t addrLen = sizeof(addr.sun_family) + 1 + strlen(ipc::kSocketName);

    if (bind(serverFd, reinterpret_cast<sockaddr*>(&addr), addrLen) != 0) {
        return 2; 
    }
    if (listen(serverFd, 32) != 0) return 3;

    while (true) {
        int clientFd = accept(serverFd, nullptr, nullptr);
        if (clientFd < 0) continue;
        
        
        char peek[16] = {0};
        const ssize_t pn = recv(clientFd, peek, sizeof(peek) - 1, MSG_PEEK);
        const bool relay = pn >= 7 && (strncmp(peek, "HK_SEND", 7) == 0 || strncmp(peek, "HK_POLL", 7) == 0 ||
                                       strncmp(peek, "HK_PREPARE", 10) == 0);
        if (relay) {
            std::thread([clientFd]() { HandleClient(clientFd); close(clientFd); }).detach();
            continue;
        }
        HandleClient(clientFd);
        close(clientFd);
    }
}
