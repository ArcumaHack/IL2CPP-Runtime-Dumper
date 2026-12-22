#include "ptrace_inject.h"

#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <elf.h>
#include <dlfcn.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cinttypes>
#include <vector>
#include <fstream>
#include <sstream>
#include <dirent.h>
#include <algorithm>
#include <csignal>
#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>

namespace {

#if defined(__aarch64__)


std::vector<pid_t> ThreadsOf(pid_t pid) {
    std::vector<pid_t> out;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            const pid_t t = static_cast<pid_t>(atoi(e->d_name));
            if (t > 0) out.push_back(t);
        }
        closedir(d);
    }
    return out;
}


char ThreadState(pid_t tid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", tid);
    std::ifstream f(path);
    std::string line;
    if (!std::getline(f, line)) return '?';
    const size_t close = line.rfind(')');
    if (close == std::string::npos || close + 2 >= line.size()) return '?';
    return line[close + 2];
}

struct Regs {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

bool GetRegs(pid_t tid, Regs& r) {
    iovec io{&r, sizeof(r)};
    return ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &io) == 0;
}

bool SetRegs(pid_t tid, const Regs& r) {
    iovec io{const_cast<Regs*>(&r), sizeof(r)};
    return ptrace(PTRACE_SETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &io) == 0;
}


uint64_t RemoteModuleBase(pid_t pid, const char* nameContains) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        if (line.find(nameContains) == std::string::npos) continue;
        
        const uint64_t start = strtoull(line.c_str(), nullptr, 16);
        if (start) return start;
    }
    return 0;
}


uint64_t LocalModuleBase(const char* nameContains) {
    std::ifstream f("/proc/self/maps");
    std::string line;
    while (std::getline(f, line)) {
        if (line.find(nameContains) == std::string::npos) continue;
        const uint64_t start = strtoull(line.c_str(), nullptr, 16);
        if (start) return start;
    }
    return 0;
}



uint64_t RemoteSymbol(pid_t pid, const char* lib, void* localFn) {
    if (!localFn) return 0;
    const uint64_t localBase = LocalModuleBase(lib);
    const uint64_t remoteBase = RemoteModuleBase(pid, lib);
    if (!localBase || !remoteBase) return 0;
    return remoteBase + (reinterpret_cast<uint64_t>(localFn) - localBase);
}


std::string RemoteReadStr(pid_t pid, uint64_t addr, size_t maxLen = 256) {
    if (!addr) return {};
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return {};
    std::string out;
    out.resize(maxLen);
    ssize_t n = pread(fd, out.data(), maxLen, static_cast<off_t>(addr));
    close(fd);
    if (n <= 0) return {};
    const size_t z = out.find('\0');
    out.resize(z == std::string::npos ? static_cast<size_t>(n) : z);
    return out;
}





constexpr uint64_t kReturnTrap = 0x0000'7000'DEAD'0000ull;

// Runs fn(args...) inside the stopped target and returns x0. The target is left exactly as it was.
//
// A fatal signal delivered to ANY thread kills the whole process ("death from signal will happen on
// ALL tracees within multi-threaded process" - linux ptrace docs), so while our call is in flight we
// must never let a signal through: every stop is swallowed with signal 0, and the trap that ends the
// call is swallowed too. Letting the game's own SIGSEGV handler see our return fault is exactly what

bool RemoteCall(MemoryIO& mem, pid_t pid, uint64_t fn, const uint64_t* args, int nargs, uint64_t& ret, std::string& error) {
    Regs saved{};
    if (!GetRegs(pid, saved)) { error = "cannot read the game's registers"; return false; }
    Regs r = saved;
    for (int i = 0; i < nargs && i < 8; ++i) r.x[i] = args[i];
    r.pc = fn;
    r.x[30] = kReturnTrap;                  
    r.sp = (saved.sp - 0x400) & ~0xFull;    
    if (!SetRegs(pid, r)) { error = "cannot set the game's registers"; return false; }

    if (ptrace(PTRACE_CONT, pid, nullptr, nullptr) != 0) {
        SetRegs(pid, saved);
        error = "cannot resume the game";
        return false;
    }
    int status = 0;
    bool done = false;
    bool faulted = false;
    Regs after{};
    for (int i = 0; i < 2000; ++i) { 
        const pid_t w = waitpid(pid, &status, WNOHANG | __WALL);
        if (w == pid && WIFSTOPPED(status)) {
            const int sig = WSTOPSIG(status);
            if (!GetRegs(pid, after)) break;
            
            if (sig == SIGSEGV && (after.pc & ~0xFFFull) == (kReturnTrap & ~0xFFFull)) { done = true; break; }
            if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) {
                
                
                faulted = true;
                break;
            }
            
            
            ptrace(PTRACE_CONT, pid, nullptr, nullptr);
            continue;
        }
        if (w < 0 && errno != ECHILD) break;
        usleep(5000);
    }
    SetRegs(pid, saved); 
    if (faulted) {
        char b[192];
        snprintf(b, sizeof(b), "the call crashed inside the game (pc=0x%" PRIx64 ")", after.pc);
        error = b;
        return false;
    }
    if (!done) {
        char b[192];
        snprintf(b, sizeof(b), "the call never returned (pc=0x%" PRIx64 ", the thread was probably parked in a syscall)", after.pc);
        error = b;
        return false;
    }
    ret = after.x[0];
    return true;
}

#endif  

}  

bool PtraceInjectLibrary(MemoryIO& mem, pid_t pid, const std::string& soPath, std::string& error,
                         const std::string& channelDir) {
#if !defined(__aarch64__)
    (void)mem; (void)pid; (void)soPath; (void)channelDir;
    error = "injection needs the 64-bit build of the daemon";
    return false;
#else
    if (pid <= 0) { error = "no process"; return false; }

    
    
    void* localDlopen = dlsym(RTLD_DEFAULT, "__loader_dlopen");
    const char* which = "__loader_dlopen";
    if (!localDlopen) { localDlopen = reinterpret_cast<void*>(&dlopen); which = "dlopen"; }
    const uint64_t remoteDlopen = RemoteSymbol(pid, "/linker64", localDlopen);
    if (!remoteDlopen) { error = "linker64 is not mapped in the game (is it a 32-bit game?)"; return false; }

    
    
    std::vector<pid_t> tids = ThreadsOf(pid);
    std::sort(tids.begin(), tids.end(), [](pid_t a, pid_t b) { return a > b; }); 
    std::vector<pid_t> order;
    for (pid_t t : tids) if (ThreadState(t) == 'R') order.push_back(t);
    for (pid_t t : tids) if (ThreadState(t) == 'S') order.push_back(t);
    if (order.empty()) order.push_back(pid);

    if (!mem.EnsurePtraceAttachStopped()) { error = "cannot stop the game (ptrace attach failed)"; return false; }

    
    
    
    
    uint64_t caller = RemoteModuleBase(pid, "libil2cpp.so");
    if (!caller) caller = RemoteModuleBase(pid, "libunity.so");
    if (!caller) caller = RemoteModuleBase(pid, "libmain.so");
    if (!caller) {
        Regs cur{};
        if (GetRegs(pid, cur)) caller = cur.pc;   
    }

    
    
    
    
    const uint64_t remoteMmap = RemoteSymbol(pid, "/libc.so", reinterpret_cast<void*>(&mmap));
    if (!remoteMmap) { error = "libc.so is not mapped in the game"; mem.Detach(); return false; }
    const uint64_t remoteMunmap = RemoteSymbol(pid, "/libc.so", reinterpret_cast<void*>(&munmap));

    uint64_t handle = 0;
    uint64_t scratch = 0;
    bool ok = false;
    bool callSucceeded = false; 
    std::string lastErr;
    pid_t successTid = pid; 
    bool tidAttached = false; 
    for (size_t i = 0; i < order.size() && i < 12; ++i) {
        const pid_t tid = order[i];
        bool attached = false;
        if (tid != pid) {
            if (ptrace(PTRACE_ATTACH, tid, nullptr, nullptr) != 0) continue;
            int st = 0;
            bool got = false;
            for (int k = 0; k < 200; ++k) {
                if (waitpid(tid, &st, WNOHANG | __WALL) == tid) { got = true; break; }
                usleep(5000);
            }
            if (!got) { ptrace(PTRACE_DETACH, tid, nullptr, nullptr); continue; }
            attached = true;
        }
        
        const uint64_t mmapArgs[6] = {0, 4096,
                                      static_cast<uint64_t>(PROT_READ | PROT_WRITE),
                                      static_cast<uint64_t>(MAP_PRIVATE | MAP_ANONYMOUS),
                                      static_cast<uint64_t>(-1), 0};
        scratch = 0;
        if (!RemoteCall(mem, tid, remoteMmap, mmapArgs, 6, scratch, error) ||
            !scratch || scratch > 0xFFFFFFFFFFFFULL) {
            if (attached) ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
            lastErr = error.empty() ? "remote mmap failed" : error;
            scratch = 0;
            continue;
        }
        
        if (!mem.Write(scratch, soPath.c_str(), soPath.size() + 1)) {
            if (remoteMunmap) { uint64_t u = 0; std::string d; const uint64_t ua[2] = {scratch, 4096}; RemoteCall(mem, tid, remoteMunmap, ua, 2, u, d); }
            if (attached) ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
            lastErr = "cannot write the library path into the game";
            scratch = 0;
            continue;
        }
        const uint64_t args[3] = {scratch, static_cast<uint64_t>(RTLD_NOW), caller};
        ok = RemoteCall(mem, tid, remoteDlopen, args, 3, handle, error);
        if (ok && handle) {
            
            successTid = tid;
            tidAttached = attached;
            break;
        }
        if (ok) callSucceeded = true;
        lastErr = error;
        ok = false;
        if (remoteMunmap) { uint64_t u = 0; std::string d; const uint64_t ua[2] = {scratch, 4096}; RemoteCall(mem, tid, remoteMunmap, ua, 2, u, d); }
        if (attached) ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        scratch = 0;
    }
    if (!ok && !lastErr.empty()) {
        error = lastErr;
        if (callSucceeded) error = std::string(which) + " returned 0 (the game's linker refused the library)";
        error += " (tried " + std::to_string(std::min<size_t>(order.size(), 12)) + " thread(s))";
    }
    
    
    
    if (ok && handle) {
        
        
        
        
        
        
        
        
        void* localDlsym = dlsym(RTLD_DEFAULT, "__loader_dlsym");
        int dlsymArgc = 3;
        if (!localDlsym) { localDlsym = reinterpret_cast<void*>(&dlsym); dlsymArgc = 2; }
        const uint64_t remoteDlsym = RemoteSymbol(pid, "/linker64", localDlsym);
        if (!remoteDlsym) {
            error = "[start] dlsym not found in the game's linker";
        } else {
            const char symName[] = "gg_agent_start";
            const uint64_t symAddr = scratch + 2048;   
            if (!mem.Write(symAddr, symName, sizeof(symName))) {
                error = "[start] cannot write the symbol name into the game";
            } else {
                const uint64_t dsArgs[3] = {handle, symAddr, caller};
                uint64_t fnAddr = 0;
                std::string why;
                if (!RemoteCall(mem, successTid, remoteDlsym, dsArgs, dlsymArgc, fnAddr, why)) {
                    error = "[start] the dlsym call failed: " + why;
                } else if (!fnAddr) {
                    error = "[start] gg_agent_start is not exported by the agent";
                } else {
                    
                    
                    const uint64_t agentBase = RemoteModuleBase(pid, "libggagent.so");
                    char w[160];
                    snprintf(w, sizeof(w), "[start] gg_agent_start=0x%" PRIx64 " agentBase=0x%" PRIx64,
                             fnAddr, agentBase);
                    error = w;
                    if (!agentBase || fnAddr < agentBase || fnAddr - agentBase > 0x4000000ull) {
                        error += " - NOT inside the agent, refusing to call it";
                    } else {
                        
                        
                        if (!channelDir.empty()) {
                            const uint64_t dirAddr = scratch + 2560;
                            if (mem.Write(dirAddr, channelDir.c_str(), channelDir.size() + 1)) {
                                const char setName[] = "gg_agent_set_dir";
                                const uint64_t setAddr = scratch + 3072;
                                if (mem.Write(setAddr, setName, sizeof(setName))) {
                                    const uint64_t sArgs[3] = {handle, setAddr, caller};
                                    uint64_t setFn = 0;
                                    std::string d2;
                                    if (RemoteCall(mem, successTid, remoteDlsym, sArgs, dlsymArgc, setFn, d2) &&
                                        setFn >= agentBase && setFn - agentBase <= 0x4000000ull) {
                                        uint64_t u = 0;
                                        const uint64_t dArgs[1] = {dirAddr};
                                        RemoteCall(mem, successTid, setFn, dArgs, 1, u, d2);
                                    }
                                }
                            }
                        }
                        uint64_t unused = 0;
                        if (!RemoteCall(mem, successTid, fnAddr, nullptr, 0, unused, why))
                            error += " - did not return: " + why;
                        else
                            error += " - ran";
                    }
                }
            }
        }
    }
    
    if (scratch && remoteMunmap) {
        uint64_t u = 0; std::string d;
        const uint64_t ua[2] = {scratch, 4096};
        RemoteCall(mem, successTid, remoteMunmap, ua, 2, u, d);
    }
    
    if (tidAttached) ptrace(PTRACE_DETACH, successTid, nullptr, nullptr);
    ptrace(PTRACE_CONT, pid, nullptr, nullptr);

    
    
    
    if (ok && handle) {
        mem.Detach();                 
        usleep(50000);
        
        
        
        const bool sent = syscall(SYS_tgkill, pid, successTid, SIGUSR1) == 0;
        error += sent ? " / signalled" : " / could not signal the agent";
    }
    return ok && handle != 0;
#endif
}
