#include "zygote_hook.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <dirent.h>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>
#include <vector>
#include <cerrno>

namespace {

std::vector<pid_t> FindZygotePids() {
    
    
    
    std::vector<pid_t> result;
    DIR* proc = opendir("/proc");
    if (!proc) return result;
    struct dirent* entry;
    while ((entry = readdir(proc)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        pid_t pid = atoi(entry->d_name);
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
        FILE* f = fopen(path, "r");
        if (!f) continue;
        char buf[64] = {0};
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        if (n == 0) continue;
        if (strcmp(buf, "zygote64") == 0 || strcmp(buf, "zygote") == 0 ||
            strcmp(buf, "/system/bin/app_process64") == 0 || strcmp(buf, "/system/bin/app_process32") == 0) {
            result.push_back(pid);
        }
    }
    closedir(proc);
    return result;
}

std::string ReadCmdline(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE* f = fopen(path, "r");
    if (!f) return "";
    char buf[256] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    return n > 0 ? std::string(buf) : std::string();
}

} 

bool ZygoteForkCatcher::CatchProcessAtBirth(const std::string& packageName, int timeoutMs, pid_t& outPid,
                                             std::string& error) {
    std::vector<pid_t> zygotes = FindZygotePids();
    if (zygotes.empty()) {
        error = "no zygote/zygote64 process found by exact cmdline match";
        return false;
    }

    std::vector<pid_t> seized;
    std::vector<std::string> seizeFailures;
    for (pid_t z : zygotes) {
        
        
        
        
        
        
        long opts = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
        if (ptrace(PTRACE_SEIZE, z, nullptr, reinterpret_cast<void*>(opts)) == 0) {
            seized.push_back(z);
        } else {
            seizeFailures.push_back(std::to_string(z) + ":errno=" + std::to_string(errno));
        }
    }
    if (seized.empty()) {
        error = "PTRACE_SEIZE failed on all " + std::to_string(zygotes.size()) + " zygote pid(s) found [";
        for (size_t i = 0; i < seizeFailures.size(); ++i) {
            if (i) error += ",";
            error += seizeFailures[i];
        }
        error += "]";
        return false;
    }

    struct Cleanup {
        std::vector<pid_t>& seized;
        ~Cleanup() {
            for (pid_t z : seized) {
                ptrace(PTRACE_DETACH, z, nullptr, nullptr);
            }
        }
    } cleanup{seized};

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    
    
    std::vector<pid_t> pendingChildren;
    int totalEventsSeen = 0; 

    while (std::chrono::steady_clock::now() < deadline) {
        int status = 0;
        pid_t who = waitpid(-1, &status, WNOHANG | __WALL);
        if (who > 0) {
            ++totalEventsSeen;
            if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP) {
                int event = (status >> 16) & 0xffff;
                if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE) {
                    unsigned long newPidRaw = 0;
                    
                    ptrace(PTRACE_GETEVENTMSG, who, nullptr, &newPidRaw);
                    pid_t newPid = static_cast<pid_t>(newPidRaw);
                    if (newPid > 0) {
                        pendingChildren.push_back(newPid);
                    }
                    
                    
                    
                    
                    
                    ptrace(PTRACE_CONT, who, nullptr, nullptr);
                } else {
                    
                    
                    ptrace(PTRACE_CONT, who, nullptr, nullptr);
                }
            } else if (WIFSTOPPED(status)) {
                
                
                
                int sig = WSTOPSIG(status);
                bool isPendingChild = false;
                for (pid_t c : pendingChildren) {
                    if (c == who) { isPendingChild = true; break; }
                }
                if (!isPendingChild) {
                    ptrace(PTRACE_CONT, who, nullptr, (sig == SIGSTOP || sig == SIGCHLD || sig == SIGCONT) ? 0 : sig);
                }
                
            }
        }

        
        
        
        
        for (size_t i = 0; i < pendingChildren.size(); ) {
            pid_t c = pendingChildren[i];
            std::string cmdline = ReadCmdline(c);
            if (cmdline.empty()) {
                ++i; 
                continue;
            }
            if (cmdline == packageName) {
                
                for (size_t j = 0; j < pendingChildren.size(); ++j) {
                    if (j == i) continue;
                    ptrace(PTRACE_DETACH, pendingChildren[j], nullptr, nullptr);
                }
                outPid = c;
                return true;
            }
            
            
            
            
            ptrace(PTRACE_DETACH, c, nullptr, nullptr);
            pendingChildren.erase(pendingChildren.begin() + static_cast<long>(i));
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    
    for (pid_t c : pendingChildren) {
        ptrace(PTRACE_DETACH, c, nullptr, nullptr);
    }
    error = "timed out after " + std::to_string(timeoutMs) + "ms waiting for zygote to fork " + packageName +
             " (seized " + std::to_string(seized.size()) + " zygote pid(s); totalPtraceEventsSeen=" +
             std::to_string(totalEventsSeen) + " — 0 means ptrace delivered nothing at all from zygote " +
             "in the whole window, not even unrelated stops, which would point at BlueStacks not routing " +
             "process creation through a traceable zygote fork/clone/vfork at all)";
    return false;
}
