#include "arm_breakpoint_tracer.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <elf.h>
#include <unistd.h>
#include <cstring>
#include <chrono>
#include <thread>



static constexpr uint8_t kBrkOpcode[4] = {0x00, 0x00, 0x20, 0xD4};

ArmBreakpointTracer::~ArmBreakpointTracer() {
    Remove(); 
}

bool ArmBreakpointTracer::Install(uint64_t runtimeAddress) {
    if (installed_) Remove();
    installError_.clear();

    if (!mem_.Read(runtimeAddress, originalBytes_, 4)) {
        installError_ = "failed to read original 4 bytes at address";
        return false;
    }
    if (!mem_.Write(runtimeAddress, kBrkOpcode, 4)) {
        installError_ = "failed to write BRK #0 opcode (00 00 20 D4) to address";
        return false;
    }
    address_ = runtimeAddress;
    installed_ = true;
    return true;
}

void ArmBreakpointTracer::Remove() {
    if (!installed_) return;
    mem_.Write(address_, originalBytes_, 4);
    installed_ = false;
}

bool ArmBreakpointTracer::ReadRegs(pid_t tid, uint64_t& outPc, uint64_t (&outGpr)[31]) {
    
    
    
    struct {
        uint64_t regs[31];
        uint64_t sp;
        uint64_t pc;
        uint64_t pstate;
    } regs{};
    struct iovec iov{ &regs, sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) != 0) {
        return false;
    }
    outPc = regs.pc;
    memcpy(outGpr, regs.regs, sizeof(outGpr));
    return true;
}

bool ArmBreakpointTracer::WaitForHit(int timeoutMs, uint64_t& outX0, HitDetails* outDetails) {
    if (!installed_) return false;
    stats_.waitCalls++;

    constexpr int kPollIntervalMs = 5;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    while (std::chrono::steady_clock::now() < deadline) {
        int status = 0;
        errno = 0;
        pid_t result = waitpid(-1, &status, WNOHANG | __WALL);
        if (result <= 0) {
            if (result < 0) {
                if (errno == ECHILD) {
                    
                    stats_.lastWaitErrno = errno;
                    stats_.timeouts++;
                    return false;
                }
                stats_.lastWaitErrno = errno;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(kPollIntervalMs));
            continue;
        }

        pid_t hitTid = result;
        stats_.lastWaitStatus = status;

        
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            continue;
        }

        
        if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP) {
            int event = (status >> 16) & 0xffff;
            if (event == PTRACE_EVENT_CLONE || event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK) {
                unsigned long newTid = 0;
                ptrace(PTRACE_GETEVENTMSG, hitTid, nullptr, &newTid);
                stats_.cloneEvents++;
                if (newTid > 0) {
                    mem_.TrackNewThread(static_cast<pid_t>(newTid));
                    ptrace(PTRACE_CONT, newTid, nullptr, nullptr);
                }
                ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
                
                continue;
            }
        }

        
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
            stats_.nonTrapStops++;
            if (WIFSTOPPED(status)) {
                int sig = WSTOPSIG(status);
                
                ptrace(PTRACE_CONT, hitTid, nullptr, (sig == SIGSTOP || sig == SIGCHLD || sig == SIGCONT) ? 0 : sig);
            }
            
            continue;
        }

        uint64_t pc = 0;
        uint64_t gpr[31] = {0};
        if (!ReadRegs(hitTid, pc, gpr)) {
            ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
            continue;
        }

        
        
        if (pc != address_) {
            stats_.nonMatchingPcHits++;
            ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
            
            continue;
        }

        
        stats_.hits++;
        outX0 = gpr[0]; 
        if (outDetails) {
            outDetails->tid = hitTid;
            outDetails->pc = pc;
            outDetails->x0 = gpr[0];
        }

        
        
        
        mem_.Write(address_, originalBytes_, 4);
        installed_ = false;

        if (ptrace(PTRACE_SINGLESTEP, hitTid, nullptr, nullptr) != 0) {
            
            mem_.Write(address_, kBrkOpcode, 4);
            installed_ = true;
            ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
            return true;
        }

        int stepStatus = 0;
        bool stepped = false;
        
        for (int i = 0; i < 100; ++i) {
            pid_t r = waitpid(hitTid, &stepStatus, WNOHANG | __WALL);
            if (r == hitTid) { stepped = true; break; }
            if (r < 0 && errno == ECHILD) break;
            usleep(50); 
        }
        
        if (!stepped) {
            for (int i = 0; i < 20; ++i) {
                pid_t r = waitpid(hitTid, &stepStatus, WNOHANG | __WALL);
                if (r == hitTid) { stepped = true; break; }
                if (r < 0 && errno == ECHILD) break;
                usleep(5000); 
            }
        }

        
        
        mem_.Write(address_, kBrkOpcode, 4);
        installed_ = true;

        if (stepped && !WIFEXITED(stepStatus) && !WIFSIGNALED(stepStatus)) {
            ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
        } else if (!stepped) {
            
            ptrace(PTRACE_CONT, hitTid, nullptr, nullptr);
        }

        return true;
    }

    stats_.timeouts++;
    return false;
}
