#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <sys/types.h>
#include "memory_io.h"




















class ArmBreakpointTracer {
public:
    explicit ArmBreakpointTracer(MemoryIO& mem, pid_t pid) : mem_(mem), pid_(pid) {}
    ~ArmBreakpointTracer(); 

    struct HitDetails {
        pid_t tid = -1;
        uint64_t pc = 0;
        uint64_t x0 = 0;
    };

    struct TracerStats {
        uint64_t waitCalls = 0;
        uint64_t timeouts = 0;
        uint64_t hits = 0;
        uint64_t nonTrapStops = 0;
        uint64_t nonMatchingPcHits = 0;
        uint64_t cloneEvents = 0;
        int lastWaitStatus = 0;
        int lastWaitErrno = 0;
    };

    
    
    bool Install(uint64_t runtimeAddress);

    
    
    void Remove();

    bool IsInstalled() const { return installed_; }
    uint64_t Address() const { return address_; }
    const uint8_t* GetOriginalBytes() const { return originalBytes_; }
    const std::string& GetInstallError() const { return installError_; }
    const TracerStats& GetStats() const { return stats_; }

    
    bool WaitForHit(int timeoutMs, uint64_t& outX0, HitDetails* outDetails = nullptr);

private:
    MemoryIO& mem_;
    pid_t pid_;
    uint64_t address_ = 0;
    uint8_t originalBytes_[4] = {0};
    bool installed_ = false;
    std::string installError_;
    TracerStats stats_;

    bool ReadRegs(pid_t tid, uint64_t& outPc, uint64_t (&outGpr)[31]);
};
