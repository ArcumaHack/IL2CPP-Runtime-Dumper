#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "memory_io.h"
#include "maps_scanner.h"



class PatternScan {
public:
    PatternScan(MemoryIO& mem, pid_t pid) : mem_(mem), pid_(pid) {}

    
    
    std::vector<uint64_t> FindBytes(const std::vector<uint8_t>& needle, uint64_t start, uint64_t end,
                                     size_t maxResults = 0);

    
    
    std::vector<uint64_t> FindString(const std::string& text, uint64_t start, uint64_t end, size_t maxResults = 0);

    
    
    
    
    
    
    
    
    
    std::vector<uint64_t> FindStringNoTerminator(const std::string& text, uint64_t start, uint64_t end,
                                                  size_t maxResults = 0);

    
    
    
    std::vector<uint64_t> FindPointersTo(uint64_t target, const std::vector<MemoryRegion>& regions,
                                          bool is64Bit);

    
    
    std::vector<uint64_t> FindPointersToAny(const std::vector<uint64_t>& targets,
                                             const std::vector<MemoryRegion>& regions,
                                             bool is64Bit,
                                             uint64_t maxTotalBytes = 512ull * 1024 * 1024);

    
    
    std::vector<uint64_t> FindAlignedWords(const std::vector<uint64_t>& targets,
                                           const std::vector<MemoryRegion>& regions,
                                           bool is64Bit,
                                           uint64_t maxTotalBytes = 1024ull * 1024 * 1024);

private:
    MemoryIO& mem_;
    pid_t pid_;
};
