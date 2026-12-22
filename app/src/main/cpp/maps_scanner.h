#pragma once
#include <cstdint>
#include <string>
#include <vector>



struct MemoryRegion {
    uint64_t start;
    uint64_t end;
    bool readable;
    bool writable;
    bool executable;
    bool isPrivate; 
    uint64_t fileOffset; 
                          
                          
                          
                          
                          
                          
                          
    std::string pathname; 
};

class MapsScanner {
public:
    explicit MapsScanner(pid_t pid) : pid_(pid) {
        Refresh();
    }

    
    
    bool Refresh();

    const std::vector<MemoryRegion>& Regions() const { return regions_; }

    
    std::vector<MemoryRegion> FindByPathContains(const std::string& needle) const;

    
    
    
    std::vector<MemoryRegion> FindAnonymousHeapLike() const;

    
    const MemoryRegion* FindContaining(uint64_t address) const;

private:
    pid_t pid_;
    std::vector<MemoryRegion> regions_;
};
