#include "maps_scanner.h"
#include <cstdio>
#include <cstring>

bool MapsScanner::Refresh() {
    regions_.clear();
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid_);
    FILE* f = fopen(path, "r");
    if (!f) return false;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        MemoryRegion region{};
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        unsigned long offset = 0;
        char dev[16] = {0};
        unsigned long inode = 0;
        int pathOffset = 0;

        int n = sscanf(line, "%lx-%lx %7s %lx %15s %lu %n",
                        &start, &end, perms, &offset, dev, &inode, &pathOffset);
        if (n < 6) continue;

        region.start = start;
        region.end = end;
        region.readable = (perms[0] == 'r');
        region.writable = (perms[1] == 'w');
        region.executable = (perms[2] == 'x');
        region.isPrivate = (perms[3] == 'p');
        region.fileOffset = offset;

        
        char* p = line + pathOffset;
        while (*p == ' ') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r')) len--;
        region.pathname.assign(p, len);

        regions_.push_back(std::move(region));
    }
    fclose(f);
    return true;
}

std::vector<MemoryRegion> MapsScanner::FindByPathContains(const std::string& needle) const {
    std::vector<MemoryRegion> result;
    for (const auto& r : regions_) {
        if (r.pathname.find(needle) != std::string::npos) {
            result.push_back(r);
        }
    }
    return result;
}

std::vector<MemoryRegion> MapsScanner::FindAnonymousHeapLike() const {
    std::vector<MemoryRegion> result;
    for (const auto& r : regions_) {
        if (r.pathname.empty() || r.pathname == "[heap]" || r.pathname.find("[anon:") != std::string::npos) {
            if (r.readable) result.push_back(r);
        }
    }
    return result;
}

const MemoryRegion* MapsScanner::FindContaining(uint64_t address) const {
    for (const auto& r : regions_) {
        if (address >= r.start && address < r.end) return &r;
    }
    return nullptr;
}
