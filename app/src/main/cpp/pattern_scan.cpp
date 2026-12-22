#include "pattern_scan.h"
#include <cstring>
#include <algorithm>
#include <atomic>
#include <thread>

static constexpr size_t kChunkSize = 1 << 20; 

std::vector<uint64_t> PatternScan::FindBytes(const std::vector<uint8_t>& needle, uint64_t start, uint64_t end,
                                              size_t maxResults) {
    std::vector<uint64_t> results;
    if (needle.empty() || end <= start) return results;

    size_t overlap = needle.size() - 1;
    std::vector<uint8_t> buffer(kChunkSize + overlap);

    for (uint64_t addr = start; addr < end; addr += kChunkSize) {
        uint64_t readLen = std::min<uint64_t>(kChunkSize + overlap, end - addr);
        size_t bytesRead = mem_.ReadPartial(addr, buffer.data(), readLen);
        if (bytesRead < needle.size()) continue;

        
        
        
        const uint8_t* base = buffer.data();
        size_t pos = 0;
        while (pos + needle.size() <= bytesRead) {
            const void* hit = memmem(base + pos, bytesRead - pos, needle.data(), needle.size());
            if (!hit) break;
            size_t off = static_cast<size_t>(static_cast<const uint8_t*>(hit) - base);
            results.push_back(addr + off);
            if (maxResults && results.size() >= maxResults) return results;
            pos = off + 1;
        }
    }
    return results;
}

std::vector<uint64_t> PatternScan::FindString(const std::string& text, uint64_t start, uint64_t end, size_t maxResults) {
    std::vector<uint8_t> needle(text.begin(), text.end());
    needle.push_back(0); 
    return FindBytes(needle, start, end, maxResults);
}

std::vector<uint64_t> PatternScan::FindStringNoTerminator(const std::string& text, uint64_t start, uint64_t end,
                                                            size_t maxResults) {
    std::vector<uint8_t> needle(text.begin(), text.end());
    return FindBytes(needle, start, end, maxResults);
}

std::vector<uint64_t> PatternScan::FindPointersTo(uint64_t target, const std::vector<MemoryRegion>& regions,
                                                   bool is64Bit) {
    return FindPointersToAny({target}, regions, is64Bit);
}

std::vector<uint64_t> PatternScan::FindPointersToAny(const std::vector<uint64_t>& targets,
                                                      const std::vector<MemoryRegion>& regions,
                                                      bool is64Bit,
                                                      uint64_t maxTotalBytes) {
    std::vector<uint64_t> results;
    if (targets.empty()) return results;

    size_t ptrSize = is64Bit ? 8 : 4;
    uint64_t mask = is64Bit ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;

    std::vector<uint64_t> normTargets;
    normTargets.reserve(targets.size());
    for (uint64_t t : targets) {
        normTargets.push_back(t & mask);
    }
    std::sort(normTargets.begin(), normTargets.end());
    normTargets.erase(std::unique(normTargets.begin(), normTargets.end()), normTargets.end());

    size_t overlap = ptrSize - 1;
    std::vector<uint8_t> buffer(kChunkSize + overlap);
    uint64_t totalBytesScanned = 0;

    for (const auto& region : regions) {
        if (!region.readable) continue;
        if (totalBytesScanned >= maxTotalBytes) break;

        
        uint64_t regEnd = std::min<uint64_t>(region.end, region.start + 64ull * 1024 * 1024);

        for (uint64_t addr = region.start; addr < regEnd; addr += kChunkSize) {
            if (totalBytesScanned >= maxTotalBytes) break;
            uint64_t readLen = std::min<uint64_t>(kChunkSize + overlap, regEnd - addr);
            if (readLen < ptrSize) break;

            size_t bytesRead = mem_.ReadPartial(addr, buffer.data(), readLen);
            totalBytesScanned += std::min<uint64_t>(readLen, kChunkSize);
            if (bytesRead < ptrSize) continue;

            for (uint64_t i = 0; i < kChunkSize && i + ptrSize <= bytesRead; i += 4) {
                uint64_t value = 0;
                memcpy(&value, buffer.data() + i, ptrSize);
                uint64_t normVal = value & mask;

                if (std::binary_search(normTargets.begin(), normTargets.end(), normVal)) {
                    results.push_back(addr + i);
                }
            }
        }
    }

    std::sort(results.begin(), results.end());
    results.erase(std::unique(results.begin(), results.end()), results.end());
    return results;
}

std::vector<uint64_t> PatternScan::FindAlignedWords(const std::vector<uint64_t>& targets,
                                                    const std::vector<MemoryRegion>& regions,
                                                    bool is64Bit,
                                                    uint64_t maxTotalBytes) {
    if (targets.empty()) return {};
    if (!is64Bit) return FindPointersToAny(targets, regions, is64Bit, maxTotalBytes);

    const uint64_t mask = 0x00FFFFFFFFFFFFFFULL; 
    std::vector<uint64_t> norm;
    for (uint64_t t : targets) norm.push_back(t & mask);
    std::sort(norm.begin(), norm.end());
    norm.erase(std::unique(norm.begin(), norm.end()), norm.end());
    if (norm.size() > 4) norm.resize(4);
    const uint64_t t0 = norm[0], t1 = norm.size() > 1 ? norm[1] : norm[0];
    const uint64_t t2 = norm.size() > 2 ? norm[2] : norm[0], t3 = norm.size() > 3 ? norm[3] : norm[0];

    struct Chunk { uint64_t addr, len; };
    std::vector<Chunk> chunks;
    uint64_t total = 0;
    for (const auto& r : regions) {
        if (!r.readable) continue;
        const uint64_t regEnd = std::min<uint64_t>(r.end, r.start + 64ull * 1024 * 1024); 
        for (uint64_t a = r.start; a < regEnd; a += kChunkSize) {
            if (total >= maxTotalBytes) break;
            const uint64_t len = std::min<uint64_t>(kChunkSize, regEnd - a);
            chunks.push_back({a, len});
            total += len;
        }
    }

    unsigned nThreads = std::thread::hardware_concurrency();
    if (nThreads < 2) nThreads = 2;
    if (nThreads > 8) nThreads = 8;
    std::atomic<size_t> next{0};
    std::vector<std::vector<uint64_t>> found(nThreads);
    auto work = [&](unsigned id) {
        std::vector<uint8_t> buf(kChunkSize);
        for (;;) {
            const size_t k = next.fetch_add(1);
            if (k >= chunks.size()) break;
            const size_t got = mem_.ReadPartial(chunks[k].addr, buf.data(), chunks[k].len);
            const uint64_t* w = reinterpret_cast<const uint64_t*>(buf.data());
            const size_t n = got / 8;
            for (size_t i = 0; i < n; ++i) {
                const uint64_t v = w[i] & mask;
                if (v == t0 || v == t1 || v == t2 || v == t3) found[id].push_back(chunks[k].addr + i * 8);
            }
        }
    };
    std::vector<std::thread> pool;
    for (unsigned i = 1; i < nThreads; ++i) pool.emplace_back(work, i);
    work(0);
    for (auto& th : pool) th.join();

    std::vector<uint64_t> results;
    for (auto& v : found) results.insert(results.end(), v.begin(), v.end());
    std::sort(results.begin(), results.end());
    results.erase(std::unique(results.begin(), results.end()), results.end());
    return results;
}
