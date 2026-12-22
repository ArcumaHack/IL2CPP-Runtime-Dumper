














#include "il2cpp_context.h"
#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstring>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace {
inline uint32_t U32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
inline uint32_t UW(const uint8_t* p, int w) {
    if (w == 4) return U32(p);
    if (w == 2) { uint16_t v; memcpy(&v, p, 2); return v == 0xFFFF ? 0xFFFFFFFFu : v; }
    return *p == 0xFF ? 0xFFFFFFFFu : *p;
}
} 

bool Il2CppContext::SolveAltParameterNames() {
    GG_TIMED("SolveAltParameterNames");
    if (altOk_) return true;
    ++altTries_;
    const auto t0 = std::chrono::steady_clock::now();
    auto expired = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::seconds(2); };
    auto fail = [&](const std::string& why) { altDiag_ = why; return false; };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };

    
    struct G { std::vector<uint64_t> name; std::vector<uint16_t> pc; };
    std::vector<G> groups;
    for (const auto& grp : classMethodGroups_) {
        G g;
        for (const auto& [mi, pc] : grp) {
            auto np = ReadPtr(mi + offsets_.MethodsApiNameOffset);
            const uint64_t v = np ? FixValue(*np) : 0;
            if (v < 0x10000) continue; 
            g.name.push_back(v);
            g.pc.push_back(pc);
        }
        if (g.name.size() >= 3) groups.push_back(std::move(g));
    }
    if (groups.size() < 6) return fail("too few classes with 3+ readable methods (" + std::to_string(groups.size()) + ")");

    
    maps_.Refresh();
    const MemoryRegion* sr = maps_.FindContaining(groups[0].name[0]);
    if (!sr) return fail("method name is not in mapped memory");
    uint64_t strStart = sr->start, strEnd = sr->end;
    for (bool grew = true; grew && strEnd - strStart < (400ull << 20);) {
        grew = false;
        for (const auto& r : maps_.Regions())
            if (r.start == strEnd && r.readable && !r.executable) { strEnd = r.end; grew = true; break; }
    }
    if (strEnd - strStart > (400ull << 20)) strEnd = strStart + (400ull << 20);
    std::vector<uint8_t> strBuf(strEnd - strStart);
    if (mem_.ReadPartial(strStart, strBuf.data(), strBuf.size()) != strBuf.size())
        return fail("string block unreadable");
    auto isStart = [&](uint64_t a) {
        if (a < strStart || a + 1 >= strEnd) return false;
        if (a > strStart && strBuf[a - strStart - 1] != 0) return false;
        return strBuf[a - strStart] >= 0x21;
    };
    auto isIdent = [&](uint64_t a) {
        if (!isStart(a)) return false;
        size_t n = 0;
        for (uint64_t p = a; p < strEnd && n < 96; ++p, ++n) {
            const uint8_t c = strBuf[p - strStart];
            if (c == 0) return n > 0;
            if (c < 0x20 || c == 0x7F) return false;
        }
        return false;
    };

    
    struct Rg { uint64_t s, e; };
    std::vector<Rg> rgs;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable) continue;
        const uint64_t sz = r.end - r.start;
        if (sz < (64u << 10) || sz > (512ull << 20)) continue;
        const std::string& pn = r.pathname;
        if (!(pn.empty() || pn.rfind("[anon", 0) == 0 || pn.find("metadata") != std::string::npos)) continue;
        rgs.push_back({r.start, r.end});
    }
    std::sort(rgs.begin(), rgs.end(), [&](const Rg& a, const Rg& b) {
        auto d = [&](const Rg& x) { return x.s > strStart ? x.s - strStart : strStart - x.s; };
        return d(a) < d(b);
    });

    
    
    const G* scanG = nullptr;
    for (const auto& g : groups) {
        const uint64_t diff = g.name[1] > g.name[0] ? g.name[1] - g.name[0] : g.name[0] - g.name[1];
        if (diff != 0 && diff < 0x40000000ull) { scanG = &g; break; }
    }
    if (!scanG) return fail("no class with two different method names");
    const uint32_t D = static_cast<uint32_t>(scanG->name[1] - scanG->name[0]);

    
    uint32_t S = 0;
    uint64_t base = 0, tabLo = 0, tabRegionStart = 0;
    std::vector<uint8_t> tab;
    std::vector<uint32_t> tabIdx;
    std::unordered_map<uint64_t, std::vector<uint32_t>> pairMap;
    std::vector<size_t> groupRow(groups.size(), SIZE_MAX);
    size_t bestMatched = 0, scanned = 0;
    std::string scanDiag;

    auto matchGroups = [&](uint64_t b, std::vector<size_t>& rowOf) {
        size_t matched = 0;
        rowOf.assign(groups.size(), SIZE_MAX);
        for (size_t gi = 0; gi < groups.size(); ++gi) {
            const auto& g = groups[gi];
            const size_t n = std::min<size_t>(g.name.size(), 8);
            if (g.name[0] < b) continue;
            const uint64_t i0 = g.name[0] - b, i1 = g.name[1] - b;
            if (i0 > 0xFFFFFFFFull || i1 > 0xFFFFFFFFull) continue;
            auto it = pairMap.find((i0 << 32) | i1);
            if (it == pairMap.end()) continue;
            size_t hit = SIZE_MAX, hits = 0;
            for (uint32_t r : it->second) {
                if (r + n > tabIdx.size()) continue;
                bool ok = true;
                for (size_t j = 0; j < n && ok; ++j) ok = g.name[j] >= b && tabIdx[r + j] == g.name[j] - b;
                if (ok) { hit = r; ++hits; }
            }
            if (hits == 1) { rowOf[gi] = hit; ++matched; }
        }
        return matched;
    };

    
    
    auto tryCandidate = [&](const std::vector<uint8_t>& buf, uint64_t bufAddr, size_t p, uint32_t s, uint64_t b) -> bool {
        const size_t len = buf.size();
        if (b < strStart || b >= strEnd) return false;
        
        const size_t n = std::min<size_t>(scanG->name.size(), 8);
        bool ok = p + static_cast<size_t>(n) * s + 4 <= len;
        for (size_t j = 0; j < n && ok; ++j) ok = scanG->name[j] >= b && U32(&buf[p + j * s]) == scanG->name[j] - b;
        if (!ok) return false;
        
        auto rowOk = [&](size_t q) { return q + 4 <= len && isStart(b + U32(&buf[q])); };
        size_t lo = p, hi = p;
        {
            int bad = 0;
            for (size_t cur = p; cur >= s;) {
                cur -= s;
                if (rowOk(cur)) { lo = cur; bad = 0; } else if (++bad >= 3) break;
            }
            bad = 0;
            for (size_t cur = p; cur + s + 4 <= len;) {
                cur += s;
                if (rowOk(cur)) { hi = cur; bad = 0; } else if (++bad >= 3) break;
            }
        }
        const size_t rows = (hi - lo) / s + 1;
        if (rows < 64) return false;
        
        tabIdx.assign(rows, 0);
        pairMap.clear();
        for (size_t r = 0; r < rows; ++r) tabIdx[r] = U32(&buf[lo + r * s]);
        for (size_t r = 0; r + 1 < rows; ++r) pairMap[(static_cast<uint64_t>(tabIdx[r]) << 32) | tabIdx[r + 1]].push_back(static_cast<uint32_t>(r));
        std::vector<size_t> rowOf;
        const size_t matched = matchGroups(b, rowOf);
        if (matched > bestMatched) bestMatched = matched;
        scanDiag = " table@" + hex(bufAddr + lo) + " stride " + std::to_string(s) + " rows " + std::to_string(rows) +
                   " base " + hex(b) + " classes " + std::to_string(matched) + "/" + std::to_string(groups.size());
        if (matched >= 4 && matched * 2 >= groups.size()) {
            S = s; base = b; tabLo = bufAddr + lo; tabRegionStart = bufAddr;
            tab.assign(buf.begin() + lo, buf.begin() + lo + rows * s);
            groupRow = rowOf;
            return true;
        }
        return false;
    };

    
    
    
    const bool knownBase = stringTableBase_ != 0 && scanG->name[0] > stringTableBase_ && scanG->name[1] > stringTableBase_ &&
                           scanG->name[0] - stringTableBase_ <= 0xFFFFFFFFull && scanG->name[1] - stringTableBase_ <= 0xFFFFFFFFull;
    const uint32_t ni0 = knownBase ? static_cast<uint32_t>(scanG->name[0] - stringTableBase_) : 0;
    const uint32_t ni1 = knownBase ? static_cast<uint32_t>(scanG->name[1] - stringTableBase_) : 0;

    for (const auto& rg : rgs) {
        if (expired()) break;
        
        for (uint64_t off = 0; off < rg.e - rg.s && !S && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
            scanned += len;
            if (knownBase) {
                const uint8_t first = static_cast<uint8_t>(ni0 & 0xFF);
                const uint8_t* d = buf.data();
                size_t pos = 0;
                while (pos + 4 <= len && !S) {
                    const void* hit = memchr(d + pos, first, len - pos - 3);
                    if (!hit) break;
                    const size_t p = static_cast<const uint8_t*>(hit) - d;
                    pos = p + 1;
                    if (U32(d + p) != ni0) continue;
                    for (uint32_t s = 6; s <= 96; ++s) {
                        if (p + s + 4 > len) break;
                        if (U32(d + p + s) != ni1) continue;
                        if (tryCandidate(buf, rg.s + off, p, s, stringTableBase_)) break;
                    }
                    if ((pos & 0xFFFFF) < 8 && expired()) break;
                }
            } else {
                for (uint32_t s = 8; s <= 80 && !S; s += 4) {
                    const size_t lim = len > s + 4 ? len - s - 4 : 0;
                    for (size_t p = 0; p < lim; p += 4) {
                        if (U32(&buf[p + s]) - U32(&buf[p]) != D) continue;
                        const uint32_t v0 = U32(&buf[p]);
                        if (v0 > scanG->name[0]) continue;
                        if (tryCandidate(buf, rg.s + off, p, s, scanG->name[0] - v0)) break;
                    }
                    if (expired()) break;
                }
            }
        }
        if (S) break;
    }
    if (!S) {
        
        scanDiag += " | stringTableBase_=" + hex(stringTableBase_) + " name0=" + hex(scanG->name[0]) + " '" +
                    mem_.ReadCString(scanG->name[0], 24) + "' name1=" + hex(scanG->name[1]) + " '" +
                    mem_.ReadCString(scanG->name[1], 24) + "' strBlock=" + hex(strStart) + "-" + hex(strEnd) +
                    " regions=" + std::to_string(rgs.size()) + " groups=" + std::to_string(groups.size());
    }
    if (!S) return fail("method table not found (scanned " + std::to_string(scanned >> 20) + "MB, " +
                        (knownBase ? "base known, idx0=" + hex(ni0) + " idx1=" + hex(ni1) : "D=" + hex(D)) + ")" + scanDiag);

    
    struct Cand { int off, w; size_t ok, total; };
    Cand best{-1, 4, 0, 0};
    for (int w : {4, 2, 1}) {
        for (uint32_t f = 0; f + w <= S; ++f) {
            size_t ok = 0, total = 0;
            for (size_t gi = 0; gi < groups.size(); ++gi) {
                if (groupRow[gi] == SIZE_MAX) continue;
                const auto& g = groups[gi];
                const size_t n = std::min<size_t>(g.name.size(), g.pc.size());
                for (size_t j = 0; j + 1 < n; ++j) {
                    if (g.pc[j] == 0 || g.pc[j + 1] == 0) continue;
                    const size_t r = groupRow[gi] + j;
                    if ((r + 2) * S > tab.size()) break;
                    const uint32_t a = UW(&tab[r * S + f], w), b2 = UW(&tab[(r + 1) * S + f], w);
                    ++total;
                    if (a != 0xFFFFFFFFu && b2 == a + g.pc[j]) ++ok;
                }
            }
            if (total >= 6 && ok * 10 >= total * 9 && ok > best.ok) best = {static_cast<int>(f), w, ok, total};
        }
        if (best.off >= 0) break; 
    }
    if (best.off < 0) return fail("parameterStart field not found in method rows (stride " + std::to_string(S) + ")" + scanDiag);
    altPsOff_ = best.off;
    altPsW_ = best.w;

    
    struct Anc { uint32_t ps; uint16_t pc; };
    std::vector<Anc> anchors;
    for (size_t gi = 0; gi < groups.size() && anchors.size() < 60; ++gi) {
        if (groupRow[gi] == SIZE_MAX) continue;
        const auto& g = groups[gi];
        for (size_t j = 0; j < g.pc.size() && j < g.name.size(); ++j) {
            if (g.pc[j] == 0 || g.pc[j] > 12) continue;
            const size_t r = groupRow[gi] + j;
            if ((r + 1) * S > tab.size()) break;
            const uint32_t ps = UW(&tab[r * S + best.off], best.w);
            if (ps == 0xFFFFFFFFu || ps > 4000000) continue;
            anchors.push_back({ps, g.pc[j]});
        }
    }
    if (anchors.size() < 8) return fail("too few methods with parameters to locate the parameter table (" + std::to_string(anchors.size()) + ")");

    uint64_t parBase = 0;
    uint32_t parRow = 0;
    std::vector<Rg> order;
    for (const auto& r : rgs) if (r.s == tabRegionStart) order.push_back(r);
    for (const auto& r : rgs) if (r.s != tabRegionStart) order.push_back(r);
    const Anc a0 = *std::max_element(anchors.begin(), anchors.end(), [](const Anc& x, const Anc& y) { return x.pc < y.pc; });
    size_t parScanned = 0;
    for (const auto& rg : order) {
        if (expired() || parBase) break;
        for (uint64_t off = 0; off < rg.e - rg.s && !parBase; off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
            parScanned += len;
            for (uint32_t R : {4u, 12u, 10u, 9u, 8u, 16u}) {
                const size_t step = (R % 4 == 0) ? 4 : 1;
                const uint64_t need0 = static_cast<uint64_t>(a0.ps) * R;
                for (size_t q = need0; q + R * a0.pc + 4 <= len; q += step) {
                    
                    if (!isStart(base + U32(&buf[q]))) continue;
                    const size_t B = q - need0;
                    bool ok = true;
                    size_t good = 0;
                    for (const auto& an : anchors) {
                        const size_t o = B + static_cast<size_t>(an.ps) * R;
                        if (o + static_cast<size_t>(an.pc) * R + 4 > len) { ok = false; break; }
                        std::unordered_set<uint32_t> seen;
                        bool rowGood = true;
                        for (uint16_t i = 0; i < an.pc && rowGood; ++i) {
                            const uint32_t v = U32(&buf[o + static_cast<size_t>(i) * R]);
                            rowGood = isIdent(base + v) && seen.insert(v).second;
                        }
                        if (rowGood) ++good;
                        
                        if (!rowGood && (anchors.size() - good) * 10 > anchors.size() * 2) { ok = false; break; }
                    }
                    if (!ok || good * 10 < anchors.size() * 8) continue;
                    parBase = rg.s + off + B;
                    parRow = R;
                    break;
                }
                if (parBase) break;
            }
        }
    }
    if (!parBase) return fail("parameter table not found (scanned " + std::to_string(parScanned >> 20) + "MB, " +
                              std::to_string(anchors.size()) + " anchors; method table" + scanDiag + ", ps@" + hex(best.off) + " w" + std::to_string(best.w) + ")");

    
    altStrBase_ = base;
    altRowSize_ = S;
    altTabLo_ = tabLo;
    altTab_ = std::move(tab);
    altTabIdx_ = std::move(tabIdx);
    altPair_ = std::move(pairMap);
    altName_.clear();
    for (uint32_t i = 0; i < altTabIdx_.size(); ++i) altName_[altTabIdx_[i]].push_back(i);
    altParBase_ = parBase;
    altParRow_ = parRow;
    altOk_ = true;
    altDiag_ = "alt parameter names: string base " + hex(base) + ", method rows stride " + std::to_string(S) + " (" +
               std::to_string(altTabIdx_.size()) + " rows, parameterStart@" + std::to_string(best.off) + " w" + std::to_string(best.w) +
               "), parameter rows " + std::to_string(parRow) + " bytes at " + hex(parBase) + ", " + std::to_string(anchors.size()) + " anchors";
    return true;
}

void Il2CppContext::ApplyAltParameterNames(std::vector<MethodInfo>& methods) {
    if (!altOk_ || methods.empty()) return;
    const size_t n = methods.size();
    std::vector<uint32_t> idx(n);
    for (size_t i = 0; i < n; ++i) {
        auto np = ReadPtr(methods[i].methodInfoAddress + offsets_.MethodsApiNameOffset);
        const uint64_t v = np ? FixValue(*np) : 0;
        if (v < altStrBase_ || v - altStrBase_ > 0xFFFFFFFFull) return;
        idx[i] = static_cast<uint32_t>(v - altStrBase_);
    }
    size_t start = SIZE_MAX;
    if (n >= 2) {
        auto it = altPair_.find((static_cast<uint64_t>(idx[0]) << 32) | idx[1]);
        if (it == altPair_.end()) return;
        size_t hits = 0;
        for (uint32_t r : it->second) {
            if (r + n > altTabIdx_.size()) continue;
            bool ok = true;
            for (size_t j = 0; j < n && ok; ++j) ok = altTabIdx_[r + j] == idx[j];
            if (ok) { start = r; ++hits; }
        }
        if (hits != 1) return;
    } else {
        auto it = altName_.find(idx[0]);
        if (it == altName_.end() || it->second.size() != 1) return;
        start = it->second[0];
    }
    for (size_t j = 0; j < n; ++j) {
        auto& m = methods[j];
        if (m.paramCount == 0 || m.paramCount != m.parameters.size()) continue;
        const size_t o = (start + j) * altRowSize_ + altPsOff_;
        if (o + altPsW_ > altTab_.size()) continue;
        const uint32_t ps = UW(&altTab_[o], altPsW_);
        if (ps == 0xFFFFFFFFu || ps > 4000000) continue;
        std::vector<std::string> names;
        for (uint16_t i = 0; i < m.paramCount; ++i) {
            auto v = mem_.ReadU32(altParBase_ + (static_cast<uint64_t>(ps) + i) * altParRow_);
            if (!v) break;
            std::string s = mem_.ReadCString(altStrBase_ + *v, 64);
            if (s.empty()) break;
            names.push_back(std::move(s));
        }
        if (names.size() != m.parameters.size()) continue;
        for (size_t i = 0; i < names.size(); ++i) m.parameters[i].name = names[i];
    }
}











bool Il2CppContext::SolveStructuralParameterNames() {
    GG_TIMED("SolveStructuralParameterNames");
    if (structOk_) return true;
    ++structTries_;
    const auto t0 = std::chrono::steady_clock::now();
    auto expired = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::seconds(5); };
    auto fail = [&](const std::string& why) { structDiag_ = why; return false; };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };

    struct G { std::vector<uint64_t> mi; std::vector<uint16_t> pc; std::vector<std::vector<uint8_t>> mib; };
    std::vector<G> groups;
    for (const auto& grp : classMethodGroups_) {
        G g;
        for (const auto& [mi, pc] : grp) {
            std::vector<uint8_t> b(0x80);
            if (mem_.ReadPartial(mi, b.data(), b.size()) != b.size()) continue; 
            g.mi.push_back(mi); g.pc.push_back(pc); g.mib.push_back(std::move(b));
        }
        if (g.mi.size() >= 3) groups.push_back(std::move(g));
    }
    if (groups.size() < 6) return fail("too few classes (" + std::to_string(groups.size()) + ")");
    maps_.Refresh();

    
    int hOff = -1;
    int64_t S = 0;
    size_t bestPairs = 0, bestModal = 0;
    
    
    
    auto heapLike = [&](uint64_t v) {
        const MemoryRegion* r = v >= 0x10000 ? maps_.FindContaining(v) : nullptr;
        return r && !r->executable && (r->pathname.empty() || r->pathname.rfind("[anon", 0) == 0 || r->pathname.find("metadata") != std::string::npos);
    };
    std::string offDiag;
    for (int off = 0; off + 8 <= 0x80; off += 8) {
        if (static_cast<uint64_t>(off) == offsets_.MethodsApiClassOffset || static_cast<uint64_t>(off) == offsets_.MethodsApiNameOffset ||
            static_cast<uint64_t>(off) == methodPointerOff_ || static_cast<uint64_t>(off) == MethodParamsOffset() ||
            static_cast<uint64_t>(off) == offsets_.MethodsApiReturnType) continue;
        std::map<int64_t, size_t> diffs;
        size_t pairs = 0, inHeap = 0, seen = 0;
        for (const auto& g : groups) {
            
            
            std::vector<uint64_t> hs;
            for (const auto& b : g.mib) {
                uint64_t v; memcpy(&v, &b[off], 8);
                v = FixValue(v);
                ++seen;
                if (heapLike(v)) { ++inHeap; hs.push_back(v); }
            }
            std::sort(hs.begin(), hs.end());
            for (size_t i = 0; i + 1 < hs.size(); ++i) {
                const int64_t d = static_cast<int64_t>(hs[i + 1]) - static_cast<int64_t>(hs[i]);
                if (d > 0 && d <= 128) { ++pairs; ++diffs[d]; }
            }
        }
        int64_t md = 0; size_t mc = 0;
        for (const auto& kv : diffs) if (kv.second > mc) { mc = kv.second; md = kv.first; }
        if (inHeap * 2 >= seen && pairs >= 10)
            offDiag += " +" + std::to_string(off) + ":" + std::to_string(pairs) + "pairs/step" + std::to_string(md) + "x" + std::to_string(mc);
        
        
        
        
        if (inHeap * 2 >= seen && pairs >= 20 && md >= 8 && mc * 3 >= pairs && mc > bestModal) { bestModal = mc; bestPairs = pairs; hOff = off; S = md; }
    }
    if (hOff < 0) return fail("method record pointer not found (heap-pointing MethodInfo fields:" + (offDiag.empty() ? std::string(" none") : offDiag) + ")");

    
    
    std::vector<int64_t> strides;
    {
        std::map<int64_t, size_t> gaps;
        for (const auto& g : groups) {
            std::vector<uint64_t> hs;
            for (const auto& b : g.mib) {
                uint64_t v; memcpy(&v, &b[hOff], 8);
                v = FixValue(v);
                if (heapLike(v)) hs.push_back(v);
            }
            std::sort(hs.begin(), hs.end());
            for (size_t i = 0; i + 1 < hs.size(); ++i) {
                const int64_t d = static_cast<int64_t>(hs[i + 1]) - static_cast<int64_t>(hs[i]);
                if (d >= 8 && d <= 128) ++gaps[d];
            }
        }
        std::vector<std::pair<size_t, int64_t>> byCount;
        for (const auto& kv : gaps) if (kv.second >= 4) byCount.push_back({kv.second, kv.first});
        std::sort(byCount.rbegin(), byCount.rend());
        for (const auto& kv : byCount) if (strides.size() < 6) strides.push_back(kv.second);
        if (strides.empty()) strides.push_back(S);
    }

    
    struct Rec { std::vector<uint8_t> b; uint16_t pc; uint64_t h; };
    int psOff = -1, psW = 4;
    int psOffFound = -1, psWFound = 4;
    int64_t Sfound = 0;
    size_t psOk = 0, psTotal = 0;
    size_t psOkFound = 0, psTotalFound = 0, psPairsSeen = 0;
    std::vector<std::vector<Rec>> recs;
    for (int64_t Scand : strides) {
    S = Scand;
    recs.clear();
    for (const auto& g : groups) {
        std::vector<Rec> r;
        for (size_t i = 0; i < g.mi.size(); ++i) {
            uint64_t h; memcpy(&h, &g.mib[i][hOff], 8);
            h = FixValue(h);
            Rec x; x.b.assign(static_cast<size_t>(S) + 8, 0); x.pc = g.pc[i]; x.h = h;
            if (!heapLike(h) || mem_.ReadPartial(h, x.b.data(), x.b.size()) != x.b.size()) x.b.clear();
            r.push_back(std::move(x));
        }
        std::sort(r.begin(), r.end(), [](const Rec& x, const Rec& y) { return x.h < y.h; });
        recs.push_back(std::move(r));
    }
    std::string psDiag;
    size_t psPairs = 0; 
    
    
    
    for (int w : {4, 2, 1}) {
        for (int f = 0; f + w <= S; ++f) {
            size_t ok = 0, total = 0;
            for (const auto& r : recs)
                for (size_t i = 0; i + 1 < r.size(); ++i) {
                    if (r[i].b.empty() || r[i + 1].b.empty()) continue;
                    if (static_cast<int64_t>(r[i + 1].h) - static_cast<int64_t>(r[i].h) != S) continue; 
                    const uint32_t a = UW(&r[i].b[f], w), b2 = UW(&r[i + 1].b[f], w);
                    ++total;
                    if (a != 0xFFFFFFFFu && b2 == a + r[i].pc) ++ok;
                }
            if (w == 4 && f == 0) psPairs = total;
            if (total >= 6 && ok * 10 >= total * 8 && ok > psOk) { psOk = ok; psTotal = total; psOff = f; psW = w; }
        }
        if (psOff >= 0) break;
    }
    if (psOff >= 0) { psOffFound = psOff; psWFound = psW; Sfound = S; psOkFound = psOk; psTotalFound = psTotal; break; }
    if (psPairs > psPairsSeen) psPairsSeen = psPairs;
    }
    if (psOffFound < 0) {
        std::string tried;
        for (int64_t x : strides) tried += (tried.empty() ? "" : ",") + std::to_string(x);
        char pd[200];
        snprintf(pd, sizeof(pd), "parameterStart field not found (handle@+%d, strides tried %s, %zu pairs, %zu neighbour pairs tested)",
                 hOff, tried.c_str(), bestPairs, psPairsSeen);
        return fail(pd);
    }
    S = Sfound;
    psOff = psOffFound; psW = psWFound;
    psOk = psOkFound; psTotal = psTotalFound;

    
    struct Anc { uint32_t ps; uint16_t pc; };
    std::vector<Anc> anchors;
    for (const auto& r : recs)
        for (const auto& x : r) {
            if (x.b.empty() || x.pc == 0 || x.pc > 12) continue;
            const uint32_t ps = UW(&x.b[psOff], psW);
            if (ps == 0xFFFFFFFFu || ps > 4000000) continue;
            anchors.push_back({ps, x.pc});
            if (anchors.size() >= 120) break;
        }
    if (anchors.size() < 10) return fail("too few methods with parameters (" + std::to_string(anchors.size()) + ")");
    const Anc a0 = *std::max_element(anchors.begin(), anchors.end(), [](const Anc& x, const Anc& y) { return x.pc < y.pc; });
    constexpr uint32_t R = 12;

    struct Rg { uint64_t s, e; };
    std::vector<Rg> rgs;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable) continue;
        const uint64_t sz = r.end - r.start;
        if (sz < (256u << 10) || sz > (512ull << 20)) continue;
        const std::string& pn = r.pathname;
        if (!(pn.empty() || pn.rfind("[anon", 0) == 0 || pn.find("metadata") != std::string::npos)) continue;
        rgs.push_back({r.start, r.end});
    }
    std::sort(rgs.begin(), rgs.end(), [&](const Rg& a, const Rg& b) {
        auto d = [&](const Rg& x) { return x.s > stringTableBase_ ? x.s - stringTableBase_ : stringTableBase_ - x.s; };
        return d(a) < d(b);
    });

    uint64_t parBase = 0;
    size_t parScanned = 0, parCands = 0;
    std::vector<uint8_t> parBuf;   
    uint64_t parBufAddr = 0;
    for (const auto& rg : rgs) {
        if (expired() || parBase) break;
        for (uint64_t off = 0; off < rg.e - rg.s && !parBase && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
            parScanned += len;
            const uint64_t need0 = static_cast<uint64_t>(a0.ps) * R;
            for (size_t q = need0 + 4; q + 4 + R * (a0.pc - 1) + 4 <= len; q += 4) {
                
                const uint32_t t0v = U32(&buf[q]);
                if ((t0v >> 24) != 0x08) continue;
                bool ok = true;
                for (uint16_t i = 1; i < a0.pc && ok; ++i) ok = U32(&buf[q + i * R]) == t0v + i;
                if (!ok) continue;
                const size_t B = q - 4 - need0;
                ++parCands;
                size_t good = 0;
                for (const auto& an : anchors) {
                    const size_t o = B + static_cast<size_t>(an.ps) * R + 4;
                    if (o + static_cast<size_t>(an.pc - 1) * R + 4 > len) continue;
                    const uint32_t tv = U32(&buf[o]);
                    bool rowOk = (tv >> 24) == 0x08;
                    for (uint16_t i = 1; i < an.pc && rowOk; ++i) rowOk = U32(&buf[o + i * R]) == tv + i;
                    if (rowOk) ++good;
                }
                if (good * 10 >= anchors.size() * 9) { parBase = rg.s + off + B; parBuf = std::move(buf); parBufAddr = rg.s + off; break; }
            }
        }
    }
    if (!parBase) return fail("parameter table not found (scanned " + std::to_string(parScanned >> 20) + "MB, " + std::to_string(parCands) +
                              " token-run candidates, " + std::to_string(anchors.size()) + " anchors; handle@+" + std::to_string(hOff) +
                              " step " + std::to_string(S) + " ps@+" + std::to_string(psOff) + " w" + std::to_string(psW) + ")");

    
    std::vector<uint32_t> vals;
    for (const auto& an : anchors)
        for (uint16_t i = 0; i < an.pc && vals.size() < 400; ++i) {
            const size_t o = static_cast<size_t>(parBase - parBufAddr) + (static_cast<size_t>(an.ps) + i) * R;
            if (o + 4 <= parBuf.size()) vals.push_back(U32(&parBuf[o]));
        }
    uint64_t strBase = 0;
    size_t strCands = 0;
    for (const auto& rg : rgs) {
        if (expired() || strBase) break;
        for (uint64_t off = 0; off < rg.e - rg.s && !strBase && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> sb(len);
            if (mem_.ReadPartial(rg.s + off, sb.data(), len) != len) continue;
            auto isStartAt = [&](int64_t p) { return p > 0 && p < static_cast<int64_t>(len) && sb[p - 1] == 0 && sb[p] >= 0x21; };
            auto identAt = [&](int64_t p) {
                if (!isStartAt(p)) return false;
                size_t n = 0;
                for (int64_t k = p; k < static_cast<int64_t>(len) && n < 96; ++k, ++n) {
                    const uint8_t c = sb[k];
                    if (c == 0) return n > 0;
                    if (c < 0x20 || c == 0x7F) return false;
                }
                return false;
            };
            for (int64_t p0 = 1; p0 < static_cast<int64_t>(len); ++p0) {
                if (!isStartAt(p0)) continue;
                bool ok = true;
                for (size_t k = 1; k < 10 && k < vals.size() && ok; ++k)
                    ok = isStartAt(p0 + static_cast<int64_t>(vals[k]) - static_cast<int64_t>(vals[0]));
                if (!ok) continue;
                ++strCands;
                size_t good = 0;
                for (uint32_t v : vals) if (identAt(p0 + static_cast<int64_t>(v) - static_cast<int64_t>(vals[0]))) ++good;
                if (good * 100 >= vals.size() * 96) { strBase = rg.s + off + p0 - vals[0]; break; }
            }
        }
    }
    if (!strBase) return fail("parameter-name string base not found (" + std::to_string(vals.size()) + " name indices, " + std::to_string(strCands) +
                              " candidates; table@" + hex(parBase) + ")");

    structHandleOff_ = hOff; structPsOff_ = psOff; structPsW_ = psW;
    structParBase_ = parBase; structParRow_ = R; structStrBase_ = strBase;
    structOk_ = true;
    structDiag_ = "structural parameter names: handle@+" + std::to_string(hOff) + " step " + std::to_string(S) + ", parameterStart@+" +
                  std::to_string(psOff) + " w" + std::to_string(psW) + " (" + std::to_string(psOk) + "/" + std::to_string(psTotal) +
                  "), table " + hex(parBase) + ", string base " + hex(strBase) + ", " + std::to_string(anchors.size()) + " anchors";
    return true;
}

void Il2CppContext::ApplyStructuralParameterNames(std::vector<MethodInfo>& methods) {
    if (!structOk_) return;
    for (auto& m : methods) {
        if (m.paramCount == 0 || m.paramCount != m.parameters.size()) continue;
        auto hp = ReadPtr(m.methodInfoAddress + structHandleOff_);
        if (!hp || FixValue(*hp) < 0x10000) continue;
        uint32_t ps = 0;
        if (!mem_.Read(FixValue(*hp) + structPsOff_, &ps, structPsW_)) continue;
        if ((structPsW_ == 2 && ps == 0xFFFF) || (structPsW_ == 1 && ps == 0xFF) || ps == 0xFFFFFFFFu || ps > 4000000) continue;
        std::vector<std::string> names;
        uint32_t prevTok = 0;
        for (uint16_t i = 0; i < m.paramCount; ++i) {
            const uint64_t row = structParBase_ + (static_cast<uint64_t>(ps) + i) * structParRow_;
            uint32_t v[2];
            if (!mem_.Read(row, v, sizeof(v))) break;
            
            if ((v[1] >> 24) != 0x08 || (i > 0 && v[1] != prevTok + 1)) break;
            prevTok = v[1];
            std::string s = mem_.ReadCString(structStrBase_ + v[0], 64);
            if (s.empty()) break;
            names.push_back(std::move(s));
        }
        if (names.size() != m.parameters.size()) continue;
        for (size_t i = 0; i < names.size(); ++i) m.parameters[i].name = names[i];
    }
}














bool Il2CppContext::SolveSignatureParameterNames() {
    GG_TIMED("SolveSignatureParameterNames");
    if (sigOk_) return true;
    ++sigTries_;
    const auto t0 = std::chrono::steady_clock::now();
    auto expired = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::seconds(2); };
    auto fail = [&](const std::string& why) { sigDiag_ = why; return false; };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    if (ptrSz != 8) return fail("64-bit only");

    
    struct Cls { std::vector<uint16_t> pc; std::vector<std::vector<uint64_t>> types; size_t total = 0; };
    std::vector<Cls> classes;
    std::unordered_set<uint64_t> P;
    for (const auto& grp : classMethodGroups_) {
        Cls c;
        bool good = true;
        for (const auto& [mi, pc] : grp) {
            std::vector<uint64_t> tv;
            if (pc > 0) {
                auto pr = ReadPtr(mi + MethodParamsOffset());
                if (!pr || FixValue(*pr) < 0x10000) { good = false; break; }
                std::vector<uint8_t> b(pc * 8);
                if (mem_.ReadPartial(FixValue(*pr), b.data(), b.size()) != b.size()) { good = false; break; }
                for (uint16_t i = 0; i < pc; ++i) { uint64_t v; memcpy(&v, &b[i * 8], 8); tv.push_back(FixValue(v)); }
            }
            c.pc.push_back(pc); c.types.push_back(std::move(tv)); c.total += pc;
        }
        if (!good) continue;
        for (const auto& tv : c.types) for (uint64_t v : tv) P.insert(v);
        if (c.total >= 5) classes.push_back(std::move(c));
    }
    if (classes.size() < 4 || P.size() < 20) return fail("too little data (" + std::to_string(classes.size()) + " classes with 5+ parameters, " + std::to_string(P.size()) + " distinct types)");
    maps_.Refresh();

    
    auto validTypePtr = [&](uint64_t v) {
        const MemoryRegion* r = v >= 0x10000 ? maps_.FindContaining(v) : nullptr;
        if (!r) return false;
        auto e = mem_.ReadU8(v + offsets_.TypeApiType);
        return e && *e >= 0x01 && *e <= 0x1E;
    };
    std::vector<uint64_t> hits;
    size_t typeScanned = 0;
    for (int pass = 0; pass < 2 && hits.size() < 25; ++pass) {
        hits.clear();
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || r.executable || expired()) continue;
            const bool libLike = r.pathname.find("libunity") != std::string::npos || r.pathname.find("libil2cpp") != std::string::npos;
            if (pass == 0 ? !libLike : (libLike || r.end - r.start > (256ull << 20))) continue;
            for (uint64_t off = 0; off < r.end - r.start; off += (64ull << 20)) {
                const uint64_t len = std::min<uint64_t>(64ull << 20, r.end - r.start - off);
                std::vector<uint8_t> buf(len);
                if (mem_.ReadPartial(r.start + off, buf.data(), len) != len) continue;
                typeScanned += len;
                for (size_t i = 0; i + 8 <= len; i += 8) {
                    uint64_t v; memcpy(&v, &buf[i], 8);
                    if (P.count(v & 0x00FFFFFFFFFFFFFFULL)) hits.push_back(r.start + off + i);
                }
            }
        }
    }
    std::sort(hits.begin(), hits.end());
    
    size_t bestLo = 0, bestN = 0;
    for (size_t i = 0; i < hits.size();) {
        size_t j = i;
        while (j + 1 < hits.size() && hits[j + 1] - hits[j] <= 4096) ++j;
        if (j - i + 1 > bestN) { bestN = j - i + 1; bestLo = i; }
        i = j + 1;
    }
    if (bestN < 25) return fail("types[] not found (" + std::to_string(hits.size()) + " hits of " + std::to_string(P.size()) + " known type pointers, best cluster " + std::to_string(bestN) + ", scanned " + std::to_string(typeScanned >> 20) + "MB)");
    
    uint64_t tLo = hits[bestLo], tHi = hits[bestLo + bestN - 1] + 8;
    auto slotValid = [&](uint64_t a) {
        auto v = mem_.ReadU64(a);
        return v && validTypePtr(FixValue(*v));
    };
    for (int bad = 0; tLo >= 8 + 16;) { if (slotValid(tLo - 8)) { tLo -= 8; bad = 0; } else if (++bad >= 3) break; else tLo -= 8; }
    while (!slotValid(tLo)) tLo += 8;
    for (int bad = 0;;) { if (slotValid(tHi)) { tHi += 8; bad = 0; } else if (++bad >= 3) break; else tHi += 8; }
    tHi -= 8;
    while (tHi > tLo && !slotValid(tHi)) tHi -= 8;
    const size_t nTypes = static_cast<size_t>((tHi - tLo) / 8) + 1;
    if (nTypes < 200) return fail("types[] too short (" + std::to_string(nTypes) + " entries at " + hex(tLo) + ")");
    std::vector<uint64_t> tarr(nTypes);
    {
        std::vector<uint8_t> b(nTypes * 8);
        if (mem_.ReadPartial(tLo, b.data(), b.size()) != b.size()) return fail("types[] unreadable");
        for (size_t i = 0; i < nTypes; ++i) { uint64_t v; memcpy(&v, &b[i * 8], 8); tarr[i] = FixValue(v); }
    }
    std::unordered_map<uint64_t, uint32_t> ptrIdx;
    for (size_t i = 0; i < nTypes; ++i) {
        auto it = ptrIdx.find(tarr[i]);
        if (it == ptrIdx.end()) ptrIdx[tarr[i]] = static_cast<uint32_t>(i);
        else it->second = 0xFFFFFFFFu; 
    }

    
    struct Rg { uint64_t s, e; };
    std::vector<Rg> rgs;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable) continue;
        const uint64_t sz = r.end - r.start;
        if (sz < (256u << 10) || sz > (512ull << 20)) continue;
        const std::string& pn = r.pathname;
        if (!(pn.empty() || pn.rfind("[anon", 0) == 0 || pn.find("metadata") != std::string::npos)) continue;
        rgs.push_back({r.start, r.end});
    }
    std::sort(rgs.begin(), rgs.end(), [&](const Rg& a, const Rg& b) {
        auto d = [&](const Rg& x) { return x.s > tLo ? x.s - tLo : tLo - x.s; };
        return d(a) < d(b);
    });
    std::vector<uint32_t> rTok, rType, rName;
    uint64_t tableAddr = 0;
    size_t tblScanned = 0, firstRows = 0;
    for (const auto& rg : rgs) {
        if (expired() || !rTok.empty()) break;
        for (uint64_t off = 0; off < rg.e - rg.s && rTok.empty() && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
            tblScanned += len;
            size_t bestRun = 0, bestAt = 0;
            for (size_t q = 0; q + 36 <= len; q += 4) {
                if (U32(&buf[q + 4]) != 0x08000001u || U32(&buf[q + 16]) != 0x08000002u || U32(&buf[q + 28]) != 0x08000003u) continue;
                if (U32(&buf[q + 8]) >= 0x100000u || U32(&buf[q + 20]) >= 0x100000u || U32(&buf[q + 32]) >= 0x100000u) continue;
                ++firstRows;
                
                size_t run = 0, bad = 0;
                for (size_t k = q; k + 12 <= len; k += 12) {
                    const uint32_t tk = U32(&buf[k + 4]), ty = U32(&buf[k + 8]);
                    if ((tk >> 24) == 0x08 && ty < 0x100000u) { ++run; bad = 0; } else if (++bad >= 3) break;
                }
                if (run > bestRun) { bestRun = run; bestAt = q; }
                if (q > bestAt + bestRun * 12) {} 
            }
            if (bestRun >= 2000) {
                
                size_t startAt = bestAt;
                for (size_t q = 0; q + 36 <= bestAt; q += 4) {
                    if (U32(&buf[q + 4]) != 0x08000001u || U32(&buf[q + 16]) != 0x08000002u || U32(&buf[q + 28]) != 0x08000003u) continue;
                    size_t run = 0, bad = 0;
                    for (size_t k = q; k + 12 <= len; k += 12) {
                        const uint32_t tk = U32(&buf[k + 4]), ty = U32(&buf[k + 8]);
                        if ((tk >> 24) == 0x08 && ty < 0x100000u) { ++run; bad = 0; } else if (++bad >= 3) break;
                    }
                    if (q + run * 12 >= bestAt) { startAt = q; break; }
                }
                size_t bad = 0;
                for (size_t k = startAt; k + 12 <= len; k += 12) {
                    const uint32_t tk = U32(&buf[k + 4]), ty = U32(&buf[k + 8]);
                    if ((tk >> 24) == 0x08 && ty < 0x100000u) { rName.push_back(U32(&buf[k])); rTok.push_back(tk); rType.push_back(ty); bad = 0; }
                    else if (++bad >= 3) break;
                    else { rName.push_back(0xFFFFFFFFu); rTok.push_back(0); rType.push_back(0xFFFFFFFFu); }
                }
                tableAddr = rg.s + off + startAt;
            }
        }
    }
    if (rTok.size() < 2000) return fail("parameter table not found (types[] " + hex(tLo) + " x" + std::to_string(nTypes) + "; scanned " + std::to_string(tblScanned >> 20) +
                                        "MB, " + std::to_string(firstRows) + " first-row candidates)");

    
    std::unordered_map<uint64_t, std::vector<uint32_t>> gram;
    auto gkey = [](uint32_t a, uint32_t b, uint32_t c) { return (static_cast<uint64_t>(a) << 42) ^ (static_cast<uint64_t>(b) << 21) ^ c; };
    for (size_t k = 0; k + 2 < rType.size(); ++k)
        if (rType[k] != 0xFFFFFFFFu && rType[k + 1] != 0xFFFFFFFFu && rType[k + 2] != 0xFFFFFFFFu)
            gram[gkey(rType[k], rType[k + 1], rType[k + 2])].push_back(static_cast<uint32_t>(k));

    
    auto sequenceOf = [&](const Cls& c, int shift, std::vector<uint32_t>& X) {
        X.clear();
        for (const auto& tv : c.types)
            for (uint64_t v : tv) {
                auto it = ptrIdx.find(v);
                if (it == ptrIdx.end() || it->second == 0xFFFFFFFFu) return false;
                const int64_t ix = static_cast<int64_t>(it->second) + shift;
                if (ix < 0) return false;
                X.push_back(static_cast<uint32_t>(ix));
            }
        return X.size() >= 5;
    };
    auto locate = [&](const std::vector<uint32_t>& X, size_t& pos) {
        auto it = gram.find(gkey(X[0], X[1], X[2]));
        if (it == gram.end()) return 0;
        int found = 0;
        for (uint32_t k : it->second) {
            if (k + X.size() > rType.size()) continue;
            bool ok = true;
            for (size_t j = 0; j < X.size() && ok; ++j) ok = rType[k + j] == X[j];
            
            for (size_t j = 1; j < X.size() && ok; ++j) ok = rTok[k + j] == rTok[k + j - 1] + 1;
            if (ok) { pos = k; ++found; }
        }
        return found;
    };
    int bestShift = 0;
    size_t bestUnique = 0, bestTested = 0;
    for (int shift = -4; shift <= 4; ++shift) {
        size_t uniq = 0, tested = 0;
        for (const auto& c : classes) {
            std::vector<uint32_t> X;
            if (!sequenceOf(c, shift, X)) continue;
            ++tested;
            size_t pos = 0;
            if (locate(X, pos) == 1) ++uniq;
        }
        if (uniq > bestUnique) { bestUnique = uniq; bestTested = tested; bestShift = shift; }
    }
    if (bestUnique < 4 || bestUnique * 2 < bestTested)
        return fail("no class proves the type sequence (" + std::to_string(bestUnique) + " unique of " + std::to_string(bestTested) + " tested; types[] " + hex(tLo) + " x" +
                    std::to_string(nTypes) + ", table " + hex(tableAddr) + " x" + std::to_string(rTok.size()) + " rows)");

    
    std::vector<uint32_t> vals;
    for (const auto& c : classes) {
        std::vector<uint32_t> X;
        size_t pos = 0;
        if (!sequenceOf(c, bestShift, X) || locate(X, pos) != 1) continue;
        for (size_t j = 0; j < X.size() && vals.size() < 400; ++j) vals.push_back(rName[pos + j]);
    }
    uint64_t strBase = 0;
    size_t strCands = 0;
    for (const auto& rg : rgs) {
        if (expired() || strBase) break;
        for (uint64_t off = 0; off < rg.e - rg.s && !strBase && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> sb(len);
            if (mem_.ReadPartial(rg.s + off, sb.data(), len) != len) continue;
            auto isStartAt = [&](int64_t p) { return p > 0 && p < static_cast<int64_t>(len) && sb[p - 1] == 0 && sb[p] >= 0x21; };
            auto identAt = [&](int64_t p) {
                if (!isStartAt(p)) return false;
                size_t n = 0;
                for (int64_t k = p; k < static_cast<int64_t>(len) && n < 96; ++k, ++n) {
                    const uint8_t ch = sb[k];
                    if (ch == 0) return n > 0;
                    if (ch < 0x20 || ch == 0x7F) return false;
                }
                return false;
            };
            for (int64_t p0 = 1; p0 < static_cast<int64_t>(len); ++p0) {
                if (!isStartAt(p0)) continue;
                bool ok = true;
                for (size_t k = 1; k < 10 && k < vals.size() && ok; ++k)
                    ok = isStartAt(p0 + static_cast<int64_t>(vals[k]) - static_cast<int64_t>(vals[0]));
                if (!ok) continue;
                ++strCands;
                size_t good = 0;
                for (uint32_t v : vals) if (identAt(p0 + static_cast<int64_t>(v) - static_cast<int64_t>(vals[0]))) ++good;
                if (good * 100 >= vals.size() * 96) { strBase = rg.s + off + p0 - vals[0]; break; }
            }
        }
    }
    if (!strBase) return fail("name string base not found (" + std::to_string(vals.size()) + " name indices, " + std::to_string(strCands) + " candidates; " +
                              std::to_string(bestUnique) + " classes proven, shift " + std::to_string(bestShift) + ")");

    sigPtrIdx_ = std::move(ptrIdx);
    sigShift_ = bestShift;
    sigType_ = std::move(rType); sigTok_ = std::move(rTok); sigName_ = std::move(rName);
    sigGram_ = std::move(gram);
    sigStrBase_ = strBase;
    sigOk_ = true;
    sigDiag_ = "signature parameter names: types[] " + hex(tLo) + " x" + std::to_string(nTypes) + ", table " + hex(tableAddr) + " x" +
               std::to_string(sigTok_.size()) + " rows, index shift " + std::to_string(bestShift) + ", " + std::to_string(bestUnique) + "/" +
               std::to_string(bestTested) + " classes proven, string base " + hex(strBase);
    return true;
}

void Il2CppContext::ApplySignatureParameterNames(std::vector<MethodInfo>& methods) {
    if (!sigOk_ || methods.empty()) return;
    
    std::vector<uint32_t> X;
    std::vector<size_t> perMethod; 
    for (auto& m : methods) {
        if (m.paramCount == 0) { perMethod.push_back(0); continue; }
        if (m.paramCount != m.parameters.size()) return;
        auto pr = ReadPtr(m.methodInfoAddress + MethodParamsOffset());
        if (!pr || FixValue(*pr) < 0x10000) return;
        std::vector<uint8_t> b(m.paramCount * 8);
        if (mem_.ReadPartial(FixValue(*pr), b.data(), b.size()) != b.size()) return;
        for (uint16_t i = 0; i < m.paramCount; ++i) {
            uint64_t v; memcpy(&v, &b[i * 8], 8);
            auto it = sigPtrIdx_.find(FixValue(v));
            if (it == sigPtrIdx_.end() || it->second == 0xFFFFFFFFu) return;
            const int64_t ix = static_cast<int64_t>(it->second) + sigShift_;
            if (ix < 0) return;
            X.push_back(static_cast<uint32_t>(ix));
        }
        perMethod.push_back(m.paramCount);
    }
    if (X.size() < 5) return; 
    auto gk = [](uint32_t a, uint32_t b, uint32_t c) { return (static_cast<uint64_t>(a) << 42) ^ (static_cast<uint64_t>(b) << 21) ^ c; };
    auto it = sigGram_.find(gk(X[0], X[1], X[2]));
    if (it == sigGram_.end()) return;
    size_t pos = 0;
    int found = 0;
    for (uint32_t k : it->second) {
        if (k + X.size() > sigType_.size()) continue;
        bool ok = true;
        for (size_t j = 0; j < X.size() && ok; ++j) ok = sigType_[k + j] == X[j];
        for (size_t j = 1; j < X.size() && ok; ++j) ok = sigTok_[k + j] == sigTok_[k + j - 1] + 1;
        if (ok) { pos = k; ++found; }
    }
    if (found != 1) return;
    size_t row = pos;
    for (size_t mi = 0; mi < methods.size(); ++mi) {
        for (size_t i = 0; i < perMethod[mi]; ++i, ++row) {
            std::string s = mem_.ReadCString(sigStrBase_ + sigName_[row], 64);
            if (!s.empty()) methods[mi].parameters[i].name = s;
        }
    }
}








namespace {
inline uint32_t RU32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
}

bool Il2CppContext::FindRawFieldTable() {
    GG_TIMED("FindRawFieldTable");
    if (rawFieldOk_) return true;
    if (rawFieldTried_) return false;
    rawFieldTried_ = true;
    auto fail = [&](const std::string& why) { rawFieldDiag_ = "raw field table: " + why; return false; };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    if (!rawLayoutOk_) return fail("typedef layout unknown");
    const auto t0 = std::chrono::steady_clock::now();
    auto expired = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::seconds(2); };

    
    struct Anc { uint32_t fs; uint16_t fc; std::vector<uint64_t> names; uint64_t cls = 0; };
    std::vector<Anc> anchors;
    uint64_t someHandle = 0;
    for (const auto& e : classIndex_) {
        if (anchors.size() >= 80) break;
        auto fc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountFields);
        auto fl = ReadPtr(e.classAddress + offsets_.ClassApiFieldsLink);
        auto th = ReadPtr(e.classAddress + offsets_.ClassApiTypeMetadataHandle);
        if (!fc || *fc < 2 || *fc > 64 || !fl || FixValue(*fl) < 0x10000 || !th || FixValue(*th) < 0x10000) continue;
        std::vector<uint8_t> rec(rawRecSize_ + 4);
        if (mem_.ReadPartial(FixValue(*th), rec.data(), rec.size()) != rec.size()) continue;
        uint16_t rfc; memcpy(&rfc, &rec[rawFcOff_], 2);
        if (rfc != *fc) continue;
        Anc a; a.fs = RU32(&rec[rawFsOff_]); a.fc = *fc; a.cls = e.classAddress;
        for (uint16_t j = 0; j < *fc; ++j) {
            auto np = ReadPtr(FixValue(*fl) + static_cast<uint64_t>(j) * offsets_.ClassApiFieldsStep + fieldNameOff_);
            if (!np || FixValue(*np) < 0x10000) { a.names.clear(); break; }
            a.names.push_back(FixValue(*np));
        }
        if (a.names.size() != a.fc) continue;
        someHandle = FixValue(*th);
        anchors.push_back(std::move(a));
    }
    if (anchors.size() < 6) return fail("too few anchor classes with live fields (" + std::to_string(anchors.size()) + ")");

    maps_.Refresh();
    struct Rg { uint64_t s, e; };
    std::vector<Rg> rgs;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable) continue;
        const uint64_t sz = r.end - r.start;
        if (sz < (256u << 10) || sz > (512ull << 20)) continue;
        const std::string& pn = r.pathname;
        if (!(pn.empty() || pn.rfind("[anon", 0) == 0 || pn.find("metadata") != std::string::npos)) continue;
        rgs.push_back({r.start, r.end});
    }
    std::sort(rgs.begin(), rgs.end(), [&](const Rg& a, const Rg& b) {
        auto d = [&](const Rg& x) { return x.s > someHandle ? x.s - someHandle : someHandle - x.s; };
        return d(a) < d(b);
    });

    size_t scanned = 0, firstRows = 0;
    for (const auto& rg : rgs) {
        if (expired() || rawFieldOk_) break;
        for (uint64_t off = 0; off < rg.e - rg.s && !rawFieldOk_ && !expired(); off += (120ull << 20)) {
            const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
            scanned += len;
            for (uint32_t col : {8u, 4u}) {
                
                std::vector<size_t> cands;
                for (size_t q = 0; q + 36 <= len; q += 4) {
                    if (RU32(&buf[q + col]) != 0x04000001u || RU32(&buf[q + 12 + col]) != 0x04000002u || RU32(&buf[q + 24 + col]) != 0x04000003u) continue;
                    if (RU32(&buf[q]) >= 0x10000000u && col != 0) {   continue; }
                    cands.push_back(q);
                    ++firstRows;
                }
                if (cands.empty()) continue;
                auto runOf = [&](size_t q) {
                    size_t run = 0, bad = 0;
                    for (size_t k = q; k + 12 <= len; k += 12) {
                        if ((RU32(&buf[k + col]) >> 24) == 0x04) { ++run; bad = 0; } else if (++bad >= 3) break;
                    }
                    return run;
                };
                size_t bestQ = cands[0], bestRun = 0;
                for (size_t q : cands) { const size_t r = runOf(q); if (r > bestRun) { bestRun = r; bestQ = q; } }
                if (bestRun < 1000) continue;
                size_t t0q = bestQ;
                for (size_t q : cands) { if (q < bestQ && q + runOf(q) * 12 >= bestQ) { t0q = q; break; } }
                
                std::map<int64_t, size_t> baseVotes;
                size_t good = 0;
                for (const auto& a : anchors) {
                    const size_t o = t0q + static_cast<size_t>(a.fs) * 12;
                    if (o + static_cast<size_t>(a.fc) * 12 > len) continue;
                    bool ok = true;
                    const uint32_t tk0 = RU32(&buf[o + col]);
                    if ((tk0 >> 24) != 0x04) continue;
                    for (uint16_t j = 1; j < a.fc && ok; ++j) ok = RU32(&buf[o + j * 12 + col]) == tk0 + j;
                    if (!ok) continue;
                    
                    const int64_t b0 = static_cast<int64_t>(a.names[0]) - static_cast<int64_t>(RU32(&buf[o]));
                    bool same = true;
                    for (uint16_t j = 1; j < a.fc && same; ++j)
                        same = static_cast<int64_t>(a.names[j]) - static_cast<int64_t>(RU32(&buf[o + j * 12])) == b0;
                    if (!same) continue;
                    ++good;
                    ++baseVotes[b0];
                }
                size_t bv = 0; int64_t bb = 0;
                for (const auto& kv : baseVotes) if (kv.second > bv) { bv = kv.second; bb = kv.first; }
                if (good >= 4 && bv * 10 >= anchors.size() * 6) {
                    rawFieldT0_ = rg.s + off + t0q;
                    rawFieldCol_ = col;
                    rawFieldBase_ = static_cast<uint64_t>(bb);
                    rawFieldOk_ = true;
                    rawFieldDiag_ = "raw field table: " + hex(rawFieldT0_) + " (token column " + std::to_string(col) + "), string base " + hex(rawFieldBase_) +
                                    ", " + std::to_string(bv) + "/" + std::to_string(anchors.size()) + " anchor classes agree";
                    return true;
                }
                rawFieldDiag_ = "raw field table: candidate " + hex(rg.s + off + t0q) + " col " + std::to_string(col) + " run " + std::to_string(bestRun) +
                                " proved only " + std::to_string(good) + "/" + std::to_string(anchors.size()) + " anchors";
            }
        }
    }
    
    
    
    
    const auto t1 = std::chrono::steady_clock::now();
    auto expired2 = [&] { return std::chrono::steady_clock::now() - t1 > std::chrono::seconds(2); };
    if (!rawFieldOk_) {
        const Anc* a0 = nullptr;
        for (const auto& a : anchors) {
            if (a.fc < 3) continue;
            const int64_t d1 = static_cast<int64_t>(a.names[1]) - static_cast<int64_t>(a.names[0]);
            const int64_t d2 = static_cast<int64_t>(a.names[2]) - static_cast<int64_t>(a.names[1]);
            if (d1 != 0 && d2 != 0 && d1 != d2) { a0 = &a; break; }
        }
        size_t cands = 0, tryScanned = 0;
        std::string hitDiag;
        if (a0) {
            const uint32_t D1 = static_cast<uint32_t>(static_cast<int64_t>(a0->names[1]) - static_cast<int64_t>(a0->names[0]));
            const uint32_t D2 = static_cast<uint32_t>(static_cast<int64_t>(a0->names[2]) - static_cast<int64_t>(a0->names[1]));
            for (const auto& rg : rgs) {
                if (expired2() || rawFieldOk_) break;
                for (uint64_t off = 0; off < rg.e - rg.s && !rawFieldOk_ && !expired2(); off += (120ull << 20)) {
                    const uint64_t len = std::min<uint64_t>(128ull << 20, rg.e - rg.s - off);
                    std::vector<uint8_t> buf(len);
                    if (mem_.ReadPartial(rg.s + off, buf.data(), len) != len) continue;
                    tryScanned += len;
                    for (uint32_t S : {8u, 12u, 16u}) {
                        for (size_t q = 0; q + 2 * S + 4 <= len && !rawFieldOk_; q += 4) {
                            if (RU32(&buf[q + S]) - RU32(&buf[q]) != D1) continue;
                            if (RU32(&buf[q + 2 * S]) - RU32(&buf[q + S]) != D2) continue;
                            ++cands;
                            const uint64_t rowAddr = rg.s + off + q;       
                            
                            
                            
                            const size_t win = 8u << 20;
                            const size_t lo = q > win ? q - win : 0, hi = std::min<size_t>(static_cast<size_t>(len), q + win);
                            struct Found { const Anc* a; int64_t pos; int64_t base; };
                            std::vector<Found> found;
                            for (const auto& a : anchors) {
                                if (a.fc < 2) continue;
                                const uint32_t d1 = static_cast<uint32_t>(static_cast<int64_t>(a.names[1]) - static_cast<int64_t>(a.names[0]));
                                if (d1 == 0) continue;
                                const bool has2 = a.fc >= 3;
                                const uint32_t d2 = has2 ? static_cast<uint32_t>(static_cast<int64_t>(a.names[2]) - static_cast<int64_t>(a.names[1])) : 0;
                                int hitsN = 0;
                                size_t at = 0;
                                int64_t bAt = 0;
                                for (size_t pp = lo; pp + static_cast<size_t>(a.fc) * S + 4 <= hi; pp += 4) {
                                    if (RU32(&buf[pp + S]) - RU32(&buf[pp]) != d1) continue;
                                    if (has2 && RU32(&buf[pp + 2 * S]) - RU32(&buf[pp + S]) != d2) continue;
                                    const int64_t b0 = static_cast<int64_t>(a.names[0]) - static_cast<int64_t>(RU32(&buf[pp]));
                                    bool ok = true;
                                    for (uint16_t j = 1; j < a.fc && ok; ++j)
                                        ok = static_cast<int64_t>(a.names[j]) - static_cast<int64_t>(RU32(&buf[pp + static_cast<size_t>(j) * S])) == b0;
                                    if (!ok) continue;
                                    if (++hitsN > 1) break;
                                    at = pp; bAt = b0;
                                }
                                if (hitsN == 1) found.push_back({&a, (static_cast<int64_t>(at) - static_cast<int64_t>(q)) / static_cast<int64_t>(S), bAt});
                            }
                            std::map<int64_t, size_t> baseVotes;
                            for (const auto& f : found) ++baseVotes[f.base];
                            size_t bv = 0; int64_t bb = 0;
                            for (const auto& kv : baseVotes) if (kv.second > bv) { bv = kv.second; bb = kv.first; }
                            hitDiag += " [hit " + hex(rowAddr) + " row " + std::to_string(S) + "B: " + std::to_string(found.size()) + "/" +
                                       std::to_string(anchors.size()) + " anchor classes located nearby, one string base for " + std::to_string(bv) + "]";
                            if (found.size() >= 6 && bv * 10 >= found.size() * 8) {
                                
                                std::map<uint64_t, std::map<int64_t, size_t>> perImg;
                                std::map<int64_t, size_t> all;
                                for (const auto& f : found) {
                                    if (f.base != bb) continue;
                                    const int64_t delta = f.pos - (static_cast<int64_t>(f.a->fs) - static_cast<int64_t>(a0->fs));
                                    ++perImg[ClassImageAddr(f.a->cls)][delta];
                                    ++all[delta];
                                }
                                rawImgDelta_.clear();
                                for (const auto& im : perImg) {
                                    size_t m = 0; int64_t d = 0;
                                    for (const auto& kv : im.second) if (kv.second > m) { m = kv.second; d = kv.first; }
                                    rawImgDelta_[im.first] = static_cast<int32_t>(d);
                                }
                                size_t m = 0; int64_t d = 0;
                                for (const auto& kv : all) if (kv.second > m) { m = kv.second; d = kv.first; }
                                rawDeltaDefault_ = static_cast<int32_t>(d);
                                rawFieldT0_ = rowAddr - static_cast<uint64_t>(a0->fs) * S;
                                rawFieldStride_ = S; rawFieldTokenless_ = true;
                                rawFieldBase_ = static_cast<uint64_t>(bb);
                                rawFieldOk_ = true;
                                std::string dl;
                                for (const auto& kv : all) dl += " " + std::to_string(kv.first) + "x" + std::to_string(kv.second);
                                rawFieldDiag_ = "raw field table: " + hex(rowAddr) + " (no tokens, row " + std::to_string(S) + " bytes), string base " + hex(rawFieldBase_) + ", " +
                                                std::to_string(bv) + "/" + std::to_string(anchors.size()) + " anchor classes agree; index offsets (record index vs real row):" + dl;
                            }
                        }
                        if (rawFieldOk_) break;
                    }
                }
            }
        }
        if (rawFieldOk_) return true;
        rawFieldDiag_ = "raw field table: not found (token scan " + std::to_string(scanned >> 20) + "MB/" + std::to_string(firstRows) +
                        " first rows; tokenless scan " + std::to_string(tryScanned >> 20) + "MB, " + std::to_string(cands) + " pair-signature hits, " +
                        std::to_string(anchors.size()) + " anchors" + (a0 ? "" : ", none with 3 distinct name steps") + ")" + hitDiag;
    }
    return rawFieldOk_;
}

std::vector<FieldInfo> Il2CppContext::GetClassFieldsFromRawMetadata(const ClassInfo& cls) {
    std::vector<FieldInfo> fields;
    if (!rawLayoutTried_) { rawLayoutTried_ = true; MetadataLayoutDiag(); }
    if (!rawLayoutOk_ || !FindRawFieldTable()) return fields;
    auto th = ReadPtr(cls.classAddress + offsets_.ClassApiTypeMetadataHandle);
    if (!th || FixValue(*th) < 0x10000) return fields;
    std::vector<uint8_t> rec(rawRecSize_ + 4);
    if (mem_.ReadPartial(FixValue(*th), rec.data(), rec.size()) != rec.size()) return fields;
    uint16_t fc; memcpy(&fc, &rec[rawFcOff_], 2);
    const uint32_t fs = RU32(&rec[rawFsOff_]);
    if (fc == 0 || fc > 1024 || fs > 4000000) return fields;
    int32_t delta = rawDeltaDefault_;
    {
        auto it = rawImgDelta_.find(ClassImageAddr(cls.classAddress));
        if (it != rawImgDelta_.end()) delta = it->second;
    }
    for (uint16_t j = 0; j < fc; ++j) {
        uint8_t row[16] = {0};
        const uint32_t stride = rawFieldTokenless_ ? rawFieldStride_ : 12;
        if (!mem_.Read(rawFieldT0_ + static_cast<uint64_t>(static_cast<int64_t>(fs) + delta + j) * stride, row, std::min<uint32_t>(stride, sizeof(row)))) break;
        if (!rawFieldTokenless_ && (RU32(row + rawFieldCol_) >> 24) != 0x04) break;
        FieldInfo f;
        f.fieldName = mem_.ReadCString(rawFieldBase_ + RU32(row), 128);
        if (f.fieldName.empty()) break;
        f.offsetUnknown = true;
        f.access = "public";
        
        if (cls.isEnum) {
            if (f.fieldName == "value__") f.type = "int";
            else { f.type = cls.className; f.isConst = true; }
        } else {
            f.type = "?";
        }
        fields.push_back(std::move(f));
    }
    return fields;
}






std::string Il2CppContext::EmbeddedMetadataDiag() {
    const auto t0 = std::chrono::steady_clock::now();
    maps_.Refresh();
    std::string out = "embedded metadata header:";
    size_t found = 0, scanned = 0;
    const uint8_t magic[4] = {0xAF, 0x1B, 0xB1, 0xFA};
    for (const auto& r : maps_.Regions()) {
        if (!r.readable) continue;
        if (std::chrono::steady_clock::now() - t0 > std::chrono::seconds(6)) { out += " (time budget)"; break; }
        const uint64_t sz = r.end - r.start;
        if (sz < 4096 || sz > (700ull << 20)) continue;
        for (uint64_t off = 0; off < sz; off += (64ull << 20)) {
            const uint64_t len = std::min<uint64_t>(64ull << 20, sz - off);
            std::vector<uint8_t> buf(len);
            if (mem_.ReadPartial(r.start + off, buf.data(), len) != len) continue;
            scanned += len;
            for (size_t i = 0; i + 4 <= len;) {
                const void* h = memchr(&buf[i], magic[0], len - i - 3);
                if (!h) break;
                const size_t p = static_cast<const uint8_t*>(h) - buf.data();
                i = p + 1;
                if (memcmp(&buf[p], magic, 4) != 0 || p + 16 > len) continue;
                uint32_t ver; memcpy(&ver, &buf[p + 4], 4);
                if (ver < 16 || ver > 200) continue;
                ++found;
                if (found > 4) continue;
                char b[200];
                snprintf(b, sizeof(b), " [@0x%llx in %s (%s%s%s) version %u; sections(offset,size,count):",
                         (unsigned long long)(r.start + off + p),
                         r.pathname.empty() ? "anon" : r.pathname.substr(r.pathname.rfind('/') == std::string::npos ? 0 : r.pathname.rfind('/') + 1).c_str(),
                         r.readable ? "r" : "-", r.writable ? "w" : "-", r.executable ? "x" : "-", ver);
                out += b;
                
                for (size_t s = 0; s < 40 && p + 8 + (s + 1) * 12 <= len; ++s) {
                    uint32_t v[3]; memcpy(v, &buf[p + 8 + s * 12], 12);
                    snprintf(b, sizeof(b), " %zu:(%x,%x,%x)", s, v[0], v[1], v[2]);
                    out += b;
                }
                out += "]";
            }
        }
    }
    out += " found " + std::to_string(found) + " header(s) in " + std::to_string(scanned >> 20) + "MB";
    return out;
}





std::vector<uint64_t> Il2CppContext::FindInstances(uint64_t classAddr, size_t maxResults, bool fast) {
    std::vector<uint64_t> out;
    if (classAddr < 0x10000) return out;
    
    
    if (fast && heapHints_.empty()) return out;
    maps_.Refresh();
    std::vector<MemoryRegion> regs;
    for (const auto& r : maps_.Regions()) {
        const uint64_t sz = r.end - r.start;
        if (!r.readable || !r.writable || r.executable || sz < 4096 || sz > (1ull << 30)) continue;
        const std::string& pn = r.pathname;
        if (!(pn.empty() || pn.rfind("[anon", 0) == 0)) continue;
        
        if (pn.rfind("[anon:dalvik", 0) == 0 || pn.rfind("[anon:linker", 0) == 0 || pn.rfind("[anon:stack", 0) == 0 ||
            pn.rfind("[anon:thread", 0) == 0 || pn.rfind("[anon:GWP", 0) == 0 || pn.rfind("[anon:bionic", 0) == 0 ||
            pn.rfind("[anon:cfi", 0) == 0) continue;
        if (fast && !heapHints_.empty()) {
            bool hinted = false;
            for (const auto& h : heapHints_) if (r.start < h.second && r.end > h.first) { hinted = true; break; }
            if (!hinted) continue;
        }
        regs.push_back(r);
    }
    std::vector<uint64_t> targets{classAddr};
    if (is64Bit_) targets.push_back(classAddr | (0xB4ull << 56)); 
    for (uint64_t a : scan_->FindAlignedWords(targets, regs, is64Bit_, 1024ull * 1024 * 1024)) {
        auto mon = ReadPtr(a + (is64Bit_ ? 8 : 4));
        if (!mon) continue;
        const uint64_t m = FixValue(*mon);
        if (m != 0 && !maps_.FindContaining(m)) continue;
        out.push_back(a);
        if (out.size() >= maxResults) break;
    }
    std::sort(out.begin(), out.end());
    if (!fast) {
        
        for (uint64_t a : out) {
            const auto* r = maps_.FindContaining(a);
            if (!r) continue;
            bool known = false;
            for (const auto& h : heapHints_) if (h.first == r->start && h.second == r->end) { known = true; break; }
            if (!known) heapHints_.emplace_back(r->start, r->end);
        }
    }
    return out;
}
