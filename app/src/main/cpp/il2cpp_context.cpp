#include "il2cpp_context.h"
#include "arm_breakpoint_tracer.h"
#include <algorithm>
#include <regex>
#include <sstream>
#include <iomanip>
#include <unordered_set>
#include <unordered_map>
#include <map>
#include <set>
#include <chrono>
#include <cinttypes>
#include <atomic>
#include <thread>
#include <sys/ptrace.h>













std::optional<uint64_t> Il2CppContext::ReadPtr(uint64_t address) {
    if (is64Bit_) {
        return mem_.ReadU64(address);
    }
    auto v = mem_.ReadU32(address);
    if (!v) return std::nullopt;
    return static_cast<uint64_t>(*v);
}

uint64_t Il2CppContext::FixValue(uint64_t v) const {
    
    
    
    return is64Bit_ ? (v & 0x00FFFFFFFFFFFFFFULL) : (v & 0xFFFFFFFFULL);
}

bool Il2CppContext::LocateIl2Cpp(std::string& error) {
    if (!maps_.Refresh()) {
        error = "failed to read /proc/pid/maps (process gone or permission denied)";
        return false;
    }

    auto regions = maps_.FindByPathContains("libil2cpp");
    const char* how = "libil2cpp";
    if (regions.empty()) {
        
        
        auto splitRegions = maps_.FindByPathContains("split_config.");
        for (const auto& r : splitRegions) {
            if (!r.executable) continue;
            if (!scan_->FindString(":il2cpp", r.start, r.end).empty()) {
                regions.push_back(r);
            }
        }
        how = "split_config apk";
    }
    if (regions.empty()) {
        
        
        
        regions = maps_.FindByPathContains("libunity.so");
        how = "libunity.so (IL2CPP merged into Unity)";
    }
    if (regions.empty()) {
        std::set<std::string> uniqueLibs;
        for (const auto& r : maps_.Regions()) {
            if (!r.pathname.empty() && r.pathname[0] == '/') {
                uniqueLibs.insert(r.pathname);
            }
        }
        std::string sample;
        int count = 0;
        for (const auto& p : uniqueLibs) {
            if (count++ < 8) {
                if (!sample.empty()) sample += ", ";
                size_t slash = p.rfind('/');
                sample += (slash != std::string::npos) ? p.substr(slash + 1) : p;
            }
        }
        error = "neither libil2cpp.so nor libunity.so found in target process memory (" +
                std::to_string(uniqueLibs.size()) + " mapped files, e.g. [" + sample + "])";
        return false;
    }
    return SetCodeModule(regions, how);
}

bool Il2CppContext::SetCodeModule(const std::vector<MemoryRegion>& regions, const std::string& how) {
    
    
    
    
    
    
    
    
    
    
    if (regions.empty()) return false;
    const MemoryRegion* code = nullptr;
    for (const auto& r : regions) {
        if (!r.executable) continue;
        if (!code || (r.end - r.start) > (code->end - code->start)) code = &r;
    }
    if (!code) code = &regions.front();

    uint64_t base = 0;
    for (const auto& r : maps_.Regions()) {
        if (r.pathname != code->pathname) continue;
        if (r.fileOffset != 0) continue;
        if (r.start > code->start) continue;
        if (r.start > base) base = r.start;
    }
    if (base == 0 || base > code->start) base = code->start - code->fileOffset;

    il2cppStart_ = base;
    il2cppEnd_ = code->end;
    for (const auto& r : maps_.Regions()) {
        
        
        if (r.pathname != code->pathname) continue;
        if (r.start < base || r.start > base + 0x40000000ULL) continue;
        if (r.end > il2cppEnd_) il2cppEnd_ = r.end;
    }

    size_t slash = code->pathname.rfind('/');
    std::string file = slash == std::string::npos ? code->pathname : code->pathname.substr(slash + 1);
    char d[320];
    snprintf(d, sizeof(d),
             "il2cpp code module: %s via %s — base=0x%" PRIx64 " end=0x%" PRIx64 " (code seg 0x%" PRIx64
             " fileOff=0x%" PRIx64 ", %zu matching regions)",
             file.c_str(), how.c_str(), il2cppStart_, il2cppEnd_, code->start, code->fileOffset, regions.size());
    moduleDiag_ = d;
    return true;
}

bool Il2CppContext::ResolveCodeModuleFromClass(uint64_t classAddr) {
    
    
    
    auto methodCount = mem_.ReadU16(classAddr + offsets_.ClassApiCountMethods);
    auto methodsLink = ReadPtr(classAddr + offsets_.ClassApiMethodsLink);
    if (!methodCount || !methodsLink || *methodCount == 0 || FixValue(*methodsLink) < 0x10000) return false;
    const uint64_t ptrSize = is64Bit_ ? 8 : 4;
    maps_.Refresh();
    for (uint16_t i = 0; i < std::min<uint16_t>(*methodCount, 16); ++i) {
        auto method = ReadPtr(FixValue(*methodsLink) + methodsArrayBias_ + i * ptrSize);
        if (!method || FixValue(*method) < 0x10000) continue;
        auto fn = ReadPtr(FixValue(*method) + methodPointerOff_); 
        if (!fn || FixValue(*fn) < 0x10000) continue;
        const MemoryRegion* r = maps_.FindContaining(FixValue(*fn));
        if (!r || !r->executable || r->pathname.empty()) continue;
        return SetCodeModule(maps_.FindByPathContains(r->pathname), "method pointer");
    }
    return false;
}

bool Il2CppContext::ModuleOffsetsFor(uint64_t va, uint64_t& rva, uint64_t& fileOffset) {
    
    
    const MemoryRegion* region = maps_.FindContaining(va);
    if (!region) {
        
        maps_.Refresh();
        region = maps_.FindContaining(va);
    }
    if (!region || region->pathname.empty() || region->pathname[0] != '/') return false;

    
    
    
    
    
    
    uint64_t base = 0;
    for (const auto& r : maps_.Regions()) {
        if (r.pathname != region->pathname) continue;
        if (r.fileOffset != 0) continue;
        if (r.start > va) continue;
        if (r.start > base) base = r.start;
    }
    
    
    
    if (base == 0 || base > va) base = region->start - region->fileOffset;
    rva = va - base;
    
    
    
    fileOffset = region->fileOffset + (va - region->start);
    return true;
}

bool Il2CppContext::LocateGlobalMetadata(std::string& error) {
    maps_.Refresh();
    auto regions = maps_.FindByPathContains("global-metadata.dat");

    if (regions.empty()) {
        
        auto candidates = maps_.FindAnonymousHeapLike();
        for (const auto& r : candidates) {
            if (is64Bit_ && r.start < 0x100000000ULL) continue;
            uint64_t scanEnd = std::min<uint64_t>(r.end, r.start + 64ull * 1024 * 1024);
            if (!scan_->FindString("Assembly-CSharp", r.start, scanEnd, 1).empty() ||
                !scan_->FindStringNoTerminator("Assembly-CSharp", r.start, scanEnd, 1).empty() ||
                !scan_->FindString("<Module>", r.start, scanEnd, 1).empty() ||
                !scan_->FindString("mscorlib.dll", r.start, scanEnd, 1).empty() ||
                !scan_->FindStringNoTerminator(":EnsureCapacity", r.start, scanEnd, 1).empty()) {
                regions.push_back(r);
            }
        }
    }

    if (regions.empty()) {
        error = "global-metadata.dat not found in memory (not yet loaded, or obfuscated/encrypted — "
                "see note on custom metadata loaders)";
        return false;
    }

    globalMetadataStart_ = std::min_element(regions.begin(), regions.end(),
        [](auto& a, auto& b) { return a.start < b.start; })->start;
    globalMetadataEnd_ = std::max_element(regions.begin(), regions.end(),
        [](auto& a, auto& b) { return a.end < b.end; })->end;
    return true;
}

bool Il2CppContext::DetectVersionAndLoadOffsets(std::string& error) {
    
    
    auto rawVersion = mem_.ReadU32(globalMetadataStart_ + 0x4);
    if (!rawVersion) {
        error = "failed to read global-metadata header version field";
        return false;
    }
    metadataVersion_ = *rawVersion;

    
    
    
    
    
    
    double versionKey = static_cast<double>(metadataVersion_);
    const auto& table = is64Bit_ ? il2cpp_offsets::kOffsets64 : il2cpp_offsets::kOffsets32;

    auto it = table.find(versionKey);
    if (it == table.end()) {
        
        
        double best = -1;
        for (const auto& kv : table) {
            if (kv.first <= versionKey && kv.first > best) best = kv.first;
        }
        if (best < 0) {
            error = "unsupported IL2CPP metadata version: " + std::to_string(metadataVersion_);
            return false;
        }
        it = table.find(best);
    }

    offsets_ = it->second;

    
    
    
    auto realTypeDefsOffset = mem_.ReadU32(globalMetadataStart_ + offsets_.typeDefinitionsOffset);
    if (realTypeDefsOffset && *realTypeDefsOffset != 0) {
        offsets_.typeDefinitionsOffset = *realTypeDefsOffset;
    }
    auto realStringOffset = mem_.ReadU32(globalMetadataStart_ + offsets_.stringOffset);
    if (realStringOffset && *realStringOffset != 0) {
        offsets_.stringOffset = *realStringOffset;
    }
    auto realFieldDefaultValuesOffset = mem_.ReadU32(globalMetadataStart_ + offsets_.fieldDefaultValuesOffset);
    if (realFieldDefaultValuesOffset && *realFieldDefaultValuesOffset != 0) {
        offsets_.fieldDefaultValuesOffset = *realFieldDefaultValuesOffset;
    }
    auto realFieldDefaultValuesSize = mem_.ReadU32(globalMetadataStart_ + offsets_.fieldDefaultValuesSize);
    if (realFieldDefaultValuesSize && *realFieldDefaultValuesSize != 0) {
        offsets_.fieldDefaultValuesSize = *realFieldDefaultValuesSize;
    }
    auto realFieldAndParamOffset = mem_.ReadU32(globalMetadataStart_ + offsets_.fieldAndParameterDefaultValueDataOffset);
    if (realFieldAndParamOffset && *realFieldAndParamOffset != 0) {
        offsets_.fieldAndParameterDefaultValueDataOffset = *realFieldAndParamOffset;
    }
    auto realParametersOffset = mem_.ReadU32(globalMetadataStart_ + offsets_.parametersOffset);
    if (realParametersOffset && *realParametersOffset != 0) {
        offsets_.parametersOffset = *realParametersOffset;
    }

    return true;
}

bool Il2CppContext::Initialize(pid_t pid, bool is64Bit, std::string& error) {
    is64Bit_ = is64Bit;
    if (!mem_.Attach(pid)) {
        error = "ptrace attach failed — check root access and that the target PID is running";
        return false;
    }

    maps_ = MapsScanner(pid);
    scan_ = std::make_unique<PatternScan>(mem_, pid);

    if (!LocateIl2Cpp(error)) return false;
    if (!LocateGlobalMetadata(error)) return false;
    if (!DetectVersionAndLoadOffsets(error)) return false;

    return true;
}

bool Il2CppContext::InitializeForBreakpointCapture(pid_t pid, bool is64Bit, std::string& error,
                                                     bool alreadyPtraced) {
    is64Bit_ = is64Bit;
    if (alreadyPtraced) {
        mem_.AdoptExistingPtraceAttach(pid);
    } else if (!mem_.Attach(pid)) {
        error = "ptrace attach failed — check root access and that the target PID is running";
        return false;
    }

    maps_ = MapsScanner(pid);
    scan_ = std::make_unique<PatternScan>(mem_, pid);

    
    
    
    return LocateIl2Cpp(error);
}

bool Il2CppContext::InitializeForEncryptedMetadata(pid_t pid, bool is64Bit, const std::string& probeClassName,
                                                     std::string& error) {
    is64Bit_ = is64Bit;
    if (!mem_.Attach(pid)) {
        error = "attach failed — check root access and that the target PID is running";
        return false;
    }

    maps_ = MapsScanner(pid);
    scan_ = std::make_unique<PatternScan>(mem_, pid);

    
    
    
    std::string moduleErr;
    if (!LocateIl2Cpp(moduleErr)) moduleDiag_ = "il2cpp code module: " + moduleErr;

    
    
    
    
    
    
    const bool autoProbe = probeClassName.empty() || probeClassName == "*";
    if (globalMetadataStart_ == 0 && !autoProbe) {
        std::string metaErr;
        LocateGlobalMetadata(metaErr);
    }

    
    
    
    
    
    
    
    
    
    
    
    if (metadataVersion_ == 0 && globalMetadataStart_ != 0) {
        std::vector<uint8_t> head(64 * 1024);
        size_t got = mem_.ReadPartial(globalMetadataStart_, head.data(), head.size());
        for (size_t off = 0; off + 8 <= got; off += 4) {
            uint32_t magic = 0, ver = 0;
            memcpy(&magic, head.data() + off, 4);
            memcpy(&ver, head.data() + off + 4, 4);
            if (magic == 0xFAB11BAF && ver >= 16 && ver <= 64) { metadataVersion_ = ver; break; }
        }
    }

    const auto& table = is64Bit_ ? il2cpp_offsets::kOffsets64 : il2cpp_offsets::kOffsets32;
    std::vector<double> versionsDescending;
    for (const auto& kv : table) versionsDescending.push_back(kv.first);
    std::sort(versionsDescending.begin(), versionsDescending.end(), std::greater<double>());
    if (metadataVersion_ > 0 && table.find(static_cast<double>(metadataVersion_)) != table.end()) {
        double dv = static_cast<double>(metadataVersion_);
        versionsDescending.erase(std::remove(versionsDescending.begin(), versionsDescending.end(), dv), versionsDescending.end());
        versionsDescending.insert(versionsDescending.begin(), dv);
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    std::string lastProbeTried = autoProbe ? "auto (structure scan)" : probeClassName;
    size_t lastHitsCount = 0;
    std::string autoScanDiag;
    for (int once = 0; once < 1; ++once) {
        std::vector<uint64_t> pointerHits; 
        if (autoProbe) {
            const uint64_t nameOff = is64Bit_ ? 0x10 : 0x8;
            const uint64_t nsOff = nameOff + (is64Bit_ ? 8 : 4);
            auto runScan = [&](bool structural) {
                auto st = ScanClassSignatures(nameOff, nsOff, KlassSelfOffset(), std::chrono::seconds(30),
                    [&](uint64_t classAddr, const std::string&, const std::string&, const std::string&,
                        const uint8_t*, size_t, uint64_t) {
                        pointerHits.push_back(classAddr + nameOff);
                        return pointerHits.size() < 32;
                    }, structural);
                autoScanDiag += std::string(structural ? "; structural pass: " : ", ") + "scanned " +
                                std::to_string(st.scannedBytes / (1024 * 1024)) + "MB/" +
                                std::to_string(st.regionsScanned) + " regions, " +
                                std::to_string(st.candidates) + " self-pointer matches, " +
                                std::to_string(st.images) + " image ptrs, " +
                                std::to_string(st.imageOk) + " image-ok, " +
                                std::to_string(st.structuralOnly) + " structure-ok";
                return st;
            };
            auto st = runScan(false);
            if (pointerHits.empty()) {
                
                st = runScan(true);
                
                
                
                if (!pointerHits.empty() && pointerHits.size() < 8 && st.candidates >= 100) {
                    autoScanDiag += " [only " + std::to_string(pointerHits.size()) + " structure-only hit(s) among " +
                                    std::to_string(st.candidates) + " matches - learning the layout instead]";
                    pointerHits.clear();
                }
                if (!pointerHits.empty()) relaxedClassCheck_ = true;
            }
            if (pointerHits.empty()) {
                
                
                std::string learnDiag;
                
                auto tryLearned = [&](std::string& learnDiag) -> bool {
                    std::vector<uint64_t> learnedHits;
                    auto st2 = ScanClassSignatures(learnedNameOff_, learnedNsOff_, KlassSelfOffset(),
                        std::chrono::seconds(30),
                        [&](uint64_t classAddr, const std::string&, const std::string&, const std::string&,
                            const uint8_t*, size_t, uint64_t) {
                            learnedHits.push_back(classAddr);
                            return learnedHits.size() < 256; 
                        }, false);
                    learnDiag += ", rescan: " + std::to_string(st2.imageOk) + " classes";
                    if (!learnedHits.empty()) {
                        
                        
                        
                        
                        offsets_ = table.at(versionsDescending.front());
                        metadataVersion_ = static_cast<uint32_t>(versionsDescending.front());
                        offsets_.ClassApiNameOffset = static_cast<uint32_t>(learnedNameOff_);
                        offsets_.ClassApiNameSpaceOffset = static_cast<uint32_t>(learnedNsOff_);
                        if (learnedNoImage_) {
                            offsets_.ClassApiMethodsLink = static_cast<uint32_t>(learnedMethodsOff_);
                            offsets_.MethodsApiClassOffset = static_cast<uint32_t>(learnedMethodKlassOff_);
                        } else {
                            LearnMemberLayout(learnedHits, learnDiag);
                        }
                        layoutLearned_ = true;
                        if (auto np = ReadPtr(learnedHits.front() + learnedNameOff_)) {
                            maps_.Refresh();
                            if (const MemoryRegion* r = maps_.FindContaining(FixValue(*np))) {
                                globalMetadataStart_ = r->start;
                                globalMetadataEnd_ = r->end;
                            }
                        }
                        moduleDiag_ += " | auto attach: REORDERED Il2CppClass layout" + learnDiag +
                                       " — class search works; field/method dumps may be wrong";
                        return true;
                    }
                    
                    learnedKlassOff_ = learnedNameOff_ = learnedNsOff_ = 0;
                    classImageOff_ = imageNameOff_ = 0;
                    learnedNoImage_ = false;
                    learnedMethodsOff_ = learnedMethodKlassOff_ = 0;
                    methodsArrayBias_ = 0;
                    return false;
                };
                if (LearnClassLayout(st, learnDiag) && tryLearned(learnDiag)) return true;
                autoScanDiag += learnDiag;
                
                
                
                {
                    maps_.Refresh();
                    std::vector<uint64_t> nameHits;
                    std::string where;
                    uint64_t searched = 0;
                    for (const char* needle : {"mscorlib.dll"}) {
                        size_t before = nameHits.size();
                        for (const auto& r : maps_.Regions()) {
                            if (!r.readable || r.executable || r.end - r.start > 1024ull * 1024 * 1024) continue;
                            if (r.pathname.find("dalvik") != std::string::npos) continue;
                            if (searched > 1536ull * 1024 * 1024) break;
                            searched += r.end - r.start;
                            for (uint64_t h : scan_->FindString(needle, r.start, r.end, 4)) {
                                nameHits.push_back(h);
                                if (where.size() < 200) {
                                    size_t sl = r.pathname.rfind('/');
                                    where += std::string(" ") + needle + "@" +
                                             (r.pathname.empty() ? "anon" : r.pathname.substr(sl == std::string::npos ? 0 : sl + 1)) +
                                             (r.writable ? "(rw)" : "(r-)");
                                }
                            }
                        }
                        autoScanDiag += std::string("; '") + needle + "' plaintext hits: " +
                                        std::to_string(nameHits.size() - before);
                    }
                    if (!nameHits.empty()) {
                        std::vector<MemoryRegion> rw;
                        for (const auto& r : maps_.Regions())
                            if (r.readable && r.writable && !r.executable && r.end - r.start <= 1024ull * 1024 * 1024) rw.push_back(r);
                        auto ptrs = scan_->FindPointersToAny(nameHits, rw, is64Bit_, 768ull * 1024 * 1024);
                        autoScanDiag += ", pointers to them: " + std::to_string(ptrs.size()) + ";" + where;
                        
                        
                        
                        
                        if (!ptrs.empty()) {
                            std::string anchorDiag;
                            if (LearnLayoutFromImageName(ptrs, rw, anchorDiag) && tryLearned(anchorDiag)) {
                                return true;
                            }
                            autoScanDiag += anchorDiag;
                        }
                    }
                }
                
                
                std::vector<std::pair<uint32_t, size_t>> peaks;
                for (size_t k = 1; k < st.selfPtrHist.size(); ++k)
                    if (st.selfPtrHist[k]) peaks.push_back({st.selfPtrHist[k], k * (is64Bit_ ? 8 : 4)});
                std::sort(peaks.rbegin(), peaks.rend());
                autoScanDiag += "; self-ptr offset peaks:";
                for (size_t p = 0; p < peaks.size() && p < 4; ++p) {
                    char b[40];
                    snprintf(b, sizeof(b), " 0x%zx x%u", peaks[p].second, peaks[p].first);
                    autoScanDiag += b;
                }
                for (const auto& smp : st.samples) autoScanDiag += "; sample " + smp;
            }
        } else {
            pointerHits = FindPointersToString(probeClassName, false);
        }
        lastHitsCount = pointerHits.size();
        if (pointerHits.empty()) continue;

        
        
        
        
        
        
        
        
        
        
        auto tailLooksRight = [&](uint64_t classAddr) {
            
            auto token = mem_.ReadU32(classAddr + offsets_.ClassApiToken);
            if (!token || (*token >> 24) != 0x02) return false;
            
            
            auto methodCount = mem_.ReadU16(classAddr + offsets_.ClassApiCountMethods);
            auto fieldCount = mem_.ReadU16(classAddr + offsets_.ClassApiCountFields);
            if (!methodCount || !fieldCount) return false;
            if (*methodCount > 4096 || *fieldCount > 1024) return false;
            if (*methodCount == 0) return true; 
            auto methodsLink = ReadPtr(classAddr + offsets_.ClassApiMethodsLink);
            if (!methodsLink || FixValue(*methodsLink) < 0x10000) return true;
            auto firstMethod = ReadPtr(FixValue(*methodsLink));
            if (!firstMethod || FixValue(*firstMethod) < 0x10000) return false;
            auto ownerKlass = ReadPtr(FixValue(*firstMethod) + offsets_.MethodsApiClassOffset);
            return ownerKlass && FixValue(*ownerKlass) == classAddr;
        };

        for (int pass = 0; pass < 2; ++pass) {
            for (double v : versionsDescending) {
                offsets_ = table.at(v);
                metadataVersion_ = static_cast<uint32_t>(v);
                for (uint64_t pointerAddr : pointerHits) {
                    uint64_t candidateClassAddr = pointerAddr - offsets_.ClassApiNameOffset;
                    auto imageName = IsClassInfoAt(candidateClassAddr);
                    if (!imageName) continue;
                    if (pass == 0 && !tailLooksRight(candidateClassAddr)) continue;
                    
                    
                    
                    if (auto np = ReadPtr(FixValue(candidateClassAddr) + offsets_.ClassApiNameOffset)) {
                        uint64_t namePtr = FixValue(*np);
                        if (namePtr < globalMetadataStart_ || namePtr >= globalMetadataEnd_) {
                            maps_.Refresh();
                            if (const MemoryRegion* r = maps_.FindContaining(namePtr)) {
                                globalMetadataStart_ = r->start;
                                globalMetadataEnd_ = r->end;
                                autoScanDiag += ", string table from class name: region 0x" +
                                    [&]{ char b[24]; snprintf(b, sizeof(b), "%" PRIx64, r->start); return std::string(b); }() +
                                    " (" + std::to_string((r->end - r->start) / 1024) + "KB)";
                            }
                        }
                    }
                    CalibrateStringTableBase(candidateClassAddr);
                    
                    
                    
                    auto probeToken = mem_.ReadU32(FixValue(candidateClassAddr) + offsets_.ClassApiToken);
                    if (probeToken) RecordClassAnchor(FixValue(candidateClassAddr), *probeToken, *imageName);
                    ResolveCodeModuleFromClass(FixValue(candidateClassAddr));
                    if (autoProbe) {
                        char vbuf[64];
                        snprintf(vbuf, sizeof(vbuf), " | auto attach: offsets v%g", v);
                        moduleDiag_ += vbuf + autoScanDiag;
                    }
                    return true; 
                }
            }
        }
    }

    char diag[448];
    if (autoProbe) {
        
        char head[160];
        snprintf(head, sizeof(head), "auto attach (is64=%d, meta=0x%" PRIx64 "-0x%" PRIx64,
                 is64Bit_ ? 1 : 0, globalMetadataStart_, globalMetadataEnd_);
        error = std::string(head) + autoScanDiag + "): " + std::to_string(lastHitsCount) +
                " classes found by structure — " +
                (lastHitsCount == 0 ? "none yet (the game hasn't created its classes yet?)"
                                    : "but no offsets table verified them (unsupported IL2CPP version?)");
        return false;
    } else {
        snprintf(diag, sizeof(diag),
                 "probe class '%s' (is64=%d, meta=0x%" PRIx64 "-0x%" PRIx64 ", strHits=%zu, ptrHits=%zu, regions=%zu) - %s",
                 lastProbeTried.c_str(), is64Bit_ ? 1 : 0, globalMetadataStart_, globalMetadataEnd_,
                 lastStringHits_.size(), lastHitsCount, lastScanRegionsCount_,
                 lastStringHits_.empty() ? "string not found in memory" : (lastHitsCount == 0 ? "found string but 0 pointers point to it" : "pointers found but none verified as Il2CppClass"));
    }
    error = diag;
    return false;
}

bool Il2CppContext::LearnClassLayout(const SignatureScanStats& st, std::string& diag) {
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    maps_.Refresh();
    const std::string kUnreadable("\x01", 1);
    std::unordered_map<uint64_t, std::string> strCache;
    auto str = [&](uint64_t a) -> const std::string& {
        auto it = strCache.find(a);
        if (it != strCache.end()) return it->second;
        const MemoryRegion* r = maps_.FindContaining(a);
        return strCache.emplace(a, (r && r->readable) ? mem_.ReadCString(a, 96) : kUnreadable).first->second;
    };
    auto isIdent = [](const std::string& s) {
        if (s.size() < 2 || s.size() > 128) return false;
        unsigned char c0 = static_cast<unsigned char>(s[0]);
        if (!(isalpha(c0) || c0 == '_' || c0 == '<' || c0 >= 0x80)) return false;
        for (unsigned char c : s) if (c <= 0x20 || c == 0x7F) return false;
        return true;
    };
    auto endsWithDll = [](const std::string& s) {
        return (s.size() > 4 && s.compare(s.size() - 4, 4, ".dll") == 0) || s.find("__Generated") != std::string::npos;
    };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };

    std::vector<std::pair<uint32_t, size_t>> peaks;
    for (size_t k = 2; k < st.selfPtrHist.size(); ++k)
        if (st.selfPtrHist[k] >= 200) peaks.push_back({st.selfPtrHist[k], k});
    std::sort(peaks.rbegin(), peaks.rend());
    if (peaks.size() > 8) peaks.resize(8);

    constexpr size_t kSpan = 0x200;
    const size_t fields = kSpan / ptrSize;
    struct Best {
        uint64_t K = 0, nameOff = 0, nsOff = 0, imgOff = 0, imgNameOff = 0;
        double rate = 0;
        bool noImage = false;
        uint64_t methodsOff = 0, methodKlassOff = 0;
    } best;
    diag += "; layout learning:";
    for (const auto& pk : peaks) {
        const uint64_t K = pk.second * ptrSize;
        const auto& starts = st.selfPtrSamples[pk.second];
        std::vector<uint32_t> nameHits(fields), nsHits(fields);
        std::vector<std::unordered_set<uint64_t>> distinct(fields);
        size_t n = 0;
        for (uint64_t S : starts) {
            std::vector<uint8_t> b(kSpan);
            size_t got = mem_.ReadPartial(S, b.data(), b.size());
            if (got < K + ptrSize) continue;
            ++n;
            for (size_t f = 0; f + ptrSize <= got; f += ptrSize) {
                if (f == K) continue;
                uint64_t v = 0;
                memcpy(&v, b.data() + f, ptrSize);
                v &= ptrMask;
                if (v < 0x10000) continue;
                distinct[f / ptrSize].insert(v);
                
                
                if (globalMetadataEnd_ > globalMetadataStart_ &&
                    (v < globalMetadataStart_ || v >= globalMetadataEnd_)) continue;
                const std::string& s = str(v);
                if (s == kUnreadable) continue;
                if (isIdent(s)) ++nameHits[f / ptrSize];
                if (s.empty() || isIdent(s)) ++nsHits[f / ptrSize];
            }
        }
        diag += " [klass@" + hex(K) + " n=" + std::to_string(n);
        if (n < 8) { diag += " too few]"; continue; }

        size_t nameF = 0;
        for (size_t f = 1; f < fields; ++f) if (nameHits[f] > nameHits[nameF]) nameF = f;
        double rate = double(nameHits[nameF]) / n;
        size_t nsF = SIZE_MAX;
        double nsScore = -1;
        for (size_t f = 0; f < fields; ++f) {
            if (f == nameF || nsHits[f] < 0.6 * n) continue;
            double sc = nsHits[f] + ((f == nameF + 1 || f + 1 == nameF) ? 0.5 : 0.0);
            if (sc > nsScore) { nsScore = sc; nsF = f; }
        }
        bool img = false;
        uint64_t imgOff = 0, imgNameOff = 0;
        for (size_t f = 0; f < fields && !img; ++f) {
            if (f == nameF || f == nsF || distinct[f].empty() || distinct[f].size() > std::max<size_t>(4, n / 4)) continue;
            for (uint64_t target : distinct[f]) {
                std::vector<uint8_t> tb(0x40);
                size_t tg = mem_.ReadPartial(target, tb.data(), tb.size());
                for (size_t g = 0; g + ptrSize <= tg; g += ptrSize) {
                    uint64_t w = 0;
                    memcpy(&w, tb.data() + g, ptrSize);
                    w &= ptrMask;
                    if (w < 0x10000) continue;
                    const std::string& s = str(w);
                    if (s != kUnreadable && endsWithDll(s)) { img = true; imgOff = f * ptrSize; imgNameOff = g; break; }
                }
                if (img) break;
            }
        }
        diag += " name@" + hex(nameF * ptrSize) + " " + std::to_string(int(rate * 100)) + "%" +
                " ns@" + (nsF == SIZE_MAX ? std::string("-") : hex(nsF * ptrSize)) +
                " image@" + (img ? hex(imgOff) + "(+" + hex(imgNameOff) + ")" : std::string("-"));
        uint64_t mOff = 0, mKlassOff = 0;
        double mRate = 0;
        diag += RelationalLayoutDiag(K, starts, mOff, mKlassOff, mRate) + "]";
        
        
        
        const bool methodsOk = mRate >= 0.7 && mOff != nameF * ptrSize && mOff != K &&
                               (nsF == SIZE_MAX || mOff != nsF * ptrSize);
        if (rate >= 0.7 && nsF != SIZE_MAX && (img || methodsOk) && rate > best.rate) {
            best = {K, nameF * ptrSize, nsF * ptrSize, imgOff, imgNameOff, rate};
            best.noImage = !img;
            best.methodsOff = mOff;
            best.methodKlassOff = mKlassOff;
        }
    }
    if (best.K == 0) return false;
    learnedKlassOff_ = best.K;
    learnedNameOff_ = best.nameOff;
    learnedNsOff_ = best.nsOff;
    classImageOff_ = best.imgOff;
    imageNameOff_ = best.imgNameOff;
    learnedNoImage_ = best.noImage;
    learnedMethodsOff_ = best.methodsOff;
    learnedMethodKlassOff_ = best.methodKlassOff;
    diag += " => using klass@" + hex(best.K) + " name@" + hex(best.nameOff) + " ns@" + hex(best.nsOff) +
            (best.noImage ? " image@- methods@" + hex(best.methodsOff) + "(klass+" + hex(best.methodKlassOff) + ")"
                          : " image@" + hex(best.imgOff));
    return true;
}

bool Il2CppContext::LearnLayoutFromImageName(const std::vector<uint64_t>& namePtrLocations,
                                             const std::vector<MemoryRegion>& rw, std::string& diag) {
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    constexpr size_t kWin = 0x200;
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    auto word = [&](const uint8_t* p) {
        uint64_t v = 0;
        memcpy(&v, p, ptrSize);
        return v & ptrMask;
    };
    auto isIdent = [](const std::string& s) {
        if (s.empty() || s.size() > 128) return false;
        for (unsigned char c : s) if (c <= 0x20 || c == 0x7F) return false;
        return true;
    };
    diag += "; image-anchor learning:";

    
    
    
    
    constexpr uint64_t kMaxNameOff = 0x80;
    std::vector<uint64_t> candImages;
    for (uint64_t loc : namePtrLocations)
        for (uint64_t off = 0; off <= kMaxNameOff && off <= loc; off += ptrSize) candImages.push_back(loc - off);
    std::unordered_map<uint64_t, std::vector<uint64_t>> refsTo; 
    for (uint64_t at : scan_->FindPointersToAny(candImages, rw, is64Bit_, 768ull * 1024 * 1024)) {
        if (auto v = ReadPtr(at)) refsTo[FixValue(*v)].push_back(at);
    }

    for (uint64_t loc : namePtrLocations) {
        size_t bestRefs = 0;
        uint64_t bestRefsOff = 0;
        bool learnedHere = false;
        for (uint64_t nameOffInImage = 0; nameOffInImage <= kMaxNameOff; nameOffInImage += ptrSize) {
            if (loc < nameOffInImage) break;
            const uint64_t image = loc - nameOffInImage;
            auto found = refsTo.find(image);
            if (found == refsTo.end()) continue;
            auto hits = found->second;
            if (hits.size() > bestRefs) { bestRefs = hits.size(); bestRefsOff = nameOffInImage; }
            if (hits.size() < 8) continue; 
            if (hits.size() > 4000) hits.resize(4000);

            
            
            std::map<std::pair<uint32_t, uint32_t>, uint32_t> pairs;
            std::vector<uint8_t> buf(2 * kWin);
            for (uint64_t H : hits) {
                if (H < kWin) continue;
                if (mem_.ReadPartial(H - kWin, buf.data(), buf.size()) < buf.size()) continue;
                for (size_t d = 0; d < kWin; d += ptrSize) {
                    const uint64_t C = H - d;
                    const size_t cIdx = kWin - d; 
                    for (size_t K = 0; K + cIdx + ptrSize <= buf.size() && K < kWin; K += ptrSize) {
                        if (K == d) continue;
                        if (word(buf.data() + cIdx + K) == C) ++pairs[{static_cast<uint32_t>(d), static_cast<uint32_t>(K)}];
                    }
                }
            }
            std::pair<uint32_t, uint32_t> bestPair{0, 0};
            uint32_t bestCount = 0;
            for (const auto& kv : pairs) if (kv.second > bestCount) { bestCount = kv.second; bestPair = kv.first; }
            diag += " [image " + hex(image) + "(name@+" + hex(nameOffInImage) + ") " + std::to_string(hits.size()) +
                    " refs, best image@" + hex(bestPair.first) + " klass@" + hex(bestPair.second) + " x" +
                    std::to_string(bestCount);
            if (bestCount < std::max<size_t>(8, hits.size() / 4)) { diag += " weak]"; continue; }

            
            const uint64_t d = bestPair.first, K = bestPair.second;
            const size_t fields = kWin / ptrSize;
            std::vector<uint32_t> nameHits(fields), nsHits(fields);
            std::vector<std::unordered_set<uint64_t>> nsDistinct(fields); 
            size_t n = 0;
            std::vector<uint8_t> cb(kWin);
            for (uint64_t H : hits) {
                const uint64_t C = H - d;
                if (mem_.ReadPartial(C, cb.data(), cb.size()) < cb.size()) continue;
                if (word(cb.data() + K) != C) continue;
                if (++n > 200) break;
                for (size_t f = 0; f < fields; ++f) {
                    const uint64_t off = f * ptrSize;
                    if (off == d || off == K) continue;
                    uint64_t v = word(cb.data() + off);
                    if (v < 0x10000) continue;
                    
                    
                    
                    if (v == C) continue;
                    std::string s = mem_.ReadCString(v, 128);
                    if (isIdent(s)) ++nameHits[f];
                    if (s.empty() || isIdent(s)) { ++nsHits[f]; nsDistinct[f].insert(v); }
                }
            }
            if (n < 8) { diag += " too few verified]"; continue; }
            size_t nameF = 0;
            for (size_t f = 1; f < fields; ++f) if (nameHits[f] > nameHits[nameF]) nameF = f;
            size_t nsF = SIZE_MAX;
            uint32_t nsBest = 0;
            for (size_t f = 0; f < fields; ++f) {
                if (f == nameF) continue;
                
                uint32_t sc = nsHits[f] * 2 + ((f == nameF + 1 || f + 1 == nameF) ? 1 : 0);
                if (nsHits[f] * 10 >= n * 9 && nsDistinct[f].size() * 3 <= n && sc > nsBest) { nsBest = sc; nsF = f; }
            }
            diag += " name@" + hex(nameF * ptrSize) + " " + std::to_string(nameHits[nameF] * 100 / n) + "%" +
                    " ns@" + (nsF == SIZE_MAX ? std::string("-") : hex(nsF * ptrSize)) + "]";
            if (nameHits[nameF] * 10 < n * 9 || nsF == SIZE_MAX) continue;

            learnedKlassOff_ = K;
            classImageOff_ = d;
            imageNameOff_ = nameOffInImage;
            learnedNameOff_ = nameF * ptrSize;
            learnedNsOff_ = nsF * ptrSize;
            learnedNoImage_ = false;
            diag += " => using klass@" + hex(K) + " image@" + hex(d) + "(+" + hex(nameOffInImage) + ") name@" +
                    hex(learnedNameOff_) + " ns@" + hex(learnedNsOff_);
            learnedHere = true;
            return true;
        }
        
        
        if (!learnedHere)
            diag += " [ptr " + hex(loc) + ": most refs " + std::to_string(bestRefs) + " at name@+" + hex(bestRefsOff) + "]";
    }
    return false;
}

void Il2CppContext::LearnMemberLayout(const std::vector<uint64_t>& classes, std::string& diag) {
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    constexpr size_t kClassSpan = 0x200, kInfoSpan = 0x60;
    constexpr size_t kMaxMembers = 512;
    const uint64_t K = KlassSelfOffset();
    methodsArrayBias_ = 0;
    methodsFromTokens_ = false;
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    auto word = [&](const std::vector<uint8_t>& b, size_t off) {
        uint64_t v = 0;
        if (off + ptrSize <= b.size()) memcpy(&v, b.data() + off, ptrSize);
        return v & ptrMask;
    };
    auto isClass = [&](uint64_t t) {
        auto p = ReadPtr(t + K);
        return p && FixValue(*p) == t;
    };
    auto isIdent = [&](uint64_t p) {
        if (p < 0x10000) return false;
        std::string s = mem_.ReadCString(p, 96);
        if (s.empty()) return false;
        for (unsigned char c : s) if (c <= 0x20 || c == 0x7F) return false;
        return true;
    };
    auto argmax = [](const std::map<uint64_t, uint32_t>& m, uint64_t& key) {
        uint32_t best = 0;
        for (const auto& kv : m) if (kv.second > best) { best = kv.second; key = kv.first; }
        return best;
    };

    struct Cls { uint64_t addr; std::vector<uint8_t> b; };
    std::vector<Cls> cls;
    for (uint64_t c : classes) {
        Cls x{c, std::vector<uint8_t>(kClassSpan)};
        if (mem_.ReadPartial(c, x.b.data(), kClassSpan) == kClassSpan) cls.push_back(std::move(x));
    }
    const size_t n = cls.size();
    diag += "; member learning (" + std::to_string(n) + " classes):";
    if (n < 8) { diag += " too few"; return; }

    
    std::map<uint64_t, uint32_t> mArr; 
    for (const auto& c : cls) {
        for (size_t f = 0; f < kClassSpan; f += ptrSize) {
            uint64_t a = word(c.b, f);
            if (a < 0x10000 || a == c.addr) continue;
            auto m0 = ReadPtr(a);
            if (!m0 || FixValue(*m0) < 0x10000) continue;
            if (isClass(FixValue(*m0))) continue; 
            std::vector<uint8_t> mi(kInfoSpan);
            if (mem_.ReadPartial(FixValue(*m0), mi.data(), kInfoSpan) < kInfoSpan) continue;
            for (size_t g = 0; g < kInfoSpan; g += ptrSize)
                if (word(mi, g) == c.addr) ++mArr[(uint64_t(f) << 16) | g];
        }
    }
    uint64_t mKey = 0;
    uint32_t mCount = argmax(mArr, mKey);
    
    
    
    
    size_t mChains = 0, mNames = 0;
    std::string candDiag;
    const uint64_t mKey0 = mKey;
    const uint32_t mCount0 = mCount;
    {
        
        
        
        
        std::vector<std::pair<uint32_t, uint64_t>> cand;
        for (const auto& kv : mArr) if (kv.second >= 4) cand.push_back({kv.second, kv.first});
        std::sort(cand.begin(), cand.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        if (cand.size() > 6) cand.resize(6);
        size_t bestScore = 0;
        for (const auto& cd : cand) {
            const size_t cf = cd.second >> 16, cg = cd.second & 0xFFFF;
            size_t chains = 0, shown = 0;
            std::map<size_t, size_t> nm;
            std::string heads;
            for (const auto& c : cls) {
                uint64_t a = word(c.b, cf);
                if (a < 0x10000 || a == c.addr) continue;
                std::vector<uint8_t> arr(4 * ptrSize);
                size_t got = mem_.ReadPartial(a, arr.data(), arr.size());
                if (got < 2 * ptrSize) continue;
                bool ok = true;
                for (size_t i = 0; i < 2 && ok; ++i) {
                    const uint64_t m = word(arr, i * ptrSize);
                    if (m < 0x10000) { ok = false; break; }
                    auto back = ReadPtr(m + cg);
                    if (!back || FixValue(*back) != c.addr) ok = false;
                }
                if (ok) ++chains;
                
                const uint64_t m0 = word(arr, 0);
                auto back0 = m0 >= 0x10000 ? ReadPtr(m0 + cg) : std::nullopt;
                if (back0 && FixValue(*back0) == c.addr) {
                    std::vector<uint8_t> mi(kInfoSpan);
                    if (mem_.ReadPartial(m0, mi.data(), kInfoSpan) == kInfoSpan)
                        for (size_t g = 0; g < kInfoSpan; g += ptrSize) {
                            if (g == cg) continue;
                            const uint64_t v = word(mi, g);
                            if (v != m0 && isIdent(v)) ++nm[g];
                        }
                    if (shown < 2) {
                        ++shown;
                        char bb[32];
                        heads += " [";
                        for (size_t i = 0; i < 4 && (i + 1) * ptrSize <= got; ++i) {
                            snprintf(bb, sizeof(bb), "%s%llx", i ? " " : "", (unsigned long long)word(arr, i * ptrSize));
                            heads += bb;
                        }
                        heads += "]";
                    }
                }
            }
            size_t names = 0;
            for (const auto& kv : nm) names = std::max(names, kv.second);
            candDiag += " (cls+" + hex(cf) + ",klass+" + hex(cg) + ") v" + std::to_string(cd.first) + "/chains" +
                        std::to_string(chains) + "/names" + std::to_string(names) + heads + ";";
            const size_t score = names * 2 + chains;
            if (score > bestScore) { bestScore = score; mKey = cd.second; mCount = cd.first; mChains = chains; mNames = names; }
        }
    }
    
    
    if (mCount0 * 4 >= n) { mKey = mKey0; mCount = mCount0; }
    if (false && mChains < 3 && mCount >= 4) {
        
        
        const size_t cf = mKey >> 16;
        size_t shownCls = 0;
        for (const auto& c : cls) {
            if (shownCls >= 2) break;
            uint64_t a = word(c.b, cf);
            if (a < 0x10000 || a == c.addr) continue;
            auto m0 = ReadPtr(a);
            if (!m0 || FixValue(*m0) < 0x10000) continue;
            auto back = ReadPtr(FixValue(*m0) + (mKey & 0xFFFF));
            if (!back || FixValue(*back) != c.addr) continue;
            ++shownCls;
            uint16_t u34 = 0;
            memcpy(&u34, c.b.data() + 0x34, 2);
            diag += " [mdump cnt@0x34=" + std::to_string(u34);
            for (size_t e = 0; e < 3; ++e) {
                auto ep = ReadPtr(a + e * ptrSize);
                if (!ep || FixValue(*ep) < 0x10000) break;
                std::vector<uint8_t> mb(0x80);
                if (mem_.ReadPartial(FixValue(*ep), mb.data(), mb.size()) != mb.size()) break;
                diag += " e" + std::to_string(e) + ":{";
                for (size_t q = 0; q < 16; ++q) {
                    uint64_t v; memcpy(&v, mb.data() + q * 8, 8);
                    char bb[24]; snprintf(bb, sizeof(bb), "%s%llx", q ? " " : "", (unsigned long long)v);
                    diag += bb;
                }
                diag += "}";
            }
            diag += "]";
        }
    }
    const uint64_t methodsOff = mKey >> 16, miKlassOff = mKey & 0xFFFF;
    diag += " methods@" + hex(methodsOff) + "(klass+" + hex(miKlassOff) + ")x" + std::to_string(mCount);
    
    
    
    uint32_t mSecond = 0;
    for (const auto& kv : mArr) if (kv.first != mKey && kv.second > mSecond) mSecond = kv.second;
    {
        
        
        
        std::vector<std::pair<uint32_t, uint64_t>> top;
        for (const auto& kv : mArr) top.push_back({kv.second, kv.first});
        std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        diag += " [method votes:";
        for (size_t i = 0; i < top.size() && i < 4; ++i)
            diag += " (cls+" + hex(top[i].second >> 16) + ",klass+" + hex(top[i].second & 0xFFFF) + ")x" + std::to_string(top[i].first);
        diag += "]";
    }
    diag += " chains=" + std::to_string(mChains) + " names=" + std::to_string(mNames) + " candidates:" + candDiag;
    
    const bool methodsDominant = mCount >= 8 && (static_cast<uint64_t>(mCount) >= 3ull * mSecond ||
                                                 (mChains >= 3 && mChains * 2 >= mCount) ||
                                                 mNames * 10 >= static_cast<size_t>(mCount) * 7);
    
    
    const bool backStrong = mChains >= 3 && mChains * 3 >= mCount && mNames * 10 >= static_cast<size_t>(mCount) * 7;
    if (mCount * 4 < n && (methodsDominant || backStrong)) diag += backStrong ? "[confirmed by " + std::to_string(mChains) + " chains]" : "[dominant over " + std::to_string(mSecond) + "]";
    
    
    
    
    if (mCount * 4 < n && !backStrong) { 
        constexpr size_t kTokSpan = 0x100;
        std::map<uint64_t, uint32_t> tv; 
        for (const auto& c : cls) {
            for (size_t f = 0; f < kClassSpan; f += ptrSize) {
                uint64_t a = word(c.b, f);
                if (a < 0x10000 || a == c.addr) continue;
                std::vector<uint8_t> arr(10 * ptrSize);
                size_t got = mem_.ReadPartial(a, arr.data(), arr.size());
                if (got < 3 * ptrSize) continue;
                const size_t ne = got / ptrSize;
                for (size_t skip = 0; skip < 2; ++skip) {
                    std::vector<std::vector<uint8_t>> mis;
                    for (size_t i = skip; i < ne && mis.size() < 6; ++i) {
                        uint64_t m = word(arr, i * ptrSize);
                        if (m < 0x10000) break;
                        std::vector<uint8_t> mb(kTokSpan);
                        if (mem_.ReadPartial(m, mb.data(), kTokSpan) < kTokSpan) break;
                        mis.push_back(std::move(mb));
                    }
                    if (mis.size() < 2) continue;
                    for (size_t g = 0; g + 4 <= kTokSpan; g += 4) {
                        bool ok = true;
                        uint32_t prev = 0;
                        for (size_t i = 0; i < mis.size(); ++i) {
                            uint32_t t;
                            memcpy(&t, mis[i].data() + g, 4);
                            if ((t >> 24) != 0x06 || (t & 0xFFFFFF) == 0 || (i && (t <= prev || t - prev > 64))) { ok = false; break; }
                            prev = t;
                        }
                        if (ok) ++tv[(uint64_t(f) << 24) | (uint64_t(skip) << 20) | g];
                    }
                }
            }
        }
        uint64_t tKey = 0;
        const uint32_t tVotes = argmax(tv, tKey);
        diag += " token-route:";
        if (tVotes < 4) {
            diag += " no array (best " + std::to_string(tVotes) + " classes)";
        } else {
            const size_t tf = tKey >> 24, tSkip = (tKey >> 20) & 0xF, tg = tKey & 0xFFFFF;
            diag += " array@" + hex(tf) + " skip" + std::to_string(tSkip) + " token@" + hex(tg) + "x" + std::to_string(tVotes);
            std::map<uint64_t, uint32_t> cOff;
            std::map<size_t, uint32_t> nOff;
            std::map<size_t, std::set<std::string>> nVals;
            std::vector<std::pair<uint64_t, std::string>> sample;
            uint32_t withM = 0, sampled = 0;
            for (const auto& c : cls) {
                uint64_t a = word(c.b, tf);
                if (a < 0x10000) continue;
                std::vector<uint8_t> arr(256 * ptrSize);
                size_t got = mem_.ReadPartial(a, arr.data(), arr.size());
                std::vector<uint64_t> mps;
                uint32_t prev = 0;
                for (size_t i = tSkip; (i + 1) * ptrSize <= got && mps.size() < 256; ++i) {
                    uint64_t m = word(arr, i * ptrSize);
                    if (m < 0x10000) break;
                    auto t = mem_.ReadU32(m + tg);
                    if (!t || (*t >> 24) != 0x06 || (!mps.empty() && (*t <= prev || *t - prev > 64))) break;
                    prev = *t;
                    mps.push_back(m);
                }
                if (mps.empty()) continue;
                ++withM;
                for (size_t o = 0; o + 2 <= kClassSpan; o += 2) {
                    uint16_t v = 0;
                    memcpy(&v, c.b.data() + o, 2);
                    if (v == mps.size()) ++cOff[o];
                }
                for (size_t k = 0; k < mps.size() && k < 4; ++k) {
                    std::vector<uint8_t> mi(0x80);
                    if (mem_.ReadPartial(mps[k], mi.data(), mi.size()) != mi.size()) continue;
                    ++sampled;
                    for (size_t g = 0; g + ptrSize <= mi.size(); g += ptrSize) {
                        uint64_t v = word(mi, g);
                        if (v != mps[k] && isIdent(v)) { ++nOff[g]; nVals[g].insert(mem_.ReadCString(v, 64)); }
                    }
                }
            }
            
            
            size_t nameG = SIZE_MAX;
            uint32_t nameC = 0;
            for (const auto& kv : nOff)
                if (kv.second * 10 >= sampled * 3 && nVals[kv.first].size() * 4 >= kv.second && kv.second > nameC) { nameC = kv.second; nameG = kv.first; }
            if (nameG == SIZE_MAX) {
                
                
                std::vector<std::pair<uint32_t, size_t>> order;
                for (const auto& kv : nOff) order.push_back({kv.second, kv.first});
                std::sort(order.begin(), order.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
                diag += " [name slots:";
                for (size_t i = 0; i < order.size() && i < 4; ++i) {
                    const auto& vs = nVals[order[i].second];
                    diag += " +" + hex(order[i].second) + ":" + std::to_string(order[i].first) + "/" + std::to_string(vs.size()) +
                            " '" + (vs.empty() ? std::string() : *vs.begin()) + "'";
                }
                diag += "]";
                size_t shownC = 0;
                for (const auto& c : cls) {
                    if (shownC >= 2) break;
                    uint64_t a = word(c.b, tf);
                    if (a < 0x10000) continue;
                    std::vector<uint8_t> arr(4 * ptrSize);
                    if (mem_.ReadPartial(a, arr.data(), arr.size()) < 2 * ptrSize) continue;
                    ++shownC;
                    diag += " [tmi";
                    for (size_t e = tSkip; e < tSkip + 2; ++e) {
                        uint64_t m = word(arr, e * ptrSize);
                        std::vector<uint8_t> mb(0x80);
                        if (m < 0x10000 || mem_.ReadPartial(m, mb.data(), mb.size()) != mb.size()) break;
                        diag += " {";
                        for (size_t q = 0; q < 16; ++q) {
                            uint64_t v; memcpy(&v, mb.data() + q * 8, 8);
                            char bb[24]; snprintf(bb, sizeof(bb), "%s%llx", q ? " " : "", (unsigned long long)v);
                            diag += bb;
                        }
                        diag += "}";
                    }
                    diag += "]";
                }
            }
            uint64_t co = 0;
            const uint32_t cc = argmax(cOff, co);
            diag += " name@" + (nameG == SIZE_MAX ? std::string("-") : hex(nameG)) + "x" + std::to_string(nameC) + "/" + std::to_string(sampled) +
                    " method_count@" + hex(co) + "x" + std::to_string(cc) + "/" + std::to_string(withM);
            if (nameG != SIZE_MAX && withM && cc * 10 >= withM * 8) {
                offsets_.ClassApiMethodsLink = static_cast<uint32_t>(tf);
                offsets_.ClassApiMethodsStep = is64Bit_ ? 3 : 2;
                offsets_.ClassApiCountMethods = static_cast<uint32_t>(co);
                offsets_.MethodsApiNameOffset = static_cast<uint32_t>(nameG);
                offsets_.MethodsApiFlags = static_cast<uint32_t>(tg + 4); 
                methodsArrayBias_ = tSkip * ptrSize;
                methodsFromTokens_ = true;
                
                for (const auto& c : cls) {
                    uint64_t a = word(c.b, tf);
                    if (a < 0x10000) continue;
                    std::vector<uint8_t> arr(64 * ptrSize);
                    size_t got = mem_.ReadPartial(a, arr.data(), arr.size());
                    for (size_t i = tSkip; (i + 1) * ptrSize <= got && sample.size() < 3000; ++i) {
                        uint64_t m = word(arr, i * ptrSize);
                        auto t = m >= 0x10000 ? mem_.ReadU32(m + tg) : std::nullopt;
                        if (!t || (*t >> 24) != 0x06) break;
                        auto np = ReadPtr(m + nameG);
                        if (!np) break;
                        sample.push_back({m, mem_.ReadCString(FixValue(*np), 96)});
                    }
                }
                LearnMethodInfoLayout(sample, 0xFFFF, diag);
            } else {
                diag += " (not accepted)";
            }
        }
    }

    
    
    if (!methodsFromTokens_ && (mCount * 4 >= n || methodsDominant || backStrong)) {
        offsets_.ClassApiMethodsLink = static_cast<uint32_t>(methodsOff);
        offsets_.MethodsApiClassOffset = static_cast<uint32_t>(miKlassOff);
        offsets_.ClassApiMethodsStep = is64Bit_ ? 3 : 2; 

        
        
        std::map<uint64_t, uint32_t> cntOff, nameOff;
        uint32_t withMethods = 0;
        for (const auto& c : cls) {
            uint64_t a = word(c.b, methodsOff);
            if (a < 0x10000) continue;
            std::vector<uint8_t> arr(kMaxMembers * ptrSize);
            size_t got = mem_.ReadPartial(a, arr.data(), arr.size());
            size_t cnt = 0;
            for (; cnt * ptrSize + ptrSize <= got; ++cnt) {
                uint64_t m = word(arr, cnt * ptrSize);
                if (m < 0x10000) break;
                auto back = ReadPtr(m + miKlassOff);
                if (!back || FixValue(*back) != c.addr) break;
                if (cnt < 4) {
                    std::vector<uint8_t> mi(kInfoSpan);
                    if (mem_.ReadPartial(m, mi.data(), kInfoSpan) == kInfoSpan)
                        for (size_t g = 0; g < kInfoSpan; g += ptrSize) {
                            
                            
                            
                            if (g == miKlassOff) continue;
                            uint64_t v = word(mi, g);
                            if (v == m) continue;
                            if (isIdent(v)) ++nameOff[g];
                        }
                }
            }
            if (cnt == 0) continue;
            ++withMethods;
            for (size_t o = 0; o + 2 <= kClassSpan; o += 2) {
                uint16_t v = 0;
                memcpy(&v, c.b.data() + o, 2);
                if (v == cnt) ++cntOff[o];
            }
        }
        uint64_t co = 0, no = 0;
        uint32_t cc = argmax(cntOff, co), nc = argmax(nameOff, no);
        diag += " method_count@" + hex(co) + "x" + std::to_string(cc) + "/" + std::to_string(withMethods) +
                " mi.name@" + hex(no) + "x" + std::to_string(nc);
        if (withMethods && cc * 10 >= withMethods * 8) offsets_.ClassApiCountMethods = static_cast<uint32_t>(co);
        if (nc) {
            offsets_.MethodsApiNameOffset = static_cast<uint32_t>(no);
            
            std::vector<std::pair<uint64_t, std::string>> sample;
            for (const auto& c : cls) {
                uint64_t a = word(c.b, methodsOff);
                if (a < 0x10000) continue;
                for (size_t i = 0; i < kMaxMembers && sample.size() < 3000; ++i) {
                    auto m = ReadPtr(a + i * ptrSize);
                    if (!m || FixValue(*m) < 0x10000) break;
                    uint64_t mi = FixValue(*m);
                    auto back = ReadPtr(mi + miKlassOff);
                    if (!back || FixValue(*back) != c.addr) break;
                    auto np = ReadPtr(mi + no);
                    if (!np) break;
                    sample.push_back({mi, mem_.ReadCString(FixValue(*np), 96)});
                }
            }
            LearnMethodInfoLayout(sample, miKlassOff, diag);
        }
    }

    
    std::map<uint64_t, uint32_t> fArr; 
    for (const auto& c : cls) {
        for (size_t f = 0; f < kClassSpan; f += ptrSize) {
            if (f == methodsOff) continue;
            uint64_t a = word(c.b, f);
            if (a < 0x10000 || a == c.addr) continue;
            std::vector<uint8_t> fb(0x100);
            if (mem_.ReadPartial(a, fb.data(), fb.size()) < fb.size()) continue;
            for (size_t s = 0x18; s <= 0x40; s += ptrSize)
                for (size_t po = 0; po < s; po += ptrSize)
                    if (word(fb, po) == c.addr && word(fb, s + po) == c.addr)
                        ++fArr[(uint64_t(f) << 24) | (s << 12) | po];
        }
    }
    uint64_t fKey = 0;
    uint32_t fCount = argmax(fArr, fKey);
    const uint64_t fieldsOff = fKey >> 24, fStride = (fKey >> 12) & 0xFFF, fiParentOff = fKey & 0xFFF;
    diag += " fields@" + hex(fieldsOff) + "(stride " + hex(fStride) + ", parent+" + hex(fiParentOff) + ")x" +
            std::to_string(fCount);
    if (fCount >= 4) {
        offsets_.ClassApiFieldsLink = static_cast<uint32_t>(fieldsOff);
        offsets_.ClassApiFieldsStep = static_cast<uint32_t>(fStride);
        offsets_.FieldApiClassOffset = static_cast<uint32_t>(fiParentOff);

        
        
        std::map<uint64_t, uint32_t> cntOff, nameOff, typeOff, offOff, ptrSlot;
        std::map<uint64_t, std::unordered_set<int32_t>> offDistinct;
        size_t entries = 0;
        
        auto validType = [&](uint64_t t) {
            if (t < 0x10000 || !maps_.FindContaining(t)) return false;
            if (typeKeyOff_ == SIZE_MAX) return true;
            auto k = ReadPtr(t + typeKeyOff_);
            if (k && FixValue(*k) >= 0x10000 && maps_.FindContaining(FixValue(*k)) != nullptr) return true;
            if (k && *k == 0 && typeEnumKnown_) {
                auto e = mem_.ReadU8(t + offsets_.TypeApiType);
                return e && *e >= 0x01 && *e <= 0x1E;
            }
            return false;
        };
        uint32_t withFields = 0;
        for (const auto& c : cls) {
            uint64_t a = word(c.b, fieldsOff);
            if (a < 0x10000) continue;
            std::vector<uint8_t> fb(kMaxMembers * fStride);
            size_t got = mem_.ReadPartial(a, fb.data(), fb.size());
            size_t cnt = 0;
            while ((cnt + 1) * fStride <= got && word(fb, cnt * fStride + fiParentOff) == c.addr) ++cnt;
            if (cnt == 0) continue;
            ++withFields;
            for (size_t o = 0; o + 2 <= kClassSpan; o += 2) {
                uint16_t v = 0;
                memcpy(&v, c.b.data() + o, 2);
                if (v == cnt) ++cntOff[o];
            }
            for (size_t i = 0; i < cnt && i < 8; ++i) {
                ++entries;
                for (size_t g = 0; g + ptrSize <= fStride; g += ptrSize) {
                    uint64_t v = word(fb, i * fStride + g);
                    if (v >= 0x10000 && maps_.FindContaining(v)) ++ptrSlot[g];
                    if (g == fiParentOff) continue;
                    if (isIdent(v)) ++nameOff[g];
                    else if (validType(v)) ++typeOff[g];
                }
                
                for (size_t g = 0; g + 4 <= fStride; g += 4) {
                    int32_t v = 0;
                    memcpy(&v, fb.data() + i * fStride + g, 4);
                    if (v >= 0 && v < 0x10000) { ++offOff[g]; offDistinct[g].insert(v); }
                }
            }
        }
        uint64_t co = 0, no = 0, to = 0, oo = 0;
        uint32_t cc = argmax(cntOff, co), nc = argmax(nameOff, no);
        typeOff.erase(no);
        uint32_t tc = argmax(typeOff, to);
        
        
        
        uint32_t oc = 0;
        size_t bestDistinct = 0;
        for (const auto& [g, count] : offOff) {
            const uint64_t slot = g & ~uint64_t(ptrSize - 1);
            auto ps = ptrSlot.find(slot);
            if (ps != ptrSlot.end() && ps->second * 2 >= entries) continue;
            if (count * 10 < entries * 8) continue;
            size_t d = offDistinct[g].size();
            if (d > bestDistinct) { bestDistinct = d; oo = g; oc = count; }
        }
        diag += " field_count@" + hex(co) + "x" + std::to_string(cc) + "/" + std::to_string(withFields) +
                " fi.name@" + hex(no) + " fi.type@" + hex(to) + " fi.offset@" + hex(oo);
        if (withFields && cc * 10 >= withFields * 8) offsets_.ClassApiCountFields = static_cast<uint32_t>(co);
        if (nc) fieldNameOff_ = no;
        if (tc) offsets_.FieldApiType = static_cast<uint32_t>(to);
        if (oc) offsets_.FieldApiOffset = static_cast<uint32_t>(oo);

        
        
        
        
        
        
        if (!typeEnumKnown_ && fCount >= 4) {
            
            
            
            
            std::vector<std::vector<uint8_t>> blobs; 
            for (const auto& c : cls) {
                if (blobs.size() >= 600) break;
                uint64_t a = word(c.b, fieldsOff);
                if (a < 0x10000) continue;
                std::vector<uint8_t> fb(64 * fStride);
                size_t got = mem_.ReadPartial(a, fb.data(), fb.size());
                for (size_t i = 0; (i + 1) * fStride <= got && word(fb, i * fStride + fiParentOff) == c.addr; ++i)
                    blobs.emplace_back(fb.begin() + i * fStride, fb.begin() + (i + 1) * fStride);
            }
            size_t winSlot = SIZE_MAX, winG = SIZE_MAX, winShare = 0;
            std::string slotInfo;
            std::vector<std::vector<uint8_t>> shown; 
            for (size_t slot = 0; slot + ptrSize <= fStride; slot += ptrSize) {
                if (slot == fiParentOff || (nc && slot == no)) continue;
                std::unordered_set<uint64_t> tps;
                for (const auto& e : blobs) {
                    uint64_t t = FixValue(word(e, slot));
                    if (t >= 0x10000) tps.insert(t);
                }
                if (tps.size() < 20) continue;
                std::vector<std::vector<uint8_t>> bytes;
                size_t nonzero = 0;
                for (uint64_t t : tps) {
                    std::vector<uint8_t> v(24);
                    if (mem_.ReadPartial(t, v.data(), v.size()) != v.size()) continue;
                    if (std::any_of(v.begin(), v.end(), [](uint8_t x) { return x != 0; })) ++nonzero;
                    bytes.push_back(std::move(v));
                }
                size_t bestG = SIZE_MAX, bestShare = 0;
                for (size_t g = 0; g < 24; ++g) {
                    size_t ok = 0, classLike = 0;
                    std::unordered_set<int> kinds;
                    for (const auto& v : bytes) {
                        if (v[g] >= 0x01 && v[g] <= 0x1E) { ++ok; kinds.insert(v[g]); }
                        if (v[g] == 0x11 || v[g] == 0x12) ++classLike;
                    }
                    if (bytes.size() >= 20 && ok * 100 >= bytes.size() * 85 && kinds.size() >= 4 &&
                        classLike * 100 >= bytes.size() * 15 && classLike > bestShare) {
                        bestShare = classLike;
                        bestG = g;
                    }
                }
                slotInfo += " slot+" + hex(slot) + ":" + std::to_string(bytes.size()) + " targets/" +
                            std::to_string(nonzero) + " non-empty enum@" + (bestG == SIZE_MAX ? std::string("-") : hex(bestG));
                if (bestG != SIZE_MAX && bestShare > winShare) { winShare = bestShare; winSlot = slot; winG = bestG; }
                if (shown.empty()) shown = bytes;
            }
            diag += " type.enum(from fields)@" + (winG == SIZE_MAX ? std::string("-") : hex(winG)) +
                    " in slot " + (winSlot == SIZE_MAX ? std::string("-") : hex(winSlot)) + " [" + slotInfo + " ]";
            if (winG == SIZE_MAX && !shown.empty()) {
                diag += " sample targets:";
                for (size_t k = 0; k < shown.size() && k < 3; ++k) {
                    diag += " ";
                    for (size_t g = 0; g < 24; ++g) {
                        char bb[8];
                        snprintf(bb, sizeof(bb), "%02x", shown[k][g]);
                        diag += bb;
                    }
                }
            }
            if (winG != SIZE_MAX) {
                offsets_.TypeApiType = static_cast<uint32_t>(winG);
                offsets_.FieldApiType = static_cast<uint32_t>(winSlot);
                typeEnumKnown_ = true;
            }
        }
    }

    
    
    
    fieldAttrShift_ = -1;
    fieldAttrWordOff_ = 0;
    if (fCount >= 4 && typeEnumKnown_) {
        std::unordered_set<uint64_t> tps;
        for (const auto& c : cls) {
            if (tps.size() >= 800) break;
            uint64_t a = word(c.b, fieldsOff);
            if (a < 0x10000) continue;
            std::vector<uint8_t> fb(64 * fStride);
            size_t got = mem_.ReadPartial(a, fb.data(), fb.size());
            for (size_t i = 0; (i + 1) * fStride <= got && word(fb, i * fStride + fiParentOff) == c.addr; ++i) {
                uint64_t t = FixValue(word(fb, i * fStride + offsets_.FieldApiType));
                if (t >= 0x10000) tps.insert(t);
            }
        }
        
        
        std::vector<std::array<uint32_t, 4>> ws;
        for (uint64_t t : tps) {
            std::array<uint32_t, 4> w{};
            bool ok = true;
            for (size_t k = 0; k < 4 && ok; ++k) { auto v = mem_.ReadU32(t + k * 4); if (v) w[k] = *v; else ok = false; }
            if (ok) ws.push_back(w);
        }
        int bestShift = -1, bestWord = 0;
        size_t bestOk = 0;
        for (int wo = 0; wo < 4; ++wo) {
            for (int sh = 0; sh <= 16; ++sh) {
                
                const int absLo = wo * 32 + sh;
                const int eLo = static_cast<int>(offsets_.TypeApiType) * 8;
                if (absLo < eLo + 8 && absLo + 16 > eLo) continue;
                size_t ok = 0;
                std::unordered_set<uint32_t> distinct;
                for (const auto& w : ws) {
                    const uint32_t at = (w[wo] >> sh) & 0xFFFF;
                    const uint32_t acc = at & 7;
                    if (acc >= 1 && acc <= 6 && (at & ~0xB6F7u) == 0) { ++ok; distinct.insert(at); }
                }
                if (ws.size() >= 40 && ok * 100 >= ws.size() * 90 && distinct.size() >= 3 && ok > bestOk) {
                    bestOk = ok; bestShift = sh; bestWord = wo;
                }
            }
        }
        diag += " field.attrs@" + std::to_string(bestWord * 4) + ">>" + (bestShift < 0 ? std::string("-") : std::to_string(bestShift)) + "(" +
                std::to_string(bestOk) + "/" + std::to_string(ws.size()) + ")";
        fieldAttrShift_ = bestShift;
        fieldAttrWordOff_ = static_cast<uint32_t>(bestWord * 4);
    }

    
    std::map<uint64_t, uint32_t> parentOff, tokenOff;
    for (const auto& c : cls) {
        for (size_t f = 0; f < kClassSpan; f += ptrSize) {
            uint64_t v = word(c.b, f);
            if (v >= 0x10000 && v != c.addr && isClass(v)) ++parentOff[f];
        }
        for (size_t o = 0; o + 4 <= kClassSpan; o += 4) {
            uint32_t v = 0;
            memcpy(&v, c.b.data() + o, 4);
            if ((v >> 24) == 0x02 && (v & 0xFFFFFF) != 0) ++tokenOff[o];
        }
    }
    uint64_t po = 0, tko = 0;
    uint32_t pc = argmax(parentOff, po), tc = argmax(tokenOff, tko);
    diag += " parent@" + hex(po) + "x" + std::to_string(pc) + " token@" + hex(tko) + "x" + std::to_string(tc);
    if (pc * 10 >= n * 4) offsets_.ClassApiParentOffset = static_cast<uint32_t>(po);
    if (tc * 10 >= n * 8) offsets_.ClassApiToken = static_cast<uint32_t>(tko);

    
    
    
    
    bool typedefLearned = false;
    if (tc * 10 >= n * 8) {
        std::map<uint64_t, uint32_t> hv; 
        for (const auto& c : cls) {
            uint32_t tok = 0;
            memcpy(&tok, c.b.data() + tko, 4);
            
            
            if ((tok >> 24) != 0x02 || (tok & 0xFFFFFF) == 0) continue;
            for (size_t f = 0; f < kClassSpan; f += ptrSize) {
                if (f == tko) continue;
                uint64_t a = word(c.b, f);
                if (a < 0x10000 || a == c.addr) continue;
                std::vector<uint8_t> rec(0x80);
                if (mem_.ReadPartial(a, rec.data(), rec.size()) < rec.size()) continue;
                for (size_t g = 0; g + 4 <= rec.size(); g += 4) {
                    uint32_t v;
                    memcpy(&v, rec.data() + g, 4);
                    if (v == tok) ++hv[(uint64_t(f) << 16) | g];
                }
            }
        }
        uint64_t hKey = 0;
        uint32_t hCount = argmax(hv, hKey);
        
        
        
        
        {
            std::map<size_t, std::pair<uint32_t, uint64_t>> bestPerField; 
            for (const auto& kv : hv) {
                auto& e = bestPerField[kv.first >> 16];
                if (kv.second > e.first) e = {kv.second, kv.first};
            }
            std::vector<std::pair<uint32_t, uint64_t>> ranked;
            for (const auto& kv : bestPerField) ranked.push_back(kv.second);
            std::sort(ranked.begin(), ranked.end(), [](const auto& x, const auto& y) { return x.first > y.first; });
            size_t bestShare = 0;
            uint64_t bestKey = 0;
            uint32_t bestVotes = 0;
            for (size_t i = 0; i < ranked.size() && i < 5; ++i) {
                if (ranked[i].first * 10 < n * 4) break;
                const size_t f = ranked[i].second >> 16;
                std::map<int64_t, size_t> diffs;
                size_t seen = 0;
                for (const auto& c : cls) {
                    const uint64_t a = word(c.b, f);
                    const uint64_t np = FixValue(word(c.b, learnedNameOff_));
                    if (a < 0x10000 || np < 0x10000) continue;
                    uint32_t ctok = 0;
                    memcpy(&ctok, c.b.data() + tko, 4);
                    if ((ctok >> 24) != 0x02) continue;
                    auto w0 = mem_.ReadU32(a);
                    if (!w0) continue;
                    ++seen;
                    ++diffs[static_cast<int64_t>(np) - static_cast<int64_t>(*w0)];
                }
                size_t modal = 0;
                for (const auto& kv : diffs) modal = std::max(modal, kv.second);
                if (seen >= 8 && modal * 10 >= seen * 7 && modal > bestShare) {
                    bestShare = modal; bestKey = ranked[i].second; bestVotes = ranked[i].first;
                }
            }
            if (bestKey) {
                if (bestKey != hKey) diag += " [typedef by name-constant: class+" + hex(bestKey >> 16) + " over tied/top " + hex(hKey >> 16) + "]";
                hKey = bestKey;
                hCount = bestVotes;
            }
        }
        diag += " typedef@" + hex(hKey >> 16) + "(token@" + hex(hKey & 0xFFFF) + ")x" + std::to_string(hCount);
        
        
        uint32_t hSecond = 0;
        for (const auto& kv : hv) if ((kv.first >> 16) != (hKey >> 16) && kv.second > hSecond) hSecond = kv.second;
        size_t hDistinct = 0;
        {
            std::unordered_set<uint64_t> tg;
            for (const auto& c : cls) {
                uint32_t tok = 0;
                memcpy(&tok, c.b.data() + tko, 4);
                uint64_t a = word(c.b, hKey >> 16);
                if (a < 0x10000) continue;
                auto v = mem_.ReadU32(a + (hKey & 0xFFFF));
                if (v && *v == tok) tg.insert(a);
            }
            hDistinct = tg.size();
        }
        diag += "/" + std::to_string(hDistinct) + " records, runner-up " + std::to_string(hSecond);
        const bool hOk = hDistinct * 10 >= static_cast<size_t>(hCount) * 6 &&
                         (hCount * 10 >= n * 4 || (hCount >= 12 && hCount >= 3 * hSecond));
        if (hOk) { offsets_.ClassApiTypeMetadataHandle = static_cast<uint32_t>(hKey >> 16); typedefLearned = true; }
        if (hOk) {
            
            
            
            size_t shown = 0;
            for (const auto& c : cls) {
                if (shown >= 3) break;
                uint64_t a = word(c.b, hKey >> 16);
                std::vector<uint8_t> rec(0x60);
                if (a < 0x10000 || mem_.ReadPartial(a, rec.data(), rec.size()) != rec.size()) continue;
                uint16_t fc16 = 0, mc16 = 0;
                uint32_t tok = 0;
                memcpy(&fc16, c.b.data() + offsets_.ClassApiCountFields, 2);
                memcpy(&mc16, c.b.data() + offsets_.ClassApiCountMethods, 2);
                memcpy(&tok, c.b.data() + tko, 4);
                char hb[96];
                snprintf(hb, sizeof(hb), " [td rec@%llx fields=%u methods=%u token=%x:", (unsigned long long)a, fc16, mc16, tok);
                diag += hb;
                for (size_t g = 0; g + 4 <= rec.size(); g += 4) {
                    uint32_t v;
                    memcpy(&v, rec.data() + g, 4);
                    snprintf(hb, sizeof(hb), " %x", v);
                    diag += hb;
                }
                diag += "]";
                ++shown;
            }
        }
    }

    
    
    
    if (!typedefLearned) {
        const MemoryRegion* mr = nullptr;
        for (const auto& c : cls) {
            mr = maps_.FindContaining(FixValue(word(c.b, learnedNameOff_)));
            if (mr) break;
        }
        if (mr) {
            std::map<size_t, size_t> cntF;
            std::map<size_t, std::unordered_set<uint64_t>> setF;
            for (const auto& c : cls) {
                for (size_t f = 0; f < kClassSpan; f += ptrSize) {
                    if (f == learnedNameOff_ || f == learnedNsOff_ || f == K) continue;
                    const uint64_t v = FixValue(word(c.b, f));
                    if (v >= mr->start && v < mr->end) { ++cntF[f]; setF[f].insert(v); }
                }
            }
            size_t bestF = SIZE_MAX, bestC = 0;
            for (const auto& kv : cntF)
                if (kv.second * 2 >= n && setF[kv.first].size() * 10 >= kv.second * 8 && kv.second > bestC) { bestC = kv.second; bestF = kv.first; }
            diag += " typedef-by-region@" + (bestF == SIZE_MAX ? std::string("-") : hex(bestF)) + "x" + std::to_string(bestC);
            if (bestF != SIZE_MAX) {
                offsets_.ClassApiTypeMetadataHandle = static_cast<uint32_t>(bestF);
                typedefLearned = true;
            }
        }
    }

    
    
    
    const size_t tb = offsets_.TypeApiType;
    size_t byval = SIZE_MAX;
    if (typeKeyOff_ != SIZE_MAX && !retTypeKeys_.empty()) {
        
        
        
        std::map<uint64_t, uint32_t> hitsAt;
        for (const auto& c : cls)
            for (size_t o = 0; o + ptrSize <= kClassSpan; o += ptrSize)
                if (retTypeKeys_.count(word(c.b, o))) ++hitsAt[o];
        uint64_t ko = 0;
        uint32_t kc = argmax(hitsAt, ko);
        diag += " class.typekey@" + hex(ko) + "x" + std::to_string(kc);
        if (kc >= 3) byvalOff_ = ko;

        return;
    }
    for (size_t o = 0; o + tb < kClassSpan && byval == SIZE_MAX; o += ptrSize) {
        if (o == K) continue;
        size_t ok = 0;
        for (const auto& c : cls) {
            uint64_t d = word(c.b, o);
            uint8_t e = c.b[o + tb];
            if (d >= 0x10000 && d != c.addr && (e == 0x11 || e == 0x12 || e == 0x15)) ++ok;
        }
        if (ok * 10 >= n * 9) byval = o;
    }
    diag += " byval@" + (byval == SIZE_MAX ? std::string("-") : hex(byval));
    if (byval != SIZE_MAX) byvalOff_ = byval;
}

void Il2CppContext::LearnMethodInfoLayout(const std::vector<std::pair<uint64_t, std::string>>& methods,
                                          uint64_t klassOff, std::string& diag) {
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    constexpr size_t kSpan = 0x80; 
    const uint64_t nameOff = offsets_.MethodsApiNameOffset;
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    auto startsWith = [](const std::string& s, const char* p) { return s.rfind(p, 0) == 0; };
    maps_.Refresh();

    struct M { std::vector<uint8_t> b; int kind; }; 
    std::vector<M> ms;
    for (const auto& [addr, name] : methods) {
        M m{std::vector<uint8_t>(kSpan), 0};
        if (mem_.ReadPartial(addr, m.b.data(), kSpan) < kSpan) continue;
        m.kind = startsWith(name, "get_") ? 1 : startsWith(name, "set_") ? 2 : name == ".ctor" ? 3 : 0;
        ms.push_back(std::move(m));
    }
    auto word = [&](const M& m, size_t g) {
        uint64_t v = 0;
        memcpy(&v, m.b.data() + g, ptrSize);
        return v & ptrMask;
    };
    size_t nKind[4] = {0, 0, 0, 0};
    for (const auto& m : ms) ++nKind[m.kind];
    diag += " | methodinfo (" + std::to_string(ms.size()) + " methods, get " + std::to_string(nKind[1]) + ", set " +
            std::to_string(nKind[2]) + ", ctor " + std::to_string(nKind[3]) + "):";
    if (ms.size() < 16) { diag += " too few"; return; }

    
    
    
    
    size_t ptrOff = SIZE_MAX, bestDistinct = 0;
    for (size_t g = 0; g + ptrSize <= kSpan; g += ptrSize) {
        if (g == klassOff || g == nameOff) continue;
        size_t inCode = 0;
        std::unordered_set<uint64_t> distinct;
        for (const auto& m : ms) {
            uint64_t v = word(m, g);
            if (v < 0x10000 || (v & 3)) continue; 
            bool code = il2cppEnd_ > il2cppStart_ ? (v >= il2cppStart_ && v < il2cppEnd_) : false;
            if (!code) {
                
                
                const MemoryRegion* r = maps_.FindContaining(v);
                code = r && (r->executable || (!r->writable && r->end - r->start >= 8ull * 1024 * 1024));
            }
            if (code) { ++inCode; distinct.insert(v); }
        }
        
        if (inCode * 10 >= ms.size() && distinct.size() > bestDistinct) { bestDistinct = distinct.size(); ptrOff = g; }
    }
    
    auto regionInfo = [&](uint64_t v) -> std::string {
        const MemoryRegion* r = v >= 0x10000 ? maps_.FindContaining(v) : nullptr;
        if (!r) return "(unmapped)";
        size_t sl = r->pathname.rfind('/');
        char b[200];
        snprintf(b, sizeof(b), "(0x%" PRIx64 "-0x%" PRIx64 " %c%c%c off=0x%" PRIx64 " %s)", r->start, r->end,
                 r->readable ? 'r' : '-', r->writable ? 'w' : '-', r->executable ? 'x' : '-', r->fileOffset,
                 r->pathname.empty() ? "anon" : r->pathname.substr(sl == std::string::npos ? 0 : sl + 1).c_str());
        return b;
    };
    diag += " ptr@" + (ptrOff == SIZE_MAX ? std::string("-") : hex(ptrOff) + "(" + std::to_string(bestDistinct) + " distinct)");
    if (ptrOff != SIZE_MAX) {
        for (const auto& m : ms) {
            uint64_t v = word(m, ptrOff);
            if (v >= 0x10000) { diag += " code=" + hex(v) + regionInfo(v); break; }
        }
    }
    if (ptrOff == SIZE_MAX) {
        char b[96];
        snprintf(b, sizeof(b), "(module 0x%" PRIx64 "-0x%" PRIx64 ")", il2cppStart_, il2cppEnd_);
        diag += b;
        
        
        for (const auto& m : ms) {
            if (m.kind != 1) continue;
            diag += " mi:";
            for (size_t g = 0; g + ptrSize <= kSpan; g += ptrSize) {
                uint64_t raw = 0;
                memcpy(&raw, m.b.data() + g, ptrSize);
                uint64_t v = raw & ptrMask;
                char tag = '.';
                if (v >= il2cppStart_ && v < il2cppEnd_) tag = 'M';
                else if (v >= 0x10000 && maps_.FindContaining(v)) tag = 'H';
                char w[40];
                snprintf(w, sizeof(w), " %zx=%c%" PRIx64, g, tag, raw);
                diag += w;
            }
            break;
        }
    }
    if (ptrOff != SIZE_MAX) methodPointerOff_ = ptrOff;

    
    
    
    
    
    
    if (nKind[3] < 4) {
        size_t bestG = SIZE_MAX, bestFreq = 0;
        uint64_t bestV = 0;
        for (size_t g = 0; g + ptrSize <= kSpan; g += ptrSize) {
            if (g == klassOff || g == nameOff || g == ptrOff) continue;
            std::map<uint64_t, size_t> vals;
            for (const auto& m : ms) { uint64_t v = word(m, g); if (v >= 0x10000) ++vals[v]; }
            if (vals.size() < 5) continue; 
            uint64_t topV = 0;
            size_t top = 0;
            for (const auto& kv : vals) if (kv.second > top) { top = kv.second; topV = kv.first; }
            if (top < 8 || top * 100 < ms.size() * 15) continue; 
            const MemoryRegion* r = maps_.FindContaining(topV);
            std::vector<uint8_t> vt(24);
            if (!r || r->executable || mem_.ReadPartial(topV, vt.data(), vt.size()) != vt.size()) continue;
            for (size_t g2 = 0; g2 < vt.size(); ++g2) {
                if (vt[g2] != 0x01) continue;
                size_t ok = 0, total = 0;
                for (const auto& kv : vals) {
                    if (kv.first == topV) continue;
                    auto b = mem_.ReadU8(kv.first + g2);
                    ++total;
                    if (b && *b >= 0x01 && *b <= 0x1E) ++ok;
                }
                if (total >= 4 && ok * 10 >= total * 9 && top > bestFreq) { bestFreq = top; bestG = g; bestV = topV; }
            }
        }
        if (bestG != SIZE_MAX) {
            size_t promoted = 0;
            for (auto& m : ms) if (m.kind == 0 && word(m, bestG) == bestV) { m.kind = 3; ++promoted; }
            for (size_t k = 0; k < 4; ++k) nKind[k] = 0;
            for (const auto& m : ms) ++nKind[m.kind];
            diag += " void-return inferred from structure (slot " + hex(bestG) + ", " + std::to_string(promoted) + " methods share it)";
        } else {
            diag += " void-return: no ctor names and no shared Il2CppType-like pointer";
        }
    }

    
    size_t retOff = SIZE_MAX;
    if (nKind[3] >= 4) {
        size_t best = 0;
        for (size_t g = 0; g + ptrSize <= kSpan; g += ptrSize) {
            if (g == klassOff || g == nameOff || g == ptrOff) continue;
            std::map<uint64_t, size_t> vals;
            for (const auto& m : ms) if (m.kind == 3) { uint64_t v = word(m, g); if (v >= 0x10000) ++vals[v]; }
            size_t top = 0;
            for (const auto& kv : vals) top = std::max(top, kv.second);
            
            std::unordered_set<uint64_t> other;
            for (const auto& m : ms) if (m.kind != 3) other.insert(word(m, g));
            if (top * 10 >= nKind[3] * 6 && other.size() > 4 && top > best) { best = top; retOff = g; }
        }
    }
    diag += " ret@" + (retOff == SIZE_MAX ? std::string("-") : hex(retOff));
    if (retOff != SIZE_MAX) {
        offsets_.MethodsApiReturnType = static_cast<uint32_t>(retOff);
        
        
        uint64_t voidType = 0;
        for (const auto& m : ms) if (m.kind == 3) { voidType = word(m, retOff); break; }
        
        
        std::vector<uint8_t> vt(24);
        if (voidType >= 0x10000 && mem_.ReadPartial(voidType, vt.data(), vt.size()) == vt.size()) {
            
            
            
            for (size_t g = 0; g + ptrSize <= 16; g += ptrSize) {
                uint64_t k = 0;
                memcpy(&k, vt.data() + g, ptrSize);
                k &= ptrMask;
                if (k >= 0x10000 && maps_.FindContaining(k)) { typeKeyOff_ = g; break; }
            }
            size_t bestOk = 0, typeByte = SIZE_MAX;
            for (size_t g = 0; g < vt.size(); ++g) {
                if (vt[g] != 0x01) continue;
                if (typeKeyOff_ != SIZE_MAX && g >= typeKeyOff_ && g < typeKeyOff_ + ptrSize) continue;
                size_t ok = 0, total = 0;
                for (const auto& m : ms) {
                    if (m.kind == 3) continue;
                    uint64_t t = word(m, retOff);
                    if (t < 0x10000) continue;
                    ++total;
                    auto b = mem_.ReadU8(t + g);
                    if (b && *b >= 0x01 && *b <= 0x1E) ++ok;
                }
                if (total && ok * 10 >= total * 9 && ok > bestOk) { bestOk = ok; typeByte = g; }
            }
            diag += " type.enum@" + (typeByte == SIZE_MAX ? std::string("-") : hex(typeByte));
            if (typeByte != SIZE_MAX) offsets_.TypeApiType = static_cast<uint32_t>(typeByte);
            typeEnumKnown_ = typeByte != SIZE_MAX;
            
            
            {
                if (typeKeyOff_ != SIZE_MAX) {
                    retTypeKeys_.clear();
                    for (const auto& m : ms) {
                        uint64_t t = word(m, retOff);
                        if (t < 0x10000) continue;
                        if (auto k = ReadPtr(t + typeKeyOff_)) retTypeKeys_.insert(FixValue(*k));
                    }
                    diag += " type.key@" + hex(typeKeyOff_) + "(" + std::to_string(retTypeKeys_.size()) + " types)";
                }
            }
        }
    }

    
    
    auto validType = [&](uint64_t t) {
        if (t < 0x10000 || !maps_.FindContaining(t)) return false;
        if (typeKeyOff_ == SIZE_MAX) return true;
        auto k = ReadPtr(t + typeKeyOff_);
        if (k && FixValue(*k) >= 0x10000 && maps_.FindContaining(FixValue(*k)) != nullptr) return true;
        
        if (k && *k == 0 && typeEnumKnown_) {
            auto e = mem_.ReadU8(t + offsets_.TypeApiType);
            return e && *e >= 0x01 && *e <= 0x1E;
        }
        return false;
    };
    
    
    
    size_t parOff = SIZE_MAX;
    {
        size_t best = 0;
        for (size_t g = 0; g + ptrSize <= kSpan; g += ptrSize) {
            if (g == klassOff || g == nameOff || g == ptrOff || g == retOff) continue;
            size_t ok = 0;
            std::unordered_set<uint64_t> distinct;
            for (const auto& m : ms) {
                uint64_t v = word(m, g);
                if (v < 0x10000 || (v & (ptrSize - 1))) continue;
                auto first = ReadPtr(v);
                if (first && validType(FixValue(*first))) { ++ok; distinct.insert(v); }
            }
            if (distinct.size() > 4 && ok > best) { best = ok; parOff = g; }
        }
    }
    diag += " params@" + (parOff == SIZE_MAX ? std::string("-") : hex(parOff));
    if (parOff != SIZE_MAX) methodParamsOff_ = parOff;

    
    
    
    size_t cntOff = SIZE_MAX;
    
    
    auto inPointerSlot = [&](size_t off) {
        const size_t slots[] = {static_cast<size_t>(klassOff), static_cast<size_t>(nameOff),
                                static_cast<size_t>(ptrOff), static_cast<size_t>(retOff),
                                static_cast<size_t>(parOff)};
        for (size_t slot : slots)
            if (slot != SIZE_MAX && off >= slot && off < slot + ptrSize) return true;
        return false;
    };
    
    
    if (nKind[1] >= 8 && nKind[2] >= 8) {
        size_t bestScore = 0;
        for (size_t g = 0; g < kSpan; ++g) {
            if (inPointerSlot(g)) continue;
            size_t okSet = 0, okGet = 0;
            bool varies = false;
            for (const auto& m : ms) {
                const uint8_t v = m.b[g];
                if (m.kind == 2 && v == 1) ++okSet;
                if (m.kind == 1 && v == 0) ++okGet;
                if (v != 0 && v <= 16) varies = true;
            }
            if (!varies || okSet * 10 < nKind[2] * 9 || okGet * 10 < nKind[1] * 8) continue;
            if (okSet + okGet > bestScore) { bestScore = okSet + okGet; cntOff = g; }
        }
        if (cntOff != SIZE_MAX) diag += " pcount(by get_/set_)";
    }
    if (cntOff == SIZE_MAX && parOff != SIZE_MAX) {
        constexpr size_t kMaxParams = 16;
        std::vector<size_t> prefix(ms.size(), 0); 
        for (size_t i = 0; i < ms.size(); ++i) {
            uint64_t arr = word(ms[i], parOff);
            if (arr < 0x10000) continue;
            std::vector<uint8_t> pb(kMaxParams * ptrSize);
            size_t got = mem_.ReadPartial(arr, pb.data(), pb.size());
            size_t k = 0;
            for (; (k + 1) * ptrSize <= got && k < kMaxParams; ++k) {
                uint64_t t = 0;
                memcpy(&t, pb.data() + k * ptrSize, ptrSize);
                if (!validType(t & ptrMask)) break;
            }
            prefix[i] = k;
        }
        long best = 0;
        for (size_t g = 0; g < kSpan; ++g) {
            if (inPointerSlot(g)) continue;
            long score = 0;
            for (size_t i = 0; i < ms.size(); ++i) {
                size_t v = ms[i].b[g];
                if (v > kMaxParams || v > prefix[i]) score -= 4;
                else if (v >= 1) score += 1;
            }
            if (score > best) { best = score; cntOff = g; }
        }
    }
    diag += " pcount@" + (cntOff == SIZE_MAX ? std::string("-") : hex(cntOff));
    if (cntOff != SIZE_MAX) offsets_.MethodsApiParamCount = static_cast<uint32_t>(cntOff);

    
    
    size_t flagOff = SIZE_MAX;
    {
        size_t best = 0;
        for (size_t g = 0; g + 2 <= kSpan; g += 2) {
            size_t ok = 0, total = 0;
            for (const auto& m : ms) {
                uint16_t f = 0;
                memcpy(&f, m.b.data() + g, 2);
                bool accessOk = (f & 7) >= 1 && (f & 7) <= 6;
                if (m.kind == 1 || m.kind == 2) { ++total; if (accessOk && (f & 0x0800)) ++ok; }
                else if (m.kind == 3) { ++total; if (accessOk && (f & 0x1800) == 0x1800) ++ok; }
            }
            if (total && ok * 10 >= total * 9 && ok > best) { best = ok; flagOff = g; }
        }
    }
    diag += " flags@" + (flagOff == SIZE_MAX ? std::string("-") : hex(flagOff));
    if (flagOff != SIZE_MAX) offsets_.MethodsApiFlags = static_cast<uint32_t>(flagOff);
}

std::string Il2CppContext::ClassNameAt(uint64_t addr) {
    auto self = ReadPtr(addr + KlassSelfOffset());
    if (!self || FixValue(*self) != addr) return "";
    auto np = ReadPtr(addr + offsets_.ClassApiNameOffset);
    if (!np || FixValue(*np) < 0x10000) return "";
    return mem_.ReadCString(FixValue(*np), 128);
}

bool Il2CppContext::VerifyLearnedClass(uint64_t classAddr) {
    auto self = ReadPtr(classAddr + learnedKlassOff_);
    if (!self || FixValue(*self) != classAddr) return false;
    auto np = ReadPtr(classAddr + learnedNameOff_);
    if (!np || FixValue(*np) < 0x10000) return false;
    std::string name = mem_.ReadCString(FixValue(*np), 128);
    if (name.empty()) return false;
    for (unsigned char c : name) if (c < 0x20 || c == 0x7F) return false;
    
    auto arr = ReadPtr(classAddr + learnedMethodsOff_);
    if (!arr || FixValue(*arr) < 0x10000) return true;
    auto m0 = ReadPtr(FixValue(*arr));
    if (!m0 || FixValue(*m0) < 0x10000) return false;
    auto back = ReadPtr(FixValue(*m0) + learnedMethodKlassOff_);
    return back && FixValue(*back) == classAddr;
}










std::string Il2CppContext::RelationalLayoutDiag(uint64_t K, const std::vector<uint64_t>& starts,
                                                uint64_t& methodsOff, uint64_t& methodKlassOff, double& methodsRate) {
    methodsOff = methodKlassOff = 0;
    methodsRate = 0;
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    constexpr size_t kSpan = 0x200, kMethodSpan = 0x80;
    const size_t fields = kSpan / ptrSize;
    auto word = [&](const std::vector<uint8_t>& b, size_t off) {
        uint64_t v = 0;
        memcpy(&v, b.data() + off, ptrSize);
        return v & ptrMask;
    };
    auto isClass = [&](uint64_t t) {
        auto p = ReadPtr(t + K);
        return p && FixValue(*p) == t;
    };
    std::vector<uint32_t> selfHits(fields), classHits(fields), methodHits(fields * (kMethodSpan / ptrSize));
    
    
    std::vector<uint32_t> libHits(fields);
    std::vector<std::pair<uint64_t, uint64_t>> libRanges;
    for (const auto& r : maps_.Regions())
        if (r.pathname.find("libunity") != std::string::npos) libRanges.push_back({r.start, r.end});
    auto inLib = [&](uint64_t v) {
        for (const auto& lr : libRanges) if (v >= lr.first && v < lr.second) return true;
        return false;
    };
    size_t n = 0, withSelf3 = 0;
    for (uint64_t S : starts) {
        std::vector<uint8_t> b(kSpan);
        size_t got = mem_.ReadPartial(S, b.data(), b.size());
        if (got < kSpan) continue;
        ++n;
        size_t selfCount = 0;
        for (size_t f = 0; f < fields; ++f) {
            uint64_t v = word(b, f * ptrSize);
            if (v < 0x10000) continue;
            if (v == S) { ++selfHits[f]; ++selfCount; continue; }
            if (inLib(v)) { ++libHits[f]; continue; }
            if (isClass(v)) { ++classHits[f]; continue; }
            
            auto m0 = ReadPtr(v);
            if (!m0 || FixValue(*m0) < 0x10000) continue;
            std::vector<uint8_t> mb(kMethodSpan);
            size_t mg = mem_.ReadPartial(FixValue(*m0), mb.data(), mb.size());
            for (size_t g = 0; g + ptrSize <= mg; g += ptrSize)
                if (word(mb, g) == S) ++methodHits[f * (kMethodSpan / ptrSize) + g / ptrSize];
        }
        if (selfCount >= 3) ++withSelf3;
    }
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%" PRIx64, v); return std::string(b); };
    std::string out = " | rel: self3=" + std::to_string(withSelf3) + "/" + std::to_string(n) + " selfF=";
    for (size_t f = 0; f < fields; ++f)
        if (selfHits[f] * 2 >= n && n) out += hex(f * ptrSize) + ",";
    out += " libF=";
    for (size_t f = 0; f < fields; ++f)
        if (libHits[f] * 2 >= n && n) out += hex(f * ptrSize) + "x" + std::to_string(libHits[f]) + ",";
    out += " classF=";
    std::vector<std::pair<uint32_t, size_t>> cl;
    for (size_t f = 0; f < fields; ++f) if (classHits[f] * 4 >= n && n) cl.push_back({classHits[f], f});
    std::sort(cl.rbegin(), cl.rend());
    for (size_t i = 0; i < cl.size() && i < 4; ++i)
        out += hex(cl[i].second * ptrSize) + "x" + std::to_string(cl[i].first) + ",";
    
    
    
    if (withSelf3 * 2 >= n && n) {
        for (uint64_t S : starts) {
            std::vector<uint8_t> b(kSpan);
            if (mem_.ReadPartial(S, b.data(), b.size()) < kSpan) continue;
            size_t sc = 0;
            for (size_t f = 0; f < fields; ++f) if (word(b, f * ptrSize) == S) ++sc;
            if (sc < 3) continue;
            out += " dump@" + hex(S) + ":";
            for (size_t f = 0; f < fields; ++f) {
                uint64_t raw = 0;
                memcpy(&raw, b.data() + f * ptrSize, ptrSize);
                uint64_t v = raw & ptrMask;
                char tag = '.';
                if (v == S) tag = 'S';
                else if (v >= 0x10000 && isClass(v)) tag = 'C';
                else if (v >= 0x10000 && maps_.FindContaining(v)) tag = 'H';
                char w[40];
                snprintf(w, sizeof(w), " %zx=%c%" PRIx64, f * ptrSize, tag, raw);
                out += w;
            }
            break;
        }
    }
    size_t bestM = 0;
    for (size_t i = 1; i < methodHits.size(); ++i) if (methodHits[i] > methodHits[bestM]) bestM = i;
    if (methodHits[bestM] && n) {
        methodsOff = (bestM / (kMethodSpan / ptrSize)) * ptrSize;
        methodKlassOff = (bestM % (kMethodSpan / ptrSize)) * ptrSize;
        methodsRate = double(methodHits[bestM]) / n;
    }
    out += " methods=";
    out += methodHits[bestM] ? hex((bestM / (kMethodSpan / ptrSize)) * ptrSize) + "(klass+" +
                               hex((bestM % (kMethodSpan / ptrSize)) * ptrSize) + ")x" + std::to_string(methodHits[bestM])
                             : std::string("-");
    return out;
}

std::optional<std::string> Il2CppContext::IsClassInfoAt(uint64_t candidateClassAddress) {
    if (is64Bit_ && (candidateClassAddress & 7) != 0) return std::nullopt;
    if (learnedNoImage_) {
        if (VerifyLearnedClass(FixValue(candidateClassAddress))) return std::string("?");
        return std::nullopt;
    }
    
    
    auto imagePtr = ReadPtr(FixValue(candidateClassAddress) + classImageOff_);
    if (!imagePtr || *imagePtr == 0) return std::nullopt;

    auto namePtr = ReadPtr(FixValue(*imagePtr) + imageNameOff_);
    if (!namePtr || *namePtr == 0) return std::nullopt;

    std::string imageStr = mem_.ReadCString(FixValue(*namePtr), 256);
    if (imageStr.find(".dll") == std::string::npos && imageStr.find("__Generated") == std::string::npos) {
        if (*namePtr >= 4) {
            uint32_t len = 0;
            if (mem_.Read(FixValue(*namePtr) - 4, &len, 4) && len >= 1 && len <= 256) {
                std::vector<char> buf(len);
                if (mem_.Read(FixValue(*namePtr), buf.data(), len)) {
                    imageStr.assign(buf.data(), len);
                }
            }
        }
    }

    if (imageStr.find(".dll") != std::string::npos ||
        imageStr.find("__Generated") != std::string::npos) {
        return imageStr;
    }
    if (relaxedClassCheck_ && LooksLikeClassStructure(FixValue(candidateClassAddress))) return std::string("?");
    return std::nullopt;
}

bool Il2CppContext::LooksLikeClassStructure(uint64_t classAddr) {
    
    
    const size_t ptrSize = is64Bit_ ? 8 : 4;
    auto self = ReadPtr(classAddr + KlassSelfOffset());
    if (!self || FixValue(*self) != classAddr) return false;
    uint8_t t1 = 0, t2 = 0;
    if (!mem_.Read(classAddr + (is64Bit_ ? 0x2A : 0x16), &t1, 1) ||
        !mem_.Read(classAddr + (is64Bit_ ? 0x3A : 0x1E), &t2, 1)) return false;
    if (t1 != t2 || t1 < 0x01 || t1 > 0x1E) return false;
    auto namePtr = ReadPtr(classAddr + 2 * ptrSize);
    if (!namePtr || FixValue(*namePtr) < 0x10000) return false;
    std::string name = mem_.ReadCString(FixValue(*namePtr), 256);
    if (name.empty()) return false;
    for (unsigned char c : name) if (c < 0x20 || c == 0x7F) return false;
    return true;
}

void Il2CppContext::RecordClassAnchor(uint64_t classAddr, uint32_t token, const std::string& imageName) {
    if (classAddr < 0x10000) return;
    if ((token & 0xFF000000) != 0x02000000) return; 
    int32_t typeDefIndex = static_cast<int32_t>((token & 0x00FFFFFF) - 1);
    if (typeDefIndex < 0) return;
    for (const auto& a : knownClassAnchors_) {
        if (a.classAddr == classAddr) return; 
    }
    if (knownClassAnchors_.size() >= 8) return; 
    knownClassAnchors_.push_back({classAddr, typeDefIndex, imageName});
}

uint64_t Il2CppContext::ClassImageAddr(uint64_t classAddr) {
    auto p = ReadPtr(FixValue(classAddr) + classImageOff_);
    return p ? FixValue(*p) : 0;
}

bool Il2CppContext::GetImageMeta(uint64_t imageAddr, ImageMeta& out) {
    if (imageAddr < 0x10000) return false;
    if (auto it = imageMetaCache_.find(imageAddr); it != imageMetaCache_.end()) {
        out = it->second;
        return out.typeStart >= 0;
    }
    ImageMeta m;
    if (auto np = ReadPtr(imageAddr + imageNameOff_)) m.name = mem_.ReadCString(FixValue(*np), 128);
    
    
    
    
    
    
    const uint32_t ptrSz = is64Bit_ ? 8 : 4;
    auto tryPair = [&](uint32_t tcOff, uint32_t hOff) -> bool {
        auto tc = mem_.ReadU32(imageAddr + tcOff);
        auto h = ReadPtr(imageAddr + hOff);
        if (!tc || *tc == 0 || *tc > 200000 || !h || FixValue(*h) < 0x10000) return false;
        const uint64_t hp = FixValue(*h);
        uint32_t def[4];
        if (!mem_.Read(hp, def, sizeof(def))) return false;
        if (auto back = ReadPtr(hp + 16); back && FixValue(*back) == imageAddr && def[0] < 2000000) {
            m.typeStart = static_cast<int32_t>(def[0]);
        } else if (def[3] == *tc && def[2] < 2000000 && def[1] < 100000) {
            m.typeStart = static_cast<int32_t>(def[2]);
        } else {
            return false;
        }
        m.typeCount = *tc;
        return true;
    };
    bool ok = false;
    if (imgTypeCountOff_ >= 0) ok = tryPair(imgTypeCountOff_, imgHandleOff_);
    for (uint32_t tcOff = 2 * ptrSz; !ok && imgTypeCountOff_ < 0 && tcOff <= 0x30; tcOff += 4)
        for (uint32_t hOff = tcOff + 4; !ok && hOff <= 0x50; hOff += 4) {
            if (hOff % ptrSz) continue;
            if (tryPair(tcOff, hOff)) { ok = true; imgTypeCountOff_ = tcOff; imgHandleOff_ = hOff; }
        }
    imageMetaCache_[imageAddr] = m;
    out = m;
    return ok;
}

ClassInfo Il2CppContext::UnpackClassInfo(uint64_t classAddress, const std::string& knownName,
                                          const std::string& imageName) {
    ClassInfo info;
    info.classAddress = FixValue(classAddress);
    info.imageName = imageName;

    auto readPtr = [&](uint64_t off) -> uint64_t {
        auto v = ReadPtr(info.classAddress + off);
        return v ? FixValue(*v) : 0;
    };

    auto readName = [&](uint64_t ptr) -> std::string {
        if (ptr < 0x10000) return "";
        uint32_t len = 0;
        if (ptr >= 4 && mem_.Read(ptr - 4, &len, 4) && len >= 1 && len <= 256) {
            std::vector<char> buf(len);
            if (mem_.Read(ptr, buf.data(), len)) {
                bool printable = true;
                for (char c : buf) { if (c < 0x20 || c >= 0x7F) { printable = false; break; } }
                if (printable) return std::string(buf.data(), len);
            }
        }
        return mem_.ReadCString(ptr);
    };

    info.className = knownName.empty() ? readName(readPtr(offsets_.ClassApiNameOffset)) : knownName;
    info.classNameSpace = readName(readPtr(offsets_.ClassApiNameSpaceOffset));

    uint64_t parentAddr = readPtr(offsets_.ClassApiParentOffset);
    if (parentAddr != 0) {
        info.parentAddress = parentAddr;
        auto parentNamePtr = ReadPtr(parentAddr + offsets_.ClassApiNameOffset);
        if (parentNamePtr) {
            info.parentClassName = readName(FixValue(*parentNamePtr));
        }
    }

    info.staticFieldData = readPtr(offsets_.ClassApiStaticFieldDataOffset);

    
    
    
    
    
    
    
    
    if (!info.parentClassName.empty()) {
        info.isEnum = (info.parentClassName == "Enum");
    } else {
        auto enumByte = mem_.ReadU8(info.classAddress + offsets_.ClassApiEnumType);
        info.isEnum = enumByte && (((*enumByte) >> offsets_.ClassApiEnumRsh) & 1) == 1;
    }

    auto instanceSize = mem_.ReadU32(info.classAddress + offsets_.ClassApiInstanceSize);
    info.instanceSize = instanceSize.value_or(0);

    auto token = mem_.ReadU32(info.classAddress + offsets_.ClassApiToken);
    info.token = token.value_or(0);

    uint64_t typeDefHandle = readPtr(offsets_.ClassApiTypeMetadataHandle);
    int32_t typeDefIndex = -1;
    
    
    if ((info.token & 0xFF000000) == 0x02000000) {
        ImageMeta im;
        uint32_t row = info.token & 0x00FFFFFF;
        if (GetImageMeta(ClassImageAddr(info.classAddress), im) && row >= 1 && row <= im.typeCount)
            typeDefIndex = im.typeStart + static_cast<int32_t>(row) - 1;
    }
    if (typeDefIndex >= 0) {
        
    } else if (metadataVersion_ >= 27) {
        if (typeDefHandle >= globalMetadataStart_ && typeDefHandle < globalMetadataEnd_ && offsets_.typeDefinitionsSize > 0) {
            
            
            
            auto tdOff = mem_.ReadU32(globalMetadataStart_ + offsets_.typeDefinitionsOffset);
            uint64_t typeDefsBase = tdOff ? globalMetadataStart_ + *tdOff : 0;
            if (typeDefsBase && typeDefHandle >= typeDefsBase &&
                (typeDefHandle - typeDefsBase) % offsets_.typeDefinitionsSize == 0) {
                typeDefIndex = static_cast<int32_t>((typeDefHandle - typeDefsBase) / offsets_.typeDefinitionsSize);
            }
        }
    } else {
        typeDefIndex = static_cast<int32_t>(typeDefHandle);
    }
    if (typeDefIndex < 0 && (info.token & 0xFF000000) == 0x02000000) {
        typeDefIndex = static_cast<int32_t>((info.token & 0x00FFFFFF) - 1);
    }
    
    
    if (hiReady_) {
        const int32_t viaHandle = TypeDefIndexFromHandle(typeDefHandle);
        if (viaHandle >= 0) typeDefIndex = viaHandle;
    }
    info.typeDefIndex = typeDefIndex;

    RecordClassAnchor(info.classAddress, info.token, info.imageName);

    return info;
}

std::vector<uint64_t> Il2CppContext::FindPointersToString(const std::string& text, bool requireNulTerminator) {
    
    
    
    
    
    
    
    auto findStr = [&](const std::string& t, uint64_t s, uint64_t e, size_t maxResults = 0) {
        auto h = scan_->FindString(t, s, e, maxResults);
        if (h.empty() && !requireNulTerminator) {
            h = scan_->FindStringNoTerminator(t, s, e, maxResults);
        }
        return h;
    };

    
    auto stringHits = findStr(text, globalMetadataStart_, globalMetadataEnd_);

    if (stringHits.empty()) {
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        constexpr uint64_t kMaxFallbackScanBytes = 48ull * 1024 * 1024;
        maps_.Refresh();

        std::vector<MemoryRegion> searchRegions;
        
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || r.executable) continue;
            if (!r.pathname.empty() && (r.pathname.find("libil2cpp") != std::string::npos ||
                                        r.pathname.find("libunity") != std::string::npos)) {
                searchRegions.push_back(r);
            }
        }
        
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || !r.writable || r.executable) continue;
            if (r.pathname.empty() || r.pathname.rfind("[anon:", 0) == 0) {
                if (is64Bit_ && r.start >= 0x100000000ULL) {
                    searchRegions.push_back(r);
                }
            }
        }
        
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || !r.writable || r.executable) continue;
            if (r.pathname == "[heap]") {
                searchRegions.push_back(r);
            }
        }
        
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || !r.writable || r.executable) continue;
            if (r.pathname.empty() || r.pathname.rfind("[anon:", 0) == 0) {
                if (!is64Bit_ || r.start < 0x100000000ULL) {
                    searchRegions.push_back(r);
                }
            }
        }

        uint64_t scannedBytes = 0;
        for (const auto& r : searchRegions) {
            if (scannedBytes >= kMaxFallbackScanBytes) break;
            uint64_t scanEnd = std::min<uint64_t>(r.end, r.start + 64ull * 1024 * 1024);
            auto hits = findStr(text, r.start, scanEnd);
            stringHits.insert(stringHits.end(), hits.begin(), hits.end());
            scannedBytes += std::min<uint64_t>(r.end - r.start, 32ull * 1024 * 1024);
            if (!stringHits.empty()) break;
        }
    }
    lastStringHits_ = stringHits;
    if (stringHits.empty()) return {}; 

    
    
    constexpr size_t kMaxStringHitsToChase = 8;

    maps_.Refresh();
    std::vector<MemoryRegion> scanRegions;

    
    
    
    
    
    
    
    
    
    
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || !r.writable || r.executable) continue;
        if (r.pathname.empty() || r.pathname.rfind("[anon:", 0) == 0) {
            if (is64Bit_ && r.start >= 0x100000000ULL) {
                scanRegions.push_back(r);
            }
        }
    }

    
    
    
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable) continue;
        if (!r.pathname.empty() && (r.pathname.find("libil2cpp") != std::string::npos ||
                                    r.pathname.find("libunity") != std::string::npos)) {
            scanRegions.push_back(r);
        }
    }

    
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || !r.writable || r.executable) continue;
        if (r.pathname == "[heap]") {
            scanRegions.push_back(r);
        }
    }

    
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || !r.writable || r.executable) continue;
        if (r.pathname.empty() || r.pathname.rfind("[anon:", 0) == 0) {
            if (!is64Bit_ || r.start < 0x100000000ULL) {
                scanRegions.push_back(r);
            }
        }
    }
    lastScanRegionsCount_ = scanRegions.size();

    if (stringHits.size() > kMaxStringHitsToChase) stringHits.resize(kMaxStringHitsToChase);
    std::vector<uint64_t> targets;
    for (uint64_t stringAddr : stringHits) {
        targets.push_back(stringAddr);
        if (stringAddr >= 4) {
            targets.push_back(stringAddr - 4);
        }
    }
    if (targets.empty()) return {};

    
    
    
    
    
    
    
    
    
    return scan_->FindPointersToAny(targets, scanRegions, is64Bit_, 384ull * 1024 * 1024);
}

std::vector<ClassInfo> Il2CppContext::FindClassByName(const std::string& className) {
    std::vector<ClassInfo> results;

    
    
    
    
    bool requireNul = false; 
    auto pointerHits = FindPointersToString(className, requireNul);

    for (uint64_t pointerAddr : pointerHits) {
        
        uint64_t candidateClassAddr = pointerAddr - offsets_.ClassApiNameOffset;

        
        
        auto imageName = IsClassInfoAt(candidateClassAddr);
        if (!imageName) continue;

        results.push_back(UnpackClassInfo(candidateClassAddr, className, *imageName));
    }
    return results;
}

std::vector<std::string> Il2CppContext::QuickFilterPresentNames(const std::vector<std::string>& names) {
    std::vector<std::string> present;
    for (const auto& name : names) {
        if (name.empty()) continue;
        
        
        
        
        
        
        auto hits = scan_->FindString(name, globalMetadataStart_, globalMetadataEnd_, 1);
        if (hits.empty()) {
            hits = scan_->FindStringNoTerminator(name, globalMetadataStart_, globalMetadataEnd_, 1);
        }
        if (!hits.empty()) present.push_back(name);
    }
    return present;
}

Il2CppContext::SignatureScanStats Il2CppContext::ScanClassSignatures(
        uint64_t nameOff, uint64_t nsOff, uint64_t klassOff, std::chrono::milliseconds budget,
        const ClassSignatureVisitor& visit, bool allowStructural) {
    
    
    
    
    
    
    SignatureScanStats stats;
    const auto t0 = std::chrono::steady_clock::now();
    const uint64_t strStart = globalMetadataStart_;
    const uint64_t strEnd = globalMetadataEnd_ > globalMetadataStart_ ? globalMetadataEnd_ : globalMetadataStart_;

    constexpr uint64_t kMaxStrCopy = 64ull * 1024 * 1024;
    std::vector<uint8_t> strBuf(static_cast<size_t>(std::min<uint64_t>(strEnd - strStart, kMaxStrCopy)));
    const size_t strGot = strBuf.empty() ? 0 : mem_.ReadPartial(strStart, strBuf.data(), strBuf.size());
    stats.stringTableBytes = strGot;
    auto readName = [&](uint64_t ptr) -> std::string {
        uint64_t off = ptr - strStart;
        if (strStart != 0 && ptr >= strStart && off < strGot) {
            size_t end = static_cast<size_t>(off);
            size_t limit = std::min<size_t>(strGot, static_cast<size_t>(off) + 256);
            while (end < limit && strBuf[end] != 0) ++end;
            return std::string(reinterpret_cast<const char*>(strBuf.data() + off), end - static_cast<size_t>(off));
        }
        return mem_.ReadCString(ptr, 256);
    };
    
    auto looksLikeName = [](const std::string& s) {
        if (s.empty() || s.size() > 255) return false;
        for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false;
        return true;
    };
    
    
    const size_t byvalTypeOff = is64Bit_ ? 0x20 + 0x0A : 0x10 + 0x06;
    const size_t thisTypeOff = is64Bit_ ? 0x30 + 0x0A : 0x18 + 0x06;

    
    
    
    
    maps_.Refresh();
    std::vector<MemoryRegion> scanRegions;
    auto skipByName = [](const std::string& p) {
        return p.find("dalvik") != std::string::npos || p.find("gralloc") != std::string::npos ||
               p.find("kgsl") != std::string::npos || p.find("mali") != std::string::npos ||
               p.rfind("[stack", 0) == 0 || p.rfind("/dev/dri", 0) == 0 || p.rfind("/dev/kgsl", 0) == 0;
    };
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || !r.writable || r.executable || skipByName(r.pathname)) continue;
        if (r.end - r.start > 1024ull * 1024 * 1024) continue; 
        scanRegions.push_back(r);
    }
    stats.regionsTotal = scanRegions.size();

    const size_t ptrSize = is64Bit_ ? 8 : 4;
    const uint64_t ptrMask = is64Bit_ ? 0x00FFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    auto loadPtr = [&](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        memcpy(&v, p, ptrSize);
        return v & ptrMask;
    };

    constexpr size_t kChunk = 1024 * 1024;
    constexpr size_t kOverlap = 0x200; 
    constexpr uint64_t kMaxScanBytes = 2048ull * 1024 * 1024;
    const auto deadline = t0 + budget;
    std::vector<uint8_t> buf(kChunk + kOverlap);
    std::unordered_map<uint64_t, std::optional<std::string>> imageCache; 
    const size_t needBytes = static_cast<size_t>(std::max(std::max(klassOff, nsOff), nameOff)) + ptrSize;

    for (const auto& region : scanRegions) {
        if (stats.scannedBytes >= kMaxScanBytes) break;
        if (std::chrono::steady_clock::now() >= deadline) { stats.timedOut = true; break; }
        ++stats.regionsScanned;
        for (uint64_t addr = region.start; addr < region.end; addr += kChunk) {
            if (stats.scannedBytes >= kMaxScanBytes) break;
            uint64_t readLen = std::min<uint64_t>(kChunk + kOverlap, region.end - addr);
            if (readLen < needBytes) break;
            size_t got = mem_.ReadPartial(addr, buf.data(), static_cast<size_t>(readLen));
            stats.scannedBytes += std::min<uint64_t>(readLen, kChunk);
            if (got < needBytes) continue;
            size_t limit = std::min<size_t>(got, kChunk);
            for (size_t i = 0; i < limit && i + needBytes <= got; i += ptrSize) {
                const uint64_t classAddr = addr + i;
                
                
                
                {
                    uint64_t v = loadPtr(buf.data() + i);
                    if (v < classAddr && classAddr - v <= 0x1F8) {
                        size_t k = (classAddr - v) / ptrSize;
                        ++stats.selfPtrHist[k];
                        if (stats.selfPtrSamples[k].size() < 48) stats.selfPtrSamples[k].push_back(v);
                    }
                }
                if (loadPtr(buf.data() + i + klassOff) != classAddr) continue; 
                ++stats.candidates;

                uint64_t namePtr = loadPtr(buf.data() + i + nameOff);
                if (namePtr < 0x10000) continue;
                std::string name = readName(namePtr);
                uint64_t nsPtr = loadPtr(buf.data() + i + nsOff);
                std::string ns = nsPtr >= 0x10000 ? readName(nsPtr) : std::string();

                uint64_t imagePtr = classImageOff_ + ptrSize <= got - i ? loadPtr(buf.data() + i + classImageOff_) : 0;
                std::optional<std::string> imageName;
                if (learnedNoImage_) {
                    imageName = IsClassInfoAt(classAddr); 
                } else if (imagePtr >= 0x10000) {
                    auto cached = imageCache.find(imagePtr);
                    if (cached == imageCache.end()) {
                        cached = imageCache.emplace(imagePtr, IsClassInfoAt(classAddr)).first;
                    }
                    imageName = cached->second;
                }
                uint8_t t1 = buf[i + byvalTypeOff], t2 = buf[i + thisTypeOff];
                if (imageName) {
                    ++stats.imageOk;
                } else {
                    bool structural = allowStructural && t1 == t2 && t1 >= 0x01 && t1 <= 0x1E &&
                                      looksLikeName(name) && (ns.empty() || looksLikeName(ns));
                    if (!structural) {
                        if (stats.samples.size() < 3) {
                            std::string imgStr = imagePtr >= 0x10000
                                ? mem_.ReadCString(FixValue(ReadPtr(imagePtr).value_or(0)), 24) : "";
                            
                            for (std::string* s : {&imgStr, &name, &ns})
                                for (char& c : *s) if (static_cast<unsigned char>(c) < 0x20) c = '?';
                            char s[256];
                            snprintf(s, sizeof(s), "@%" PRIx64 " img=%" PRIx64 "('%.24s') name='%.24s' ns='%.16s' t=%02x/%02x",
                                     classAddr, imagePtr, imgStr.c_str(), name.c_str(), ns.c_str(), t1, t2);
                            stats.samples.push_back(s);
                        }
                        continue;
                    }
                    ++stats.structuralOnly;
                    imageName = std::string("?");
                }
                if (!looksLikeName(name)) continue;
                if (!visit(classAddr, name, ns, *imageName, buf.data() + i, got - i, namePtr)) {
                    stats.images = imageCache.size();
                    return stats;
                }
            }
        }
    }
    stats.images = imageCache.size();
    return stats;
}

const std::vector<std::string>& Il2CppContext::GetMemberNames(uint64_t classAddr, bool methods) {
    auto& cache = methods ? methodNamesCache_ : fieldNamesCache_;
    if (auto it = cache.find(classAddr); it != cache.end()) return it->second;
    std::vector<std::string>& out = cache[classAddr];
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    auto count = mem_.ReadU16(classAddr + (methods ? offsets_.ClassApiCountMethods : offsets_.ClassApiCountFields));
    auto linkRaw = ReadPtr(classAddr + (methods ? offsets_.ClassApiMethodsLink : offsets_.ClassApiFieldsLink));
    if (!count || *count == 0 || *count > 2048 || !linkRaw) return out;
    uint64_t link = FixValue(*linkRaw);
    if (link < 0x10000) return out;
    if (methods) link += methodsArrayBias_;
    if (methods) {
        
        std::vector<uint8_t> arr(static_cast<size_t>(*count) << offsets_.ClassApiMethodsStep);
        if (!mem_.Read(link, arr.data(), arr.size())) return out;
        for (uint16_t i = 0; i < *count; ++i) {
            uint64_t mi = 0;
            memcpy(&mi, arr.data() + (static_cast<size_t>(i) << offsets_.ClassApiMethodsStep), ptrSz);
            mi = FixValue(mi);
            if (mi < 0x10000) continue;
            auto np = ReadPtr(mi + offsets_.MethodsApiNameOffset);
            if (np && FixValue(*np) >= 0x10000) out.push_back(mem_.ReadCString(FixValue(*np), 128));
        }
    } else {
        for (uint16_t i = 0; i < *count; ++i) {
            auto np = ReadPtr(link + static_cast<uint64_t>(i) * offsets_.ClassApiFieldsStep + fieldNameOff_);
            if (np && FixValue(*np) >= 0x10000) out.push_back(mem_.ReadCString(FixValue(*np), 128));
        }
    }
    return out;
}

const std::vector<Il2CppContext::ClassIndexEntry>& Il2CppContext::BuildClassIndex(bool forceRebuild) {
    if (classIndexBuilt_ && !forceRebuild) return classIndex_;
    classIndex_.clear();
    hiTried_ = false;
    hiReady_ = false;
    methodNamesCache_.clear();
    fieldNamesCache_.clear();
    if (metaFieldsState_ == -1) metaFieldsState_ = 0; 
    typeHandleNames_.clear();
    classIndexBuilt_ = false;
    auto t0 = std::chrono::steady_clock::now();
    std::unordered_set<std::string> seenNames; 
    const uint64_t tokenOff = offsets_.ClassApiToken;
    auto stats = ScanClassSignatures(
        offsets_.ClassApiNameOffset, offsets_.ClassApiNameSpaceOffset, KlassSelfOffset(), std::chrono::seconds(45),
        [&](uint64_t classAddr, const std::string& name, const std::string& ns, const std::string& imageName,
            const uint8_t* classBytes, size_t classAvail, uint64_t) {
            
            
            
            
            
            
            const size_t byvalOff = ByvalOffset();
            const size_t ptrSz = is64Bit_ ? 8 : 4;
            if (classBytes && byvalOff + ptrSz <= classAvail) {
                uint64_t h = 0;
                memcpy(&h, classBytes + byvalOff, ptrSz);
                h = FixValue(h);
                if (h >= 0x10000) typeHandleNames_.emplace(h, name);
            }
            if (!seenNames.insert(ns + "." + name).second) return true;
            classIndex_.push_back({classAddr, ns, name, imageName});
            
            
            if (classBytes && tokenOff + 4 <= classAvail) {
                uint32_t token = 0;
                memcpy(&token, classBytes + tokenOff, 4);
                RecordClassAnchor(classAddr, token, imageName);
            }
            return true;
        }, relaxedClassCheck_);

    classIndexBuilt_ = true;
    EnsureHandleIndex(); 
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    char d[320];
    snprintf(d, sizeof(d),
             "class index: %zu classes (%zu candidates, %zu images) from %zu/%zu regions, %" PRIu64
             "MB scanned, string table %zuKB, %lldms%s",
             classIndex_.size(), stats.candidates, stats.images, stats.regionsScanned, stats.regionsTotal,
             stats.scannedBytes / (1024 * 1024), stats.stringTableBytes / 1024, (long long)ms,
             stats.timedOut ? " (time budget hit)" : "");
    classIndexDiag_ = d;
    return classIndex_;
}

std::optional<ClassInfo> Il2CppContext::FindClassByAddress(uint64_t address) {
    auto imageName = IsClassInfoAt(address);
    if (!imageName) return std::nullopt;
    return UnpackClassInfo(address, "", *imageName);
}

std::vector<MethodInfo> Il2CppContext::GetClassMethods(const ClassInfo& cls) {
    GG_TIMED("GetClassMethods");
    std::vector<MethodInfo> methods;

    auto methodCount = mem_.ReadU16(cls.classAddress + offsets_.ClassApiCountMethods);
    auto methodsLinkRaw = ReadPtr(cls.classAddress + offsets_.ClassApiMethodsLink);
    if (!methodCount || !methodsLinkRaw || *methodCount == 0 || *methodCount > 2048) return methods;

    uint64_t methodsLink = FixValue(*methodsLinkRaw);
    if (methodsLink < 0x10000) return methods;
    methodsLink += methodsArrayBias_;
    size_t ptrSize = is64Bit_ ? 8 : 4;

    Il2CppTypeResolver resolver(mem_, globalMetadataStart_, globalMetadataEnd_,
                                metadataVersion_, offsets_, is64Bit_, il2cppStart_,
                                stringTableBase_, &typeHandleNames_);
                                resolver.SetTypeKeyOffset(typeEnumKnown_ ? SIZE_MAX : typeKeyOff_);
                                if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) resolver.SetDataOffset(typeKeyOff_);
                                resolver.SetClassNameReader([this](uint64_t a) { return ClassNameAt(a); });

    for (uint16_t i = 0; i < *methodCount; ++i) {
        uint64_t entryAddr = methodsLink + (static_cast<uint64_t>(i) << offsets_.ClassApiMethodsStep);
        auto methodInfoAddrRaw = ReadPtr(entryAddr);
        if (!methodInfoAddrRaw) continue;
        uint64_t methodInfoAddr = FixValue(*methodInfoAddrRaw);
        if (methodInfoAddr < 0x10000) continue;

        MethodInfo mInfo;
        mInfo.methodInfoAddress = methodInfoAddr;

        
        auto methodPointerRaw = ReadPtr(methodInfoAddr + methodPointerOff_);
        if (methodPointerRaw) {
            mInfo.methodAddress = FixValue(*methodPointerRaw);
            if (mInfo.methodAddress != 0) {
                uint64_t rva = 0, fileOff = 0;
                if (ModuleOffsetsFor(mInfo.methodAddress, rva, fileOff)) {
                    mInfo.rva = rva;
                    mInfo.fileOffset = fileOff;
                }
            }
        }

        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        auto namePtrRaw = ReadPtr(methodInfoAddr + offsets_.MethodsApiNameOffset);
        if (namePtrRaw && *namePtrRaw >= 0x10000) {
            uint64_t nAddr = FixValue(*namePtrRaw);
            mInfo.methodName = mem_.ReadCString(nAddr, 128);
        }

        
        
        
        
        
        
        
        auto paramCount = mem_.ReadU8(methodInfoAddr + offsets_.MethodsApiParamCount);
        mInfo.paramCount = paramCount.value_or(0);
        
        
        
        
        
        
        
        
        if (mInfo.methodName.empty() && mInfo.paramCount > 32) {
            break;
        }

        auto flagsVal = mem_.ReadU16(methodInfoAddr + offsets_.MethodsApiFlags);
        uint16_t flags = flagsVal.value_or(0);

        
        
        
        
        
        
        uint16_t accessVal = flags & 0x0007;
        switch (accessVal) {
            case 1: mInfo.access = "private"; break;
            case 2: mInfo.access = "private protected"; break;
            case 3: mInfo.access = "internal"; break;
            case 4: mInfo.access = "protected"; break;
            case 5: mInfo.access = "protected internal"; break;
            case 6: mInfo.access = "public"; break;
            default: mInfo.access = "private"; break;
        }

        mInfo.flags = static_cast<uint16_t>(flags);
        mInfo.isStatic = (flags & 0x0010) != 0;
        mInfo.isFinal = (flags & 0x0020) != 0;   
        mInfo.isVirtual = (flags & 0x0040) != 0;
        mInfo.isNewSlot = (flags & 0x0100) != 0; 
        mInfo.isAbstract = (flags & 0x0400) != 0;

        auto retTypePtrRaw = ReadPtr(methodInfoAddr + offsets_.MethodsApiReturnType);
        if (retTypePtrRaw && *retTypePtrRaw >= 0x10000) {
            mInfo.returnType = resolver.ResolveType(FixValue(*retTypePtrRaw));
        } else {
            mInfo.returnType = "void";
        }

        
        if (mInfo.paramCount > 0 && mInfo.paramCount <= 32) {
            auto paramsPtrRaw = ReadPtr(methodInfoAddr + MethodParamsOffset());
            if (paramsPtrRaw && *paramsPtrRaw >= 0x10000) {
                uint64_t paramsBase = FixValue(*paramsPtrRaw);

                
                
                
                
                
                
                
                
                
                
                
                
                
                const bool typePointerArray = (metadataVersion_ >= 27);
                const size_t paramStride = typePointerArray
                                               ? ptrSize
                                               : (is64Bit_ ? 32 : 16);
                const size_t typeFieldOffset = typePointerArray ? 0 : (is64Bit_ ? 0x18 : 0xC);

                for (uint16_t p = 0; p < mInfo.paramCount; ++p) {
                    uint64_t pAddr = paramsBase + (p * paramStride);
                    ParameterInfo pInfo;

                    if (!typePointerArray) {
                        auto pNamePtr = ReadPtr(pAddr + 0);
                        if (pNamePtr && *pNamePtr >= 0x10000) {
                            pInfo.name = mem_.ReadCString(FixValue(*pNamePtr), 64);
                        }
                    }
                    
                    
                    
                    
                    
                    if (pInfo.name.empty()) {
                        pInfo.name = "arg" + std::to_string(p);
                    }

                    auto pTypePtr = ReadPtr(pAddr + typeFieldOffset);
                    if (pTypePtr && *pTypePtr >= 0x10000) {
                        pInfo.type = resolver.ResolveType(FixValue(*pTypePtr));
                    } else {
                        pInfo.type = "object";
                    }
                    mInfo.parameters.push_back(std::move(pInfo));
                }
            }
        }

        methods.push_back(std::move(mInfo));
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    if (parameterTableBase_ == 0 && metadataVersion_ >= 27) TryUnity6ParameterLayout(methods);

    if (stringTableBase_ == 0) {
        CalibrateStringTableBase(cls.classAddress);
        
        
        
        
        
        
        
        if (stringTableBase_ == 0 && !stringTableSweptForMethods_) {
            stringTableSweptForMethods_ = true;
            size_t tried = 0;
            for (const auto& e : classIndex_) {
                if (CalibrateStringTableBase(e.classAddress)) break;
                if (++tried > 200) break;
            }
        }
    }

    
    
    
    if (parameterTableBase_ == 0 && classMethodGroups_.size() < 256 && methods.size() >= 2) {
        std::vector<std::pair<uint64_t, uint16_t>> group;
        for (const auto& m : methods) group.push_back({m.methodInfoAddress, m.paramCount});
        classMethodGroups_.push_back(std::move(group));
    }

    
    
    for (const auto& m : methods) {
        if (m.methodName.empty() || m.paramCount < 2 || m.paramCount > 8) continue;
        if (knownMultiParamMethods_.size() >= 64) break; 
        bool dup = false;
        for (const auto& existing : knownMultiParamMethods_) {
            if (existing.methodInfoAddress == m.methodInfoAddress) { dup = true; break; }
        }
        if (!dup) knownMultiParamMethods_.push_back(m);
    }

    
    
    
    
    
    
    
    
    
    
    const size_t solvePool = knownMultiParamMethods_.size();
    const bool poolGrew = solvePool >= 3 && solvePool >= lastSolvePool_ * 2;
    if (metadataVersion_ >= 27 && stringTableBase_ != 0 &&
        (parameterTableBase_ != 0 ||
         (paramSolveTries_ < kMaxParamSolveTries && poolGrew &&
          (++paramSolveTries_, lastSolvePool_ = solvePool, CalibrateParameterTable(cls, knownMultiParamMethods_))))) {
        for (auto& m : methods) {
            if (m.paramCount == 0 || m.paramCount != m.parameters.size()) continue;
            auto realNames = GetParameterNamesFromMetadata(m.methodInfoAddress, m.paramCount);
            if (realNames.size() != m.parameters.size()) continue; 
            for (size_t i = 0; i < realNames.size(); ++i) {
                if (!realNames[i].empty()) m.parameters[i].name = realNames[i];
            }
        }
    }

    
    
    
    
    
    
    if (parameterTableBase_ == 0 && (stringTableBase_ == 0 || methodHandleOffGuess_ == 0xFFFFFFFFu ||
                                     paramSolveTries_ >= 2)) {
        
        
        const bool plainHeader = decHeader_ != 0 && decVersion_ > 0 && decVersion_ < 100;
        
        
        
        
        const size_t groups = classMethodGroups_.size();
        const bool round1 = structTries_ < 1 && groups >= 4u;
        const bool round2 = structTries_ < 2 && groups >= 48u;
        if (!structOk_ && !sigOk_ && !altOk_ && !plainHeader && (round1 || round2)) {
            SolveStructuralParameterNames();
            if (!structOk_ && sigTries_ < 2) SolveSignatureParameterNames();
            if (!structOk_ && !sigOk_ && altTries_ < 2) SolveAltParameterNames();
            const size_t cut = parameterTableDiag_.find(" | struct: ");
            parameterTableDiag_ = parameterTableDiag_.substr(0, cut) + " | struct: " + structDiag_ +
                                  (structOk_ ? std::string() : " | signature: " + sigDiag_ + (sigOk_ ? std::string() : " | alt: " + altDiag_));
        }
        if (structOk_) ApplyStructuralParameterNames(methods);
        else if (sigOk_) ApplySignatureParameterNames(methods);
        else if (altOk_) ApplyAltParameterNames(methods);
    }

    
    for (const auto& m : methods) {
        if (m.parameters.empty()) continue;
        bool placeholder = false;
        for (const auto& pr : m.parameters)
            if (pr.name.size() >= 4 && pr.name.compare(0, 3, "arg") == 0 && isdigit(static_cast<unsigned char>(pr.name[3]))) placeholder = true;
        ++(placeholder ? paramMethodsArg_ : paramMethodsNamed_);
    }

    return methods;
}

bool Il2CppContext::CalibrateStringTableBase(uint64_t classAddress) {
    GG_TIMED("CalibrateStringTableBase");
    
    
    
    
    if (stringTableBase_ != 0) return true;
    stringTableDiag_.clear();

    auto namePtrRaw = ReadPtr(classAddress + offsets_.ClassApiNameOffset);
    auto handleRaw = ReadPtr(classAddress + offsets_.ClassApiTypeMetadataHandle);
    if (!namePtrRaw || !handleRaw) {
        stringTableDiag_ = "string table: could not read class name / typeMetadataHandle";
        return false;
    }
    uint64_t namePtr = FixValue(*namePtrRaw);
    uint64_t handle = FixValue(*handleRaw);
    if (namePtr < 0x10000 || handle < 0x10000) {
        stringTableDiag_ = "string table: class has no metadata handle (generic instance?)";
        return false;
    }

    
    auto nameIndex = mem_.ReadU32(handle);
    if (!nameIndex) {
        stringTableDiag_ = "string table: could not read nameIndex from typeMetadataHandle";
        return false;
    }
    if (*nameIndex > namePtr) {
        stringTableDiag_ = "string table: nameIndex larger than the name pointer itself";
        return false;
    }

    uint64_t base = namePtr - *nameIndex;
    
    std::string viaTable = mem_.ReadCString(base + *nameIndex, 256);
    std::string direct = mem_.ReadCString(namePtr, 256);
    if (viaTable.empty() || viaTable != direct) {
        char d[192];
        snprintf(d, sizeof(d), "string table: calibration failed (base=0x%" PRIx64
                               ", nameIndex=%u, direct='%s')",
                 base, *nameIndex, direct.c_str());
        stringTableDiag_ = d;
        return false;
    }

    stringTableBase_ = base;
    char d[192];
    snprintf(d, sizeof(d), "string table base = 0x%" PRIx64 " (calibrated on '%s', nameIndex=%u)",
             base, direct.c_str(), *nameIndex);
    stringTableDiag_ = d;
    return true;
}

namespace {






constexpr uint32_t kFieldDefinitionSize = 12;



constexpr uint32_t kParameterDefinitionSize = 12;
} 

bool Il2CppContext::CalibrateFieldTable() {
    if (fieldTableBase_ != 0) return true; 
    if (stringTableBase_ == 0) {
        fieldTableDiag_ = "field table: string table isn't calibrated yet, needed first";
        return false;
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    static const char* kAnchorCandidates[] = { "String", "Exception" };

    struct Anchor { uint64_t classAddr; uint64_t handle; uint32_t fieldCount; uint64_t recordAddr; };
    std::vector<Anchor> anchors;

    for (const char* name : kAnchorCandidates) {
        if (anchors.size() >= 2) break; 
        for (const auto& ci : FindClassByName(name)) {
            auto fieldCountRaw = mem_.ReadU16(ci.classAddress + offsets_.ClassApiCountFields);
            auto fieldsLinkRaw = ReadPtr(ci.classAddress + offsets_.ClassApiFieldsLink);
            if (!fieldCountRaw || *fieldCountRaw == 0 || *fieldCountRaw > 64) continue;
            if (!fieldsLinkRaw || FixValue(*fieldsLinkRaw) < 0x10000) continue; 

            uint64_t fieldsLink = FixValue(*fieldsLinkRaw);
            auto handleRaw = ReadPtr(ci.classAddress + offsets_.ClassApiTypeMetadataHandle);
            if (!handleRaw || FixValue(*handleRaw) < 0x10000) continue;

            
            
            auto name0PtrRaw = ReadPtr(fieldsLink + 0);
            if (!name0PtrRaw || FixValue(*name0PtrRaw) < stringTableBase_) continue;
            uint64_t name0Ptr = FixValue(*name0PtrRaw);
            uint32_t nameIndex0 = static_cast<uint32_t>(name0Ptr - stringTableBase_);

            std::vector<uint8_t> needle(4);
            memcpy(needle.data(), &nameIndex0, 4);
            auto hits = scan_->FindBytes(needle, globalMetadataStart_, globalMetadataEnd_, 64);

            uint64_t confirmedRecord = 0;
            for (uint64_t hit : hits) {
                
                
                
                
                auto token = mem_.ReadU32(hit + 8);
                if (!token || (*token >> 24) != 0x04) continue;

                if (*fieldCountRaw >= 2) {
                    
                    auto name1PtrRaw = ReadPtr(fieldsLink + offsets_.ClassApiFieldsStep);
                    if (!name1PtrRaw || FixValue(*name1PtrRaw) < stringTableBase_) continue;
                    uint32_t nameIndex1 = static_cast<uint32_t>(FixValue(*name1PtrRaw) - stringTableBase_);
                    auto atHitPlus12 = mem_.ReadU32(hit + kFieldDefinitionSize);
                    if (!atHitPlus12 || *atHitPlus12 != nameIndex1) continue;
                }

                if (confirmedRecord != 0) { confirmedRecord = 0; break; } 
                confirmedRecord = hit;
            }

            if (confirmedRecord != 0) {
                anchors.push_back({ci.classAddress, FixValue(*handleRaw), *fieldCountRaw, confirmedRecord});
                break; 
            }
        }
    }

    if (anchors.empty()) {
        fieldTableDiag_ = "field table: no live-initialized class found among corlib anchors "
                           "(String/Exception/Object/...) — SetupFields hasn't run for any of "
                           "them yet on this process";
        return false;
    }

    
    
    
    
    
    
    
    
    
    for (uint32_t k = 0x14; k <= 0x30; k += 4) {
        uint64_t base0 = 0;
        bool ok = true;
        for (const auto& a : anchors) {
            auto fieldStartVal = mem_.ReadU32(a.handle + k);
            if (!fieldStartVal || *fieldStartVal > 200000) { ok = false; break; }
            uint64_t candidateBase = a.recordAddr - (static_cast<uint64_t>(*fieldStartVal) * kFieldDefinitionSize);
            if (candidateBase < globalMetadataStart_ || candidateBase >= globalMetadataEnd_) { ok = false; break; }
            if (base0 == 0) base0 = candidateBase;
            else if (candidateBase != base0) { ok = false; break; }
        }
        if (ok && base0 != 0) {
            fieldTableBase_ = base0;
            fieldStartOffsetInTypeHandle_ = k;
            char d[256];
            snprintf(d, sizeof(d),
                     "field table base = 0x%" PRIx64 " (fieldStart offset=0x%X, %zu anchor class%s: %s)",
                     base0, k, anchors.size(), anchors.size() == 1 ? "" : "es",
                     anchors.size() == 1 ? "single, unverified against a 2nd" : "cross-verified, agree");
            fieldTableDiag_ = d;
            return true;
        }
    }

    fieldTableDiag_ = "field table: found " + std::to_string(anchors.size()) +
                       " live-fields anchor class(es) but no candidate fieldStart offset "
                       "(0x14-0x30) produced a consistent table base";
    return false;
}

std::vector<FieldInfo> Il2CppContext::GetClassFieldsFromMetadata(const ClassInfo& cls) {
    std::vector<FieldInfo> fields;
    if (fieldTableBase_ == 0) return fields;

    auto handleRaw = ReadPtr(cls.classAddress + offsets_.ClassApiTypeMetadataHandle);
    auto fieldCountRaw = mem_.ReadU16(cls.classAddress + offsets_.ClassApiCountFields);
    if (!handleRaw || FixValue(*handleRaw) < 0x10000) return fields;
    if (!fieldCountRaw || *fieldCountRaw == 0 || *fieldCountRaw > 1024) return fields;
    uint64_t handle = FixValue(*handleRaw);

    auto fieldStartRaw = mem_.ReadU32(handle + fieldStartOffsetInTypeHandle_);
    if (!fieldStartRaw) return fields;

    Il2CppTypeResolver resolver(mem_, globalMetadataStart_, globalMetadataEnd_,
                                metadataVersion_, offsets_, is64Bit_, il2cppStart_,
                                stringTableBase_, &typeHandleNames_);
                                resolver.SetTypeKeyOffset(typeEnumKnown_ ? SIZE_MAX : typeKeyOff_);
                                if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) resolver.SetDataOffset(typeKeyOff_);
                                resolver.SetClassNameReader([this](uint64_t a) { return ClassNameAt(a); });

    for (uint16_t i = 0; i < *fieldCountRaw; ++i) {
        uint64_t recordAddr = fieldTableBase_ +
            (static_cast<uint64_t>(*fieldStartRaw + i) * kFieldDefinitionSize);
        if (recordAddr < globalMetadataStart_ || recordAddr >= globalMetadataEnd_) continue;

        auto nameIndex = mem_.ReadU32(recordAddr + 0);
        auto typeIndex = mem_.ReadU32(recordAddr + 4);
        auto token = mem_.ReadU32(recordAddr + 8);
        if (!nameIndex || !typeIndex || !token) continue;

        FieldInfo fInfo;
        fInfo.fieldName = mem_.ReadCString(stringTableBase_ + *nameIndex, 128);
        if (fInfo.fieldName.empty()) continue; 

        
        
        
        
        
        
        
        
        
        
        
        
        
        
        fInfo.type = "<unresolved-type>";
        fInfo.offset = 0;
        fInfo.isFromMetadataFallback = true;
        fInfo.access = "public"; 
                                  
                                  
        fields.push_back(std::move(fInfo));
    }
    return fields;
}
















bool Il2CppContext::EnsureHandleIndex() {
    GG_TIMED("EnsureHandleIndex");
    if (hiTried_) return hiReady_;
    if (classIndex_.empty()) return false; 
    hiTried_ = true;

    struct Item { uint64_t handle; uint64_t image; int32_t tokenIdx; };
    std::vector<Item> items;
    std::unordered_map<uint64_t, ImageMeta> imgMeta;
    items.reserve(classIndex_.size());
    for (const auto& e : classIndex_) {
        auto hp = ReadPtr(e.classAddress + offsets_.ClassApiTypeMetadataHandle);
        if (!hp || FixValue(*hp) < 0x10000) continue;
        const uint64_t img = ClassImageAddr(e.classAddress);
        if (!img) continue;
        auto it = imgMeta.find(img);
        if (it == imgMeta.end()) {
            ImageMeta im;
            if (!GetImageMeta(img, im)) im.typeStart = -1;
            it = imgMeta.emplace(img, im).first;
        }
        int32_t tokIdx = -1;
        const ImageMeta& im = it->second;
        if (auto tk = mem_.ReadU32(e.classAddress + offsets_.ClassApiToken); tk && (*tk & 0xFF000000) == 0x02000000) {
            const uint32_t row = *tk & 0x00FFFFFF;
            if (im.typeStart >= 0 && row >= 1 && row <= im.typeCount) tokIdx = im.typeStart + static_cast<int32_t>(row) - 1;
        }
        items.push_back({FixValue(*hp), img, tokIdx});
    }
    if (items.size() < 50) { handleIndexDiag_ = "typeDefIndex: too few classes with a metadata handle"; return false; }

    
    std::vector<uint64_t> uniq;
    uniq.reserve(items.size());
    for (const auto& it : items) uniq.push_back(it.handle);
    std::sort(uniq.begin(), uniq.end());
    uniq.erase(std::unique(uniq.begin(), uniq.end()), uniq.end());
    std::map<uint64_t, size_t> steps;
    for (size_t i = 1; i < uniq.size(); ++i) {
        const uint64_t d = uniq[i] - uniq[i - 1];
        if (d >= 16 && d <= 1024) ++steps[d];
    }
    uint64_t stride = 0;
    const size_t need = std::max<size_t>(10, uniq.size() / 100);
    for (const auto& [d, c] : steps) if (c >= need) { stride = d; break; }
    if (stride == 0) { handleIndexDiag_ = "typeDefIndex: no consistent record size between class handles"; return false; }
    const uint64_t base = uniq.front();
    size_t aligned = 0;
    for (uint64_t h : uniq) if ((h - base) % stride == 0) ++aligned;
    if (aligned * 100 < uniq.size() * 95) {
        handleIndexDiag_ = "typeDefIndex: only " + std::to_string(aligned) + "/" + std::to_string(uniq.size()) +
                           " handles fit record size " + std::to_string(stride);
        return false;
    }

    
    
    
    
    std::map<int64_t, size_t> votes;
    size_t voters = 0;
    for (const auto& it : items) {
        if (it.tokenIdx < 0 || (it.handle - base) % stride) continue;
        ++votes[it.tokenIdx - static_cast<int64_t>((it.handle - base) / stride)];
        ++voters;
    }
    int64_t delta = 0;
    size_t top = 0;
    for (const auto& [dl, c] : votes) if (c > top) { top = c; delta = dl; }
    char why[200];
    snprintf(why, sizeof(why), "record size %llu, %zu/%zu handles aligned, delta %lld has %zu of %zu votes",
             static_cast<unsigned long long>(stride), aligned, uniq.size(), static_cast<long long>(delta), top, voters);
    if (voters < 30 || top * 100 < voters * 40) {
        handleIndexDiag_ = std::string("typeDefIndex: token numbering does not single out one table position (") + why + ")";
        return false;
    }
    size_t inRange = 0, checked = 0;
    for (const auto& it : items) {
        if ((it.handle - base) % stride) continue;
        const ImageMeta& im = imgMeta[it.image];
        if (im.typeStart < 0 || im.typeCount == 0) continue;
        ++checked;
        const int64_t idx = static_cast<int64_t>((it.handle - base) / stride) + delta;
        if (idx >= im.typeStart && idx < static_cast<int64_t>(im.typeStart) + im.typeCount) ++inRange;
    }
    if (checked < 30 || inRange * 100 < checked * 95) {
        handleIndexDiag_ = std::string("typeDefIndex: classes do not land inside their image ranges (") + why + "; " +
                           std::to_string(inRange) + "/" + std::to_string(checked) + " in range)";
        return false;
    }
    const size_t agreeFinal = top, total = voters;
    const int bestCover = static_cast<int>(inRange);
    const size_t constrained = checked;

    hiMin_ = base;
    hiStride_ = static_cast<uint32_t>(stride);
    hiDelta_ = delta;
    hiReady_ = true;
    char d[256];
    snprintf(d, sizeof(d), "typeDefIndex from metadata handles: record size %llu, table position %lld; %d of %zu classes land inside their image range; the old token-based number agrees for %zu of %zu classes",
             static_cast<unsigned long long>(stride), static_cast<long long>(delta), bestCover, constrained, agreeFinal, total);
    handleIndexDiag_ = d;
    return true;
}

int32_t Il2CppContext::TypeDefIndexFromHandle(uint64_t handle) const {
    if (!hiReady_ || handle < hiMin_ || (handle - hiMin_) % hiStride_ != 0) return -1;
    const int64_t idx = static_cast<int64_t>((handle - hiMin_) / hiStride_) + hiDelta_;
    return (idx >= 0 && idx < 4000000) ? static_cast<int32_t>(idx) : -1;
}

















bool Il2CppContext::LocateDecryptedMetadata() {
    GG_TIMED("LocateDecryptedMetadata");
    if (decLocated_) return decParamBase_ != 0 || decHeader_ != 0;
    if (il2cppStart_ == 0 || il2cppEnd_ <= il2cppStart_) {
        decryptedGlobalsDiag_ = "decrypted metadata: libil2cpp range not known yet";
        return false; 
    }
    decLocated_ = true;
    maps_.Refresh();

    const size_t ptrSz = is64Bit_ ? 8 : 4;
    std::vector<std::pair<uint64_t, uint64_t>> mapped;
    for (const auto& r : maps_.Regions()) if (r.readable) mapped.push_back({r.start, r.end});
    std::sort(mapped.begin(), mapped.end());
    auto regionOf = [&](uint64_t v) -> const std::pair<uint64_t, uint64_t>* {
        auto it = std::upper_bound(mapped.begin(), mapped.end(), std::pair<uint64_t, uint64_t>(v, ~uint64_t(0)));
        if (it == mapped.begin()) return nullptr;
        --it;
        return (v >= it->first && v < it->second) ? &*it : nullptr;
    };

    
    
    
    
    uint64_t libEnd = 0;
    for (const auto& r : maps_.Regions())
        if (r.pathname.find("libil2cpp") != std::string::npos) libEnd = std::max(libEnd, r.end);
    if (libEnd == 0) libEnd = il2cppEnd_;
    constexpr uint64_t kBssWindow = 4ull * 1024 * 1024;

    
    
    
    
    std::vector<std::pair<uint64_t, uint64_t>> libMapped;
    for (const auto& r : maps_.Regions())
        if (r.pathname.find("libil2cpp") != std::string::npos) libMapped.push_back({r.start, r.end});
    std::sort(libMapped.begin(), libMapped.end());
    auto inNamedLib = [&](uint64_t v) {
        auto it = std::upper_bound(libMapped.begin(), libMapped.end(), std::pair<uint64_t, uint64_t>(v, ~uint64_t(0)));
        if (it == libMapped.begin()) return false;
        --it;
        return v >= it->first && v < it->second;
    };

    struct Span { uint64_t a, b; bool tail; };
    std::vector<Span> spans;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || !r.writable) continue;
        const bool lib = r.pathname.find("libil2cpp") != std::string::npos;
        if (lib) {
            spans.push_back({r.start, r.end, false});
        } else if (r.end > libEnd && r.start < libEnd + kBssWindow) {
            spans.push_back({std::max(r.start, libEnd), std::min(r.end, libEnd + kBssWindow), true});
        }
    }
    std::sort(spans.begin(), spans.end(), [](const Span& x, const Span& y) { return x.a < y.a; });
    const size_t bssRangeCount = std::count_if(spans.begin(), spans.end(), [](const Span& x) { return x.tail; });
    const size_t dataRangeCount = spans.size() - bssRangeCount;
    uint64_t dataStart = 0;
    for (const auto& sp : spans) if (!sp.tail) { dataStart = sp.a; break; }

    
    
    
    constexpr size_t kChunk = 256 * 1024;
    struct Chunk { uint64_t pos; size_t len; };
    std::vector<Chunk> chunks;
    for (const auto& sp : spans)
        for (uint64_t pos = sp.a; pos < sp.b; pos += kChunk)
            chunks.push_back({pos, static_cast<size_t>(std::min<uint64_t>(kChunk, sp.b - pos))});

    constexpr size_t kMaxTested = 600000;
    constexpr int kRows = 16;
    const auto locateStart = std::chrono::steady_clock::now();
    auto overBudget = [&]() {
        return std::chrono::steady_clock::now() - locateStart > std::chrono::seconds(8);
    };
    auto readableName = [&](uint32_t nameIdx) {
        std::string nm = mem_.ReadCString(stringTableBase_ + nameIdx, 48);
        if (nm.empty()) return false;
        for (unsigned char ch : nm) if (ch < 0x20 || ch == 0x7F) return false;
        return true;
    };

    
    
    
    
    std::string bigList;
    size_t bigShown = 0;
    std::map<uint64_t, uint64_t> owners; 

    std::vector<uint8_t> buf(kChunk);
    std::unordered_set<uint64_t> seen;
    size_t tested = 0, scannedBytes = 0;
    for (size_t ci = chunks.size(); ci-- > 0 && tested < kMaxTested && !overBudget();) {
        const Chunk& ch = chunks[ci];
        if (mem_.ReadPartial(ch.pos, buf.data(), ch.len) != ch.len) continue;
        scannedBytes += ch.len;
        for (size_t i = 0; i + ptrSz <= ch.len && tested < kMaxTested; i += ptrSz) {
            if ((tested & 0x3FF) == 0x3FF && overBudget()) break;
            uint64_t v = 0;
            memcpy(&v, &buf[i], ptrSz);
            v = FixValue(v);
            if (v < 0x10000) continue;
            if (inNamedLib(v)) continue; 
            const auto* reg = regionOf(v);
            if (!reg || !seen.insert(v).second) continue;
            ++tested;

            uint8_t head[12 * kRows];
            if (!mem_.Read(v, head, sizeof(head))) continue;

            uint32_t magic, ver;
            memcpy(&magic, head, 4);
            memcpy(&ver, head + 4, 4);
            if (decHeader_ == 0 && magic == 0xFAB11BAFu && ver >= 24 && ver <= 100) {
                decHeader_ = v;
                decVersion_ = ver;
                continue;
            }

            
            
            
            
            int pd = 0;
            for (int k = 0; k < kRows; ++k) {
                uint32_t nameIdx, token;
                memcpy(&nameIdx, head + k * 12, 4);
                memcpy(&token, head + k * 12 + 4, 4);
                if ((token >> 24) == 0x08 && (token & 0x00FFFFFFu) != 0 && nameIdx < 0x08000000u) ++pd;
            }
            if (reg->second - reg->first >= 512 * 1024) owners[reg->first] = reg->second;
            if (bigShown < 14 && reg->second - reg->first >= 256 * 1024 && v - reg->first <= 0x40) {
                char b[200];
                snprintf(b, sizeof(b), " [slot+0x%" PRIx64 " ->0x%" PRIx64 " %lluKB %02x%02x%02x%02x%02x%02x%02x%02x pd=%d/16]",
                         ch.pos + i - dataStart, v, static_cast<unsigned long long>((reg->second - reg->first) / 1024),
                         head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7], pd);
                bigList += b;
                ++bigShown;
            }
            if (decParamBase_ != 0 || pd < kRows) continue;
            if (stringTableBase_ != 0) {
                int readable = 0;
                for (int k = 0; k < kRows; ++k) {
                    uint32_t nameIdx;
                    memcpy(&nameIdx, head + k * 12, 4);
                    if (readableName(nameIdx)) ++readable;
                }
                if (readable < 12) continue;
            }
            decParamBase_ = v;
        }
        if (decHeader_ && decParamBase_) break;
    }

    
    
    
    
    
    
    
    decOwners_.assign(owners.begin(), owners.end());
    std::string scanNote;
    if (decParamBase_ == 0 && !owners.empty()) {
        std::vector<std::pair<uint64_t, uint64_t>> regs(owners.begin(), owners.end());
        std::sort(regs.begin(), regs.end(), [](const std::pair<uint64_t, uint64_t>& x, const std::pair<uint64_t, uint64_t>& y) {
            return (x.second - x.first) > (y.second - y.first);
        });
        const auto scanStart = std::chrono::steady_clock::now();
        size_t regionsScanned = 0, found = 0;
        constexpr size_t kBig = 4 * 1024 * 1024;
        constexpr size_t kTail = 12 * (kRows + 2);
        std::vector<uint8_t> big(kBig + kTail + 16);
        for (const auto& rg : regs) {
            if (std::chrono::steady_clock::now() - scanStart > std::chrono::seconds(8) || regionsScanned >= 60) break;
            if (rg.second - rg.first > 512ull * 1024 * 1024) continue;
            ++regionsScanned;
            for (uint64_t pos = rg.first; pos < rg.second; pos += kBig) {
                const uint64_t from = pos >= rg.first + 12 ? pos - 12 : pos;
                const size_t want = static_cast<size_t>(std::min<uint64_t>(kBig + kTail + 12, rg.second - from));
                const size_t got = mem_.ReadPartial(from, big.data(), want);
                if (got < 12 * (kRows + 1)) continue;
                for (size_t i = (from < pos ? 12 : 0); i + 12 * kRows <= got && from + i < pos + kBig; i += 4) {
                    uint32_t tok0;
                    memcpy(&tok0, &big[i + 4], 4);
                    if (tok0 != 0x08000001u) continue;
                    bool rows = true;
                    for (int k = 0; k < kRows && rows; ++k) {
                        uint32_t nameIdx, token;
                        memcpy(&nameIdx, &big[i + k * 12], 4);
                        memcpy(&token, &big[i + k * 12 + 4], 4);
                        if ((token >> 24) != 0x08 || (token & 0x00FFFFFFu) == 0 || nameIdx >= 0x08000000u) rows = false;
                    }
                    if (!rows) continue;
                    if (i >= 12) { 
                        uint32_t pName, pTok;
                        memcpy(&pName, &big[i - 12], 4);
                        memcpy(&pTok, &big[i - 12 + 4], 4);
                        if ((pTok >> 24) == 0x08 && (pTok & 0x00FFFFFFu) != 0 && pName < 0x08000000u) continue;
                    }
                    if (stringTableBase_ != 0) {
                        int readable = 0;
                        for (int k = 0; k < kRows; ++k) {
                            uint32_t nameIdx;
                            memcpy(&nameIdx, &big[i + k * 12], 4);
                            if (readableName(nameIdx)) ++readable;
                        }
                        if (readable < 12) continue;
                    }
                    decParamCands_.push_back({from + i, rg.second});
                    ++found;
                }
            }
        }
        scanNote = "; scanned " + std::to_string(regionsScanned) + " big region(s) for the table's first row: " +
                   std::to_string(found) + " candidate(s)";
        for (size_t k = 0; k < decParamCands_.size() && k < 3; ++k) {
            char b[48];
            snprintf(b, sizeof(b), " 0x%" PRIx64, decParamCands_[k].first);
            scanNote += b;
        }
    }

    
    
    
    
    std::string slotDump;
    if (decParamBase_ == 0 && dataStart != 0) {
        for (uint64_t va = 0x369b920; va <= 0x369b998; va += 8) {
            const uint64_t slotAddr = dataStart + (va - 0x349c000);
            auto sv = ReadPtr(slotAddr);
            if (!sv) continue;
            const uint64_t v = FixValue(*sv);
            char b[220];
            const auto* rg = (v >= 0x10000) ? regionOf(v) : nullptr;
            if (rg) {
                uint8_t h8[8] = {0, 0, 0, 0, 0, 0, 0, 0};
                mem_.Read(v, h8, 8);
                snprintf(b, sizeof(b), " [%" PRIx64 "=0x%" PRIx64 " in %lluKB +0x%" PRIx64 " %02x%02x%02x%02x%02x%02x%02x%02x]",
                         va, v, static_cast<unsigned long long>((rg->second - rg->first) / 1024), v - rg->first,
                         h8[0], h8[1], h8[2], h8[3], h8[4], h8[5], h8[6], h8[7]);
            } else {
                snprintf(b, sizeof(b), " [%" PRIx64 "=%" PRIx64 "]", va, v);
            }
            slotDump += b;
        }
    }

    
    if (decParamBase_) {
        uint64_t size = 0;
        if (decHeader_) {
            const uint64_t sizeFieldOff = decVersion_ >= 38 ? (8 + 12ull * 10 + 4) : (offsets_.parametersOffset + 4ull);
            if (auto sz = mem_.ReadU32(decHeader_ + sizeFieldOff)) size = *sz;
        }
        if (size >= 12 && size <= 256ull * 1024 * 1024) decParamEnd_ = decParamBase_ + size;
        else if (const MemoryRegion* mr = maps_.FindContaining(decParamBase_)) decParamEnd_ = mr->end;
        else decParamEnd_ = decParamBase_ + 12ull * 1024 * 1024;
    }

    char d[256];
    snprintf(d, sizeof(d),
             "decrypted metadata: %zu heap pointer(s) tested in %zuKB (%zu bss + %zu data range(s)); header %s (0x%" PRIx64 " v%u), ParamDef table %s (0x%" PRIx64 ")",
             tested, scannedBytes / 1024, bssRangeCount, dataRangeCount, decHeader_ ? "found" : "NOT found", decHeader_, decVersion_,
             decParamBase_ ? "found" : "NOT found", decParamBase_);
    decryptedGlobalsDiag_ = d;
    if (decParamBase_ == 0) {
        decryptedGlobalsDiag_ += scanNote;
        decryptedGlobalsDiag_ += "; globals 0x369b920..0x369b998:" + (slotDump.empty() ? std::string(" n/a") : slotDump);
    }
    return decParamBase_ != 0 || decHeader_ != 0;
}

bool Il2CppContext::FindDecryptedParameterTable(uint64_t& base, uint64_t& end) {
    base = end = 0;
    if (!LocateDecryptedMetadata() || decParamBase_ == 0) return false;
    base = decParamBase_;
    end = decParamEnd_;
    return true;
}

uint64_t Il2CppContext::DecryptedTypeDefinitionCount() {
    if (!LocateDecryptedMetadata() || decHeader_ == 0) return 0;
    uint64_t n = 0;
    if (decVersion_ >= 38) {
        
        
        if (auto c = mem_.ReadU32(decHeader_ + 8 + 12ull * 19 + 8)) n = *c;
    } else if (offsets_.typeDefinitionsSize != 0) {
        if (auto sz = mem_.ReadU32(decHeader_ + offsets_.typeDefinitionsOffset + 4ull)) n = *sz / offsets_.typeDefinitionsSize;
    }
    return (n >= 16 && n <= 2000000) ? n : 0;
}








uint64_t Il2CppContext::FindFieldOffsetsTable() {
    GG_TIMED("FindFieldOffsetsTable");
    if (fieldOffsetsTable_ || fieldOffsetsSearched_) return fieldOffsetsTable_;
    fieldOffsetsSearched_ = true;

    
    
    
    const uint64_t knownN = DecryptedTypeDefinitionCount();
    if (il2cppEnd_ <= il2cppStart_) {
        fieldOffsetsDiag_ = "fieldOffsets[]: libil2cpp range unknown";
        return 0;
    }
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    const uint32_t n32 = static_cast<uint32_t>(knownN);
    
    
    
    maps_.Refresh();
    std::vector<std::pair<uint64_t, uint64_t>> libMapped;
    for (const auto& r : maps_.Regions())
        if (r.pathname.find("libil2cpp") != std::string::npos) libMapped.push_back({r.start, r.end});
    std::sort(libMapped.begin(), libMapped.end());
    auto inLib = [&](uint64_t v) {
        auto it = std::upper_bound(libMapped.begin(), libMapped.end(), std::pair<uint64_t, uint64_t>(v, ~uint64_t(0)));
        if (it == libMapped.begin()) return false;
        --it;
        return v >= it->first && v < it->second;
    };
    auto wordAt = [&](const uint8_t* b) { uint64_t v = 0; memcpy(&v, b, ptrSz); return FixValue(v); };

    maps_.Refresh();
    constexpr size_t kChunk = 4 * 1024 * 1024;
    const size_t overlap = ptrSz * 4;
    std::vector<uint8_t> buf(kChunk + overlap);
    size_t structural = 0;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.executable || r.pathname.find("libil2cpp") == std::string::npos) continue;
        for (uint64_t pos = r.start; pos < r.end; pos += kChunk) {
            const size_t len = static_cast<size_t>(std::min<uint64_t>(kChunk + overlap, r.end - pos));
            if (mem_.ReadPartial(pos, buf.data(), len) != len) continue;
            for (size_t i = 0; i + ptrSz * 4 <= len && i < kChunk; i += ptrSz) {
                uint32_t c0, c2;
                memcpy(&c0, &buf[i], 4);
                memcpy(&c2, &buf[i + 2 * ptrSz], 4);
                if (c0 != c2) continue;
                if (knownN != 0) { if (c0 != n32) continue; }
                else if (c0 < 1000 || c0 > 300000) continue;
                const uint64_t n = c0;
                const uint64_t p1 = wordAt(&buf[i + ptrSz]);
                const uint64_t p3 = wordAt(&buf[i + 3 * ptrSz]);
                if (!inLib(p1) || !inLib(p3)) continue;

                
                std::vector<uint8_t> arr(static_cast<size_t>(n) * ptrSz);
                if (mem_.ReadPartial(p1, arr.data(), arr.size()) != arr.size()) continue;
                size_t nonNull = 0, bad = 0;
                for (uint64_t k = 0; k < n; ++k) {
                    const uint64_t v = wordAt(&arr[k * ptrSz]);
                    if (v == 0) continue;
                    if (inLib(v)) ++nonNull; else ++bad;
                }
                if (bad * 20 > n || nonNull * 10 < n) continue;
                ++structural;

                
                
                
                
                size_t used = 0, match = 0, mismatch = 0;
                std::string deltaReport;
                const uint32_t hdrSz = is64Bit_ ? 16u : 8u;
                for (const auto& e : classIndex_) {
                    if (used >= 12) break;
                    auto fc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountFields);
                    auto fl = ReadPtr(e.classAddress + offsets_.ClassApiFieldsLink);
                    if (!fc || !fl || *fc < 1 || *fc > 64 || FixValue(*fl) < 0x10000) continue;
                    auto info = FindClassByAddress(e.classAddress);
                    if (!info || info->typeDefIndex < 0 || static_cast<uint64_t>(info->typeDefIndex) >= n) continue;
                    auto ep = ReadPtr(p1 + static_cast<uint64_t>(info->typeDefIndex) * ptrSz);
                    if (!ep || !inLib(FixValue(*ep))) continue;
                    ++used;

                    std::vector<uint32_t> live(*fc, 0xFFFFFFFEu);
                    for (uint16_t f = 0; f < *fc; ++f)
                        if (auto lv = mem_.ReadU32(FixValue(*fl) + static_cast<uint64_t>(f) * offsets_.ClassApiFieldsStep +
                                                   offsets_.FieldApiOffset)) live[f] = *lv;
                    auto agreeWith = [&](uint64_t entryPtr) {
                        size_t a = 0;
                        for (uint16_t f = 0; f < *fc; ++f) {
                            auto baked = mem_.ReadU32(entryPtr + 4ull * f);
                            if (baked && (*baked == live[f] || *baked - hdrSz == live[f])) ++a;
                        }
                        return a;
                    };
                    const size_t here = agreeWith(FixValue(*ep));
                    match += here;
                    mismatch += *fc - here;

                    
                    
                    
                    const int64_t tdi = info->typeDefIndex;
                    const int64_t lo = std::max<int64_t>(0, tdi - 400), hi = std::min<int64_t>(static_cast<int64_t>(n) - 1, tdi + 400);
                    std::vector<uint8_t> win(static_cast<size_t>(hi - lo + 1) * ptrSz);
                    int64_t bestIdx = tdi;
                    size_t bestAgree = here;
                    if (mem_.ReadPartial(p1 + static_cast<uint64_t>(lo) * ptrSz, win.data(), win.size()) == win.size()) {
                        for (int64_t k = lo; k <= hi; ++k) {
                            if (k == tdi) continue;
                            const uint64_t ptr = wordAt(&win[static_cast<size_t>(k - lo) * ptrSz]);
                            if (!inLib(ptr)) continue;
                            const size_t a = agreeWith(ptr);
                            if (a > bestAgree || (a == bestAgree && a > here && std::llabs(k - tdi) < std::llabs(bestIdx - tdi))) {
                                bestAgree = a;
                                bestIdx = k;
                            }
                        }
                    }
                    if (deltaReport.size() < 900) {
                        char b[160];
                        snprintf(b, sizeof(b), " %s:%s:%lld%s(%zu/%u)", info->imageName.substr(0, 14).c_str(),
                                 info->className.substr(0, 16).c_str(), static_cast<long long>(tdi),
                                 bestIdx == tdi ? "=ok" : (std::string("->") + std::to_string(bestIdx)).c_str(),
                                 bestAgree, static_cast<unsigned>(*fc));
                        deltaReport += b;
                    }
                }
                if (used >= 3 && match == 0) continue; 

                fieldOffsetsTable_ = p1;
                char d[200];
                snprintf(d, sizeof(d), "fieldOffsets[] = 0x%" PRIx64 " (%llu type defs; %zu live class(es): %zu field offsets agree, %zu differ)",
                         p1, static_cast<unsigned long long>(n), used, match, mismatch);
                fieldOffsetsDiag_ = d;
                if (!deltaReport.empty()) fieldOffsetsDiag_ += "; where each live class really sits (image:class:claimedIdx->foundIdx(agree/fields)):" + deltaReport;
                return fieldOffsetsTable_;
            }
        }
    }
    fieldOffsetsDiag_ = "fieldOffsets[]: not found (type defs " +
                        (knownN ? std::to_string(knownN) : std::string("unknown, header not located")) + ", " +
                        std::to_string(structural) + " structural candidate(s) rejected)";
    return 0;
}






uint64_t Il2CppContext::FindMetadataHeaderBase() {
    if (metadataHeaderBase_ != 0 || metadataHeaderSearched_) return metadataHeaderBase_;
    if (stringTableBase_ == 0 || !maps_.Refresh()) return 0;
    metadataHeaderSearched_ = true;

    const MemoryRegion* r = maps_.FindContaining(stringTableBase_);
    if (!r) return 0;
    
    
    uint64_t lo = r->start;
    for (bool extended = true; extended;) {
        extended = false;
        for (const auto& q : maps_.Regions()) {
            if (q.end == lo && q.readable) { lo = q.start; extended = true; break; }
        }
    }
    constexpr uint64_t kMaxBack = 128ull * 1024 * 1024;
    if (stringTableBase_ - lo > kMaxBack) lo = stringTableBase_ - kMaxBack;

    const uint32_t strOff = offsets_.stringOffset;
    constexpr size_t kChunk = 4 * 1024 * 1024;
    std::vector<uint8_t> buf(kChunk + 0x100);
    for (uint64_t pos = lo; pos < stringTableBase_; pos += kChunk) {
        size_t len = static_cast<size_t>(std::min<uint64_t>(kChunk + 0x100, stringTableBase_ + 0x100 - pos));
        if (!mem_.Read(pos, buf.data(), len)) continue;
        for (size_t i = 0; i + strOff + 4 <= len && pos + i < stringTableBase_; i += 4) {
            uint32_t v; memcpy(&v, &buf[i + strOff], 4);
            if (v == 0 || v != stringTableBase_ - (pos + i)) continue;
            
            uint32_t po = 0; if (i + offsets_.parametersOffset + 4 <= len) memcpy(&po, &buf[i + offsets_.parametersOffset], 4);
            if (po < 0x100 || po > 0x20000000u) continue;
            metadataHeaderBase_ = pos + i;
            return metadataHeaderBase_;
        }
    }
    return 0;
}









std::vector<std::pair<uint64_t, uint64_t>> Il2CppContext::ScanForParameterTables() {
    GG_TIMED("ScanForParameterTables");
    if (paramTableScanDone_) return paramTableScanCache_;
    std::vector<std::pair<uint64_t, uint64_t>> out;
    
    
    
    if (stringTableBase_ == 0 || !maps_.Refresh()) return out;
    paramTableScanDone_ = true;

    auto isIdent = [&](uint32_t nameIndex) {
        if (nameIndex >= 0x08000000u) return false;
        std::string s = mem_.ReadCString(stringTableBase_ + nameIndex, 64);
        if (s.empty()) return false;
        for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false;
        return true;
    };

    constexpr size_t kChunk = 4 * 1024 * 1024;
    constexpr size_t kOverlap = 32;
    
    
    
    constexpr size_t kMaxPerRegion = 256;
    constexpr size_t kMaxTotal = 512;
    uint64_t scanned = 0;
    std::vector<uint8_t> buf(kChunk + kOverlap);

    
    
    
    std::vector<MemoryRegion> ordered;
    const MemoryRegion* stringRegion = maps_.FindContaining(stringTableBase_);
    for (const auto& r : maps_.Regions()) {
        if (stringRegion && r.start == stringRegion->start && r.end == stringRegion->end) ordered.insert(ordered.begin(), r);
        else ordered.push_back(r);
    }
    for (const auto& r : ordered) {
        if (out.size() >= kMaxTotal) break;
        if (!r.readable || r.executable) continue;
        uint64_t size = r.end - r.start;
        if (size < 64 || size > 512ull * 1024 * 1024) continue;
        if (scanned > 3ull * 1024 * 1024 * 1024) break;

        uint64_t fullEnd = r.end;
        for (bool ext = true; ext;) {
            ext = false;
            for (const auto& q : maps_.Regions()) {
                if (q.start == fullEnd && q.readable && !q.executable) { fullEnd = q.end; ext = true; break; }
            }
        }
        size_t foundHere = 0;
        for (uint64_t pos = r.start; pos < r.end && foundHere < kMaxPerRegion; pos += kChunk) {
            size_t len = static_cast<size_t>(std::min<uint64_t>(kChunk + kOverlap, r.end - pos));
            if (len < 36 || !mem_.Read(pos, buf.data(), len)) continue;
            scanned += len;
            for (size_t i = 4; i + 28 <= len && foundHere < kMaxPerRegion; i += 4) {
                uint32_t t0, t1, t2;
                memcpy(&t0, &buf[i], 4);
                if (t0 != 0x08000001u) continue;
                memcpy(&t1, &buf[i + 12], 4);
                memcpy(&t2, &buf[i + 24], 4);
                if (t1 != 0x08000002u || t2 != 0x08000003u) continue;
                uint32_t n0, n1, n2;
                memcpy(&n0, &buf[i - 4], 4);
                memcpy(&n1, &buf[i + 8], 4);
                memcpy(&n2, &buf[i + 20], 4);
                if (!isIdent(n0) || !isIdent(n1) || !isIdent(n2)) continue;
                out.push_back({pos + i - 4, fullEnd});
                ++foundHere;
                if (out.size() >= kMaxTotal) break;
            }
        }
    }
    paramTableScanCache_ = out;
    return out;
}












bool Il2CppContext::TryUnity6ParameterLayout(const std::vector<MethodInfo>& methods) {
    const uint64_t hdr = globalMetadataStart_;
    if (hdr == 0) return false;
    auto magic = mem_.ReadU32(hdr), ver = mem_.ReadU32(hdr + 4);
    if (!magic || *magic != 0xFAB11BAF || !ver || *ver < 38 || *ver > 200) return false;
    auto sec = [&](int i, uint32_t& off, uint32_t& size, uint32_t& cnt) {
        uint32_t v[3];
        if (!mem_.Read(hdr + 8 + 12ull * i, v, sizeof(v))) return false;
        off = v[0]; size = v[1]; cnt = v[2];
        return off != 0 && cnt != 0;
    };
    uint32_t sOff, sSize, sCnt, mOff, mSize, mCnt, pOff, pSize, pCnt, tOff, tSize, tCnt;
    if (!sec(2, sOff, sSize, sCnt) && sOff == 0) return false;
    if (!sec(5, mOff, mSize, mCnt) || !sec(10, pOff, pSize, pCnt) || !sec(19, tOff, tSize, tCnt)) return false;
    const uint32_t pStride = pSize / pCnt, mStride = mSize / mCnt;
    if (pStride < 9 || pStride > 12 || mStride < 0x14 || mStride > 0x40) return false;
    auto idxSize = [](uint32_t n) -> uint32_t { return n <= 0xFF ? 1 : n <= 0xFFFF ? 2 : 4; };
    const uint32_t typeW = pStride - 8, tdW = idxSize(tCnt), pW = idxSize(pCnt);
    const uint32_t psOff = 8 + tdW + typeW;
    if (stringTableBase_ == 0) stringTableBase_ = hdr + sOff;
    const uint64_t mBase = hdr + mOff, mEnd = mBase + mSize, pBase = hdr + pOff;

    
    uint32_t handleOff = 0xFFFFFFFFu;
    for (uint32_t off = 0; off <= 0x60 && handleOff == 0xFFFFFFFFu; off += (is64Bit_ ? 8 : 4)) {
        size_t hits = 0, total = 0;
        for (const auto& m : methods) {
            auto h = ReadPtr(m.methodInfoAddress + off);
            if (!h) continue;
            ++total;
            uint64_t hp = FixValue(*h);
            if (hp >= mBase && hp < mEnd && (hp - mBase) % mStride == 0) ++hits;
        }
        if (hits >= 1 && hits * 2 >= total) handleOff = off;
    }
    if (handleOff == 0xFFFFFFFFu) {
        parameterTableDiag_ = "parameter table (Unity 6 header): methodMetadataHandle not found in this class";
        return false;
    }
    auto readIdx = [&](uint64_t a, uint32_t w) -> uint32_t {
        uint32_t v = 0;
        if (!mem_.Read(a, &v, w)) return 0xFFFFFFFFu;
        if ((w == 1 && v == 0xFF) || (w == 2 && v == 0xFFFF)) return 0xFFFFFFFFu;
        return v;
    };
    
    size_t ok = 0, bad = 0;
    for (const auto& m : methods) {
        if (m.paramCount == 0) continue;
        auto h = ReadPtr(m.methodInfoAddress + handleOff);
        if (!h) continue;
        uint32_t ps = readIdx(FixValue(*h) + psOff, pW);
        if (ps == 0xFFFFFFFFu || ps >= pCnt) { ++bad; continue; }
        uint64_t row = pBase + static_cast<uint64_t>(ps) * pStride;
        auto tok = mem_.ReadU32(row + 4), ni = mem_.ReadU32(row);
        if (tok && (*tok >> 24) == 0x08 && ni && !mem_.ReadCString(stringTableBase_ + *ni, 64).empty()) ++ok; else ++bad;
    }
    if (ok == 0 || bad > ok) {
        char d[192];
        snprintf(d, sizeof(d), "parameter table (Unity 6 header): layout check failed (%zu ok, %zu bad; stride %u, ps@+%u w%u)",
                 ok, bad, pStride, psOff, pW);
        parameterTableDiag_ = d;
        return false;
    }
    parameterTableBase_ = pBase;
    parameterTableEnd_ = pBase + pSize;
    parameterTableExact_ = true;
    methodHandleOffsetInMethodInfo_ = handleOff;
    parameterStartOffsetInMethodHandle_ = psOff;
    paramStride_ = pStride;
    psWidth_ = pW;
    char d[192];
    snprintf(d, sizeof(d), "parameter table base = 0x%" PRIx64 " (Unity 6 header v%u: stride %u, ps@+%u w%u, handle@+0x%X, %zu/%zu verified)",
             pBase, *ver, pStride, psOff, pW, handleOff, ok, ok + bad);
    parameterTableDiag_ = d;
    return true;
}




bool Il2CppContext::CalibrateParameterTable(const ClassInfo& cls, const std::vector<MethodInfo>& candidateMethods) {
    GG_TIMED("CalibrateParameterTable");
    if (parameterTableBase_ != 0) return true; 
    if (stringTableBase_ == 0) {
        parameterTableDiag_ = "parameter table: string table isn't calibrated yet, needed first";
        return false;
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    std::vector<uint32_t> headerOffsetCandidates;
    headerOffsetCandidates.push_back(offsets_.parametersOffset);
    for (int delta = -3; delta <= 3; ++delta) {
        if (delta == 0) continue;
        int64_t candidate = static_cast<int64_t>(offsets_.parametersOffset) + delta * 8;
        if (candidate >= 0x20 && candidate <= 0x100) headerOffsetCandidates.push_back(static_cast<uint32_t>(candidate));
    }

    
    
    
    
    
    std::vector<const MethodInfo*> anchors;
    for (const auto& m : candidateMethods) {
        if (m.methodName.empty() || m.paramCount < 2 || m.paramCount > 8) continue;
        anchors.push_back(&m);
        if (anchors.size() >= 20) break; 
                                          
                                          
    }
    if (anchors.empty()) {
        parameterTableDiag_ = "parameter table: no candidate method with 2-8 params "
                               "(needed to prove distinctness) to verify methodMetadataHandle/"
                               "parameterStart offsets against";
        return false;
    }

    struct Best { uint32_t handleOff = 0, psOff = 0; size_t agree = 0; };
    uint64_t bestCandidateBase = 0;
    uint64_t bestCandidateEnd = 0;
    uint32_t bestHeaderOffset = 0;
    Best best;
    std::string lastHeaderDiag;

    
    
    
    
    struct BaseCand { uint64_t base, end; uint32_t headerOff; };
    std::vector<BaseCand> baseCands;
    for (uint32_t headerOff : headerOffsetCandidates) {
        if (globalMetadataStart_ == 0) break;
        auto rawOffset = mem_.ReadU32(globalMetadataStart_ + headerOff);
        if (!rawOffset || *rawOffset == 0) {
            lastHeaderDiag = "header field at +0x" +
                [&]{ char b[16]; snprintf(b, sizeof(b), "%X", headerOff); return std::string(b); }() +
                " read as 0 or unreadable";
            continue;
        }
        uint64_t cb = globalMetadataStart_ + *rawOffset;
        if (cb < globalMetadataStart_ || cb >= globalMetadataEnd_) {
            lastHeaderDiag = "header field at +0x" +
                [&]{ char b[16]; snprintf(b, sizeof(b), "%X", headerOff); return std::string(b); }() +
                " (value 0x" + [&]{ char b[16]; snprintf(b, sizeof(b), "%X", *rawOffset); return std::string(b); }() +
                ") lands outside the known metadata range";
            continue;
        }
        baseCands.push_back({cb, globalMetadataEnd_, headerOff});
    }
    
    
    
    
    
    if (uint64_t hdr = FindMetadataHeaderBase()) {
        auto off = mem_.ReadU32(hdr + offsets_.parametersOffset);
        auto size = mem_.ReadU32(hdr + offsets_.parametersOffset + 4);
        if (off && size && *off > 0 && *size >= kParameterDefinitionSize)
            baseCands.insert(baseCands.begin(), {hdr + *off, hdr + *off + *size, 0xFFFFFFFEu});
    }
    
    
    {
        uint64_t db = 0, de = 0;
        if (FindDecryptedParameterTable(db, de)) baseCands.insert(baseCands.begin(), {db, de, 0xFFFFFFFEu});
    }
    const size_t headerCandCount = baseCands.size();
    
    
    if (headerCandCount == 0 || baseCands.front().headerOff != 0xFFFFFFFEu) {
        LocateDecryptedMetadata();
        for (const auto& c : decParamCands_) baseCands.push_back({c.first, c.second, 0xFFFFFFFFu});
    }
    
    
    std::string adjDiag = "no adjacent method definitions";
    if (methodHandleOffGuess_ == 0xFFFFFFFFu) {
        uint32_t bestOff = 0xFFFFFFFFu; size_t bestHits = 0, tried = 0;
        for (uint32_t off = 0; off <= 0x60; off += 4) {
            size_t hits = 0; tried = 0;
            for (const auto& group : classMethodGroups_) {
                for (const auto& [miAddr, pc] : group) {
                    if (tried >= 40) break;
                    ++tried;
                    auto hRaw = ReadPtr(miAddr + off);
                    auto nRaw = ReadPtr(miAddr + offsets_.MethodsApiNameOffset);
                    if (!hRaw || !nRaw || FixValue(*hRaw) < 0x10000) continue;
                    auto ni = mem_.ReadU32(FixValue(*hRaw));
                    if (ni && FixValue(*nRaw) == stringTableBase_ + *ni) ++hits;
                }
                if (tried >= 40) break;
            }
            if (hits > bestHits) { bestHits = hits; bestOff = off; }
        }
        if (bestHits >= 3 && bestHits * 2 >= tried) methodHandleOffGuess_ = bestOff;
    }
    
    
    
    if (methodHandleOffGuess_ == 0xFFFFFFFFu) {
        std::map<std::pair<uint32_t, uint32_t>, size_t> votes;
        size_t tried = 0;
        for (const auto& group : classMethodGroups_) {
            for (const auto& [miAddr, pc] : group) {
                if (tried >= 80) break;
                std::vector<uint8_t> mib(0x80);
                if (mem_.ReadPartial(miAddr, mib.data(), mib.size()) != mib.size()) continue;
                std::vector<uint32_t> toks;
                for (size_t o = 0; o + 4 <= mib.size(); o += 4) {
                    uint32_t v; memcpy(&v, &mib[o], 4);
                    if ((v >> 24) == 0x06 && (v & 0xFFFFFF) != 0) toks.push_back(v);
                }
                if (toks.empty()) continue;
                ++tried;
                for (uint32_t off = 0; off + 8 <= mib.size(); off += 8) {
                    uint64_t h; memcpy(&h, &mib[off], 8);
                    h = FixValue(h);
                    if (h < 0x10000) continue;
                    std::vector<uint8_t> rec(0x40);
                    if (mem_.ReadPartial(h, rec.data(), rec.size()) != rec.size()) continue;
                    for (uint32_t k = 0; k + 4 <= rec.size(); k += 4) {
                        uint32_t v; memcpy(&v, &rec[k], 4);
                        for (uint32_t t : toks) if (v == t) { ++votes[{off, k}]; break; }
                    }
                }
            }
            if (tried >= 80) break;
        }
        std::pair<uint32_t, uint32_t> bk{0, 0};
        size_t bv = 0;
        for (const auto& kv : votes) if (kv.second > bv) { bv = kv.second; bk = kv.first; }
        if (bv >= 4 && bv * 10 >= tried * 6) {
            methodHandleOffGuess_ = bk.first;
            adjDiag += " [methodMetadataHandle by token: MethodInfo+" + std::to_string(bk.first) + ", record token@" + std::to_string(bk.second) +
                       ", " + std::to_string(bv) + "/" + std::to_string(tried) + "]";
        } else {
            adjDiag += " [methodMetadataHandle by token: best " + std::to_string(bv) + "/" + std::to_string(tried) + "]";
        }
    }
    if (methodHandleOffGuess_ == 0xFFFFFFFFu) {
        parameterTableDiag_ = "parameter table: methodMetadataHandle offset not found yet (" +
            std::to_string(classMethodGroups_.size()) + " class(es) seen)" + adjDiag;
        return false;
    }

    
    
    
    
    
    
    
    struct Def { uint64_t handle; uint64_t mi; uint8_t bytes[0x40]; uint16_t pc; };
    std::vector<std::vector<Def>> groupDefs;
    for (const auto& group : classMethodGroups_) {
        std::vector<Def> defs;
        for (const auto& [miAddr, pc] : group) {
            auto hRaw = ReadPtr(miAddr + methodHandleOffGuess_);
            if (!hRaw || FixValue(*hRaw) < 0x10000) continue;
            Def d{}; d.handle = FixValue(*hRaw); d.mi = miAddr; d.pc = pc;
            if (!mem_.Read(d.handle, d.bytes, sizeof(d.bytes))) continue;
            defs.push_back(d);
        }
        std::sort(defs.begin(), defs.end(), [](const Def& x, const Def& y) { return x.handle < y.handle; });
        groupDefs.push_back(std::move(defs));
    }
    std::set<uint32_t> goodPs;
    uint32_t bestPsOff = 0; size_t bestPsOk = 0, bestPsTotal = 0;
    for (uint32_t psOff = 0; psOff + 4 <= 0x38; psOff += 4) {
        size_t okPairs = 0, totalPairs = 0;
        for (const auto& defs : groupDefs) {
            std::map<uint64_t, size_t> diffFreq;
            for (size_t i = 1; i < defs.size(); ++i) diffFreq[defs[i].handle - defs[i - 1].handle]++;
            uint64_t defSize = 0; size_t best = 0;
            for (auto& [d, n] : diffFreq) if (n > best && d >= 0x18 && d <= 0x40) { best = n; defSize = d; }
            if (defSize == 0) continue;
            for (size_t i = 1; i < defs.size(); ++i) {
                if (defs[i].handle - defs[i - 1].handle != defSize) continue;
                
                
                if (defs[i - 1].pc == 0 || defs[i].pc == 0) continue;
                uint32_t a, b;
                memcpy(&a, defs[i - 1].bytes + psOff, 4);
                memcpy(&b, defs[i].bytes + psOff, 4);
                ++totalPairs;
                if (b == a + defs[i - 1].pc) ++okPairs;
            }
        }
        if (okPairs > bestPsOk) { bestPsOk = okPairs; bestPsTotal = totalPairs; bestPsOff = psOff; }
        
        
        
        
        if (totalPairs >= 2 && okPairs == totalPairs) {
            goodPs.insert(psOff);
            char b[96];
            snprintf(b, sizeof(b), "adjacency handle@+0x%X ps@+0x%X: %zu/%zu", methodHandleOffGuess_, psOff, okPairs, totalPairs);
            adjDiag = b;
        }
    }
    if (goodPs.empty()) {
        
        
        std::string sample;
        for (const auto& defs : groupDefs) {
            if (defs.size() < 4) continue;
            char b[64];
            snprintf(b, sizeof(b), " handle@+0x%X; defs:", methodHandleOffGuess_);
            sample += b;
            for (size_t i = 0; i < defs.size() && i < 5; ++i) {
                snprintf(b, sizeof(b), " | h=..%05" PRIx64 " pc=%u:", defs[i].handle & 0xFFFFF, defs[i].pc);
                sample += b;
                for (size_t k = 0; k < 0x28; k += 4) {
                    uint32_t v; memcpy(&v, defs[i].bytes + k, 4);
                    snprintf(b, sizeof(b), " %X", v);
                    sample += b;
                }
            }
            break;
        }
        char b[96];
        snprintf(b, sizeof(b), " best ps@+0x%X %zu/%zu;", bestPsOff, bestPsOk, bestPsTotal);
        parameterTableDiag_ = "parameter table: no parameterStart field passed the adjacency check yet (" +
            std::to_string(classMethodGroups_.size()) + " class(es) seen)" + b + sample;
        return false;
    }
    auto adjacencyPasses = [&](uint32_t handleOff, uint32_t psOff) {
        return handleOff == methodHandleOffGuess_ && goodPs.count(psOff) != 0;
    };
    
    
    
    if (decParamCands_.empty() && !(headerCandCount > 0 && baseCands.front().headerOff == 0xFFFFFFFEu)) {
        for (const auto& c : ScanForParameterTables()) baseCands.push_back({c.first, c.second, 0xFFFFFFFF});
    }

    
    
    
    
    
    
    
    
    
    
    if (decParamCands_.empty() && (headerCandCount == 0 || baseCands.front().headerOff != 0xFFFFFFFEu)) {
        const size_t pSz = is64Bit_ ? 8 : 4;
        struct Row { uint32_t ps; uint16_t pc; std::vector<uint64_t> types; };
        std::vector<Row> rows;
        for (uint32_t psOff : goodPs) {
            rows.clear();
            for (const auto& defs : groupDefs) {
                for (const auto& d : defs) {
                    if (d.pc == 0 || d.pc > 32) continue;
                    Row r; memcpy(&r.ps, d.bytes + psOff, 4); r.pc = d.pc;
                    if (r.ps == 0xFFFFFFFFu || r.ps > 4000000) continue;
                    auto pRaw = ReadPtr(d.mi + MethodParamsOffset());
                    if (!pRaw || FixValue(*pRaw) < 0x10000) continue;
                    bool okT = true;
                    for (uint16_t i = 0; i < d.pc; ++i) {
                        auto tp = ReadPtr(FixValue(*pRaw) + i * pSz);
                        if (!tp || FixValue(*tp) < 0x10000) { okT = false; break; }
                        r.types.push_back(FixValue(*tp));
                    }
                    if (okT) rows.push_back(std::move(r));
                }
            }
            
            
            if (rows.size() < 2 || (classMethodGroups_.size() < 6 && rows.size() < 20)) continue;
            uint32_t maxPs = 0;
            for (const auto& r : rows) maxPs = std::max(maxPs, r.ps + r.pc);

            
            std::vector<std::pair<uint64_t, uint64_t>> regs;
            maps_.Refresh();
            for (const auto& c : ScanForParameterTables()) {
                const MemoryRegion* mr = maps_.FindContaining(c.first);
                if (!mr) continue;
                bool dup = false;
                for (auto& g : regs) if (g.first == mr->start) dup = true;
                if (!dup) regs.push_back({mr->start, mr->end});
            }
            
            
            
            
            if (regs.empty()) {
                auto addRegion = [&](uint64_t addr) {
                    const MemoryRegion* mr = addr >= 0x10000 ? maps_.FindContaining(addr) : nullptr;
                    if (!mr || mr->executable || mr->end - mr->start < 0x10000) return;
                    for (const auto& g : regs) if (g.first == mr->start) return;
                    if (regs.size() < 8) regs.push_back({mr->start, mr->end});
                };
                for (const auto& defs : groupDefs)
                    for (const auto& d : defs) addRegion(d.handle);
                addRegion(stringTableBase_);
            }

            std::vector<uint64_t> solved;
            std::string firstNames;
            for (const auto& [rs, re] : regs) {
                const uint64_t len = std::min<uint64_t>(re - rs, 96ull * 1024 * 1024);
                std::vector<uint8_t> buf(len);
                if (mem_.ReadPartial(rs, buf.data(), len) != len) continue;
                auto u32 = [&](uint64_t off) { uint32_t v; memcpy(&v, &buf[off], 4); return v; };
                const uint64_t need = static_cast<uint64_t>(maxPs) * kParameterDefinitionSize;
                if (need > len) continue;
                for (uint64_t bOff = 0; bOff + need <= len; bOff += 4) {
                    std::unordered_map<uint32_t, uint64_t> idxToPtr;
                    std::unordered_map<uint64_t, uint32_t> ptrToIdx;
                    bool ok = true;
                    for (const auto& r : rows) {
                        uint64_t o = bOff + static_cast<uint64_t>(r.ps) * kParameterDefinitionSize;
                        uint32_t t0 = u32(o + 4);
                        if ((t0 >> 24) != 0x08) { ok = false; break; }
                        for (uint16_t i = 0; i < r.pc; ++i) {
                            uint64_t ro = o + i * kParameterDefinitionSize;
                            if (u32(ro + 4) != t0 + i || u32(ro) >= 0x08000000u) { ok = false; break; }
                            uint32_t ti = u32(ro + 8);
                            auto a = idxToPtr.emplace(ti, r.types[i]);
                            auto b = ptrToIdx.emplace(r.types[i], ti);
                            if (a.first->second != r.types[i] || b.first->second != ti) { ok = false; break; }
                        }
                        if (!ok) break;
                    }
                    if (!ok) continue;
                    
                    
                    
                    
                    std::string namesDbg;
                    size_t namesSeen = 0, localeLike = 0;
                    for (const auto& r : rows) {
                        std::unordered_set<std::string> seen;
                        for (uint16_t i = 0; i < r.pc && ok; ++i) {
                            uint64_t ro = bOff + (static_cast<uint64_t>(r.ps) + i) * kParameterDefinitionSize;
                            std::string s = mem_.ReadCString(stringTableBase_ + u32(ro), 64);
                            if (s.empty() || !seen.insert(s).second) { ok = false; break; }
                            
                            if (isdigit(static_cast<unsigned char>(s[0]))) { ok = false; break; }
                            for (unsigned char ch : s) {
                                if (!(isalnum(ch) || ch == '_' || ch == '<' || ch == '>')) { ok = false; break; }
                            }
                            if (!ok) break;
                            ++namesSeen;
                            
                            const size_t us = s.find('_');
                            if (us != std::string::npos && us >= 2 && us <= 3 && s.size() - us - 1 >= 2 && s.size() - us - 1 <= 4) {
                                bool lower = true, upper = true;
                                for (size_t k = 0; k < us; ++k) if (!islower(static_cast<unsigned char>(s[k]))) lower = false;
                                for (size_t k = us + 1; k < s.size(); ++k) if (!isupper(static_cast<unsigned char>(s[k]))) upper = false;
                                if (lower && upper) ++localeLike;
                            }
                            if (namesDbg.size() < 60) namesDbg += (namesDbg.empty() ? "" : ",") + s;
                        }
                        if (!ok) break;
                    }
                    
                    if (ok && namesSeen >= 6 && localeLike * 3 >= namesSeen) ok = false;
                    if (!ok) continue;
                    solved.push_back(rs + bOff);
                    if (firstNames.empty()) firstNames = namesDbg;
                    if (solved.size() > 4) break;
                }
                if (solved.size() > 4) break;
            }

            char d[256];
            if (solved.size() == 1) {
                parameterTableBase_ = solved[0];
                const MemoryRegion* mr = maps_.FindContaining(solved[0]);
                parameterTableEnd_ = mr ? mr->end : solved[0] + static_cast<uint64_t>(maxPs) * kParameterDefinitionSize;
                parameterTableExact_ = true;
                methodHandleOffsetInMethodInfo_ = methodHandleOffGuess_;
                parameterStartOffsetInMethodHandle_ = psOff;
                snprintf(d, sizeof(d), "parameter table base = 0x%" PRIx64 " (solved: %zu methods with params all line up, "
                         "handle@+0x%X ps@+0x%X; names: %s)", solved[0], rows.size(), methodHandleOffGuess_, psOff,
                         firstNames.c_str());
                parameterTableDiag_ = d;
                (void)cls;
                return true;
            }
            snprintf(d, sizeof(d), "parameter table: direct solve over %zu region(s) with %zu methods (ps@+0x%X) "
                     "found %zu matching base(s)%s — keeping argN", regs.size(), rows.size(), psOff, solved.size(),
                     solved.size() > 1 ? " (ambiguous)" : "");
            parameterTableDiag_ = d;
        }
        return false;
    }

    
    
    
    
    
    
    
    
    for (const auto& defs : groupDefs) {
        for (const auto& d : defs) LearnTypeIndex(d.mi, d.bytes);
    }
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    auto typeScore = [&](uint64_t base, uint64_t end, uint32_t psOff, size_t& mism) -> size_t {
        size_t match = 0, checked = 0; mism = 0;
        for (const auto& defs : groupDefs) {
            for (const auto& d : defs) {
                if (d.pc == 0) continue;
                if (++checked > 250) return match;
                uint32_t ps; memcpy(&ps, d.bytes + psOff, 4);
                if (ps == 0xFFFFFFFFu) continue;
                auto pRaw = ReadPtr(d.mi + MethodParamsOffset());
                if (!pRaw || FixValue(*pRaw) < 0x10000) continue;
                uint64_t params = FixValue(*pRaw);
                for (uint16_t i = 0; i < d.pc; ++i) {
                    uint64_t rec = base + (static_cast<uint64_t>(ps) + i) * kParameterDefinitionSize;
                    if (rec < base || rec + kParameterDefinitionSize > end) { ++mism; break; }
                    auto tIdx = mem_.ReadU32(rec + 8);
                    auto tp = ReadPtr(params + i * ptrSz);
                    if (!tIdx || !tp) continue;
                    auto it = typePtrToIndex_.find(FixValue(*tp));
                    if (it == typePtrToIndex_.end()) continue;
                    if (it->second == *tIdx) ++match; else ++mism;
                }
            }
        }
        return match;
    };

    size_t bestTypeScore = 0;
    std::set<uint64_t> agreeingCands; 
    int bestQualityScore = -999999;
    std::string candDbg;
    size_t candsSkippedByTypeScore = 0, candsTried = 0;
    
    
    
    
    
    size_t typeSurvivors = 0;
    for (const auto& bcs : baseCands) {
        if (bcs.base == 0) continue;
        size_t mm = 0;
        typeScore(bcs.base, bcs.end, *goodPs.begin(), mm);
        if (bcs.headerOff == 0xFFFFFFFEu || mm == 0) ++typeSurvivors;
    }
    size_t dbgNamesOk = 0, dbgTypeKilled = 0;
    std::string dbgTypeSample;
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    auto looksLikeIdentifier = [](const std::string& s) {
        if (s.empty() || s.size() > 128) return false;
        for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false;
        return true;
    };

    for (size_t ci = 0; ci < baseCands.size(); ++ci) {
    const auto& bc = baseCands[ci];
    if (bc.base == 0) continue;
    const uint64_t candidateBase = bc.base;
    const uint64_t candidateEnd = bc.end;
    const uint32_t headerOff = bc.headerOff;
    size_t candTypeScore = 0;
    {
        size_t mism = 0;
        candTypeScore = typeScore(candidateBase, candidateEnd, *goodPs.begin(), mism);
        if (headerOff != 0xFFFFFFFEu && mism > 0) {
            ++candsSkippedByTypeScore;
            continue; 
        }
        if (headerOff == 0xFFFFFFFEu) candTypeScore = SIZE_MAX / 2; 
    }
    ++candsTried;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    for (uint32_t handleOff = 0; handleOff <= 0x60; handleOff += 4) {
        for (uint32_t psOff = 0; psOff <= 0x34; psOff += 4) {
            if (!adjacencyPasses(handleOff, psOff)) continue;
            size_t agree = 0;
            std::unordered_set<uint32_t> seenParamStarts;
            std::unordered_set<std::string> allNames;
            size_t totalParams = 0;
            std::vector<uint64_t> agreeingMethodInfoAddrs;
            std::vector<uint64_t> agreeingHandles;
            std::vector<uint32_t> agreeingParamStarts;
            for (const auto* mp : anchors) {
                auto handleRaw = ReadPtr(mp->methodInfoAddress + handleOff);
                if (!handleRaw || FixValue(*handleRaw) < 0x10000) continue;
                uint64_t handle = FixValue(*handleRaw);
                auto ps = mem_.ReadU32(handle + psOff);
                if (!ps || *ps > 2000000) continue;

                std::vector<std::string> names;
                bool ok = true;
                uint32_t firstTok = 0;
                for (uint16_t i = 0; i < mp->paramCount && ok; ++i) {
                    uint64_t recordAddr = candidateBase + (static_cast<uint64_t>(*ps + i) * kParameterDefinitionSize);
                    if (recordAddr < candidateBase || recordAddr + kParameterDefinitionSize > candidateEnd) { ok = false; break; }
                    auto nameIndex = mem_.ReadU32(recordAddr);
                    if (!nameIndex || *nameIndex >= 0x08000000u) { ok = false; break; }
                    
                    
                    
                    
                    
                    auto tok = mem_.ReadU32(recordAddr + 4);
                    if (!tok || (*tok >> 24) != 0x08) { ok = false; break; }
                    if (i == 0) firstTok = *tok;
                    else if (*tok != firstTok + i) { ok = false; break; }
                    std::string s = mem_.ReadCString(stringTableBase_ + *nameIndex, 64);
                    if (!looksLikeIdentifier(s)) { ok = false; break; }
                    names.push_back(std::move(s));
                }
                if (!ok || names.size() < 2) continue; 
                std::unordered_set<std::string> distinct(names.begin(), names.end());
                if (distinct.size() != names.size()) continue; 

                
                
                
                seenParamStarts.insert(*ps);
                for (auto& n : names) allNames.insert(std::move(n));
                totalParams += names.size();
                ++agree;
                agreeingMethodInfoAddrs.push_back(mp->methodInfoAddress);
                agreeingHandles.push_back(handle);
                agreeingParamStarts.push_back(*ps);
            }
            
            
            
            
            
            
            
            if (agree > 0) ++dbgNamesOk;
            
            
            
            
            
            const bool trustedBase = headerOff == 0xFFFFFFFEu ||               
                                     (typeSurvivors == 1 && baseCands.size() > 1); 
            if (!trustedBase && agree >= 2 && seenParamStarts.size() < 2) agree = 0;
            if (!trustedBase && agree >= 2 && allNames.size() * 2 < totalParams) agree = 0;
            
            if (!trustedBase && agree >= 2) {
                std::vector<size_t> order(agree);
                for (size_t k = 0; k < agree; ++k) order[k] = k;
                std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                    if (agreeingHandles[a] != agreeingHandles[b])
                        return agreeingHandles[a] < agreeingHandles[b];
                    return agreeingMethodInfoAddrs[a] < agreeingMethodInfoAddrs[b];
                });
                bool monotonic = true;
                for (size_t k = 1; k < order.size(); ++k) {
                    if (agreeingParamStarts[order[k]] < agreeingParamStarts[order[k - 1]]) { monotonic = false; break; }
                }
                if (!monotonic) agree = 0;
            }
            if (agree > 0) {
                agreeingCands.insert(candidateBase);
                int candQualityScore = 0;
                for (const auto& nm : allNames) {
                    if (nm.empty()) continue;
                    if (nm[0] == '_') {
                        candQualityScore -= 50;
                    } else if (nm.find("panini") != std::string::npos ||
                               nm.find("Panini") != std::string::npos ||
                               nm.find("Flare") != std::string::npos) {
                        candQualityScore -= 50;
                    } else if (nm[0] >= 'a' && nm[0] <= 'z') {
                        candQualityScore += 15;
                    } else if (nm[0] >= 'A' && nm[0] <= 'Z') {
                        candQualityScore += 5;
                    }
                }
                char cBuf[160];
                snprintf(cBuf, sizeof(cBuf), " [c#%zu base=..%06" PRIx64 " ag=%zu q=%d '%s']",
                         ci, candidateBase & 0xFFFFFF, agree, candQualityScore,
                         allNames.empty() ? "" : allNames.begin()->c_str());
                candDbg += cBuf;

                bool better = false;
                if (candTypeScore > bestTypeScore) {
                    better = true;
                } else if (candTypeScore == bestTypeScore) {
                    if (candQualityScore > 0 && bestQualityScore <= 0) {
                        better = true;
                    } else if (candQualityScore <= 0 && bestQualityScore > 0) {
                        better = false;
                    } else if (agree > best.agree) {
                        better = true;
                    } else if (agree == best.agree && candQualityScore > bestQualityScore) {
                        better = true;
                    }
                }

                if (better) {
                    bestTypeScore = candTypeScore;
                    bestQualityScore = candQualityScore;
                    best = {handleOff, psOff, agree};
                    bestCandidateBase = candidateBase;
                    bestCandidateEnd = candidateEnd;
                    bestHeaderOffset = headerOff;
                }
            }
        }
    }
    
    
    
    
    
    
    
    
    
    
    
    
    
    } 

    
    
    
    
    
    
    
    
    const bool soleHeaderCandidate = best.agree == 1 && (bestHeaderOffset == 0xFFFFFFFEu || typeSurvivors == 1) && agreeingCands.size() == 1;
    const size_t kMinAgreeingAnchors = soleHeaderCandidate ? 1 : 2;
    if (best.agree < kMinAgreeingAnchors) {
        parameterTableDiag_ = "parameter table: tried " + std::to_string(headerCandCount) +
            " header-derived + " + std::to_string(baseCands.size() - headerCandCount) +
            " memory-scanned base candidate(s), " + std::to_string(classMethodGroups_.size()) +
            " class(es) for adjacency [" + adjDiag + "] (last header: " +
            (lastHeaderDiag.empty() ? std::string("none valid") : lastHeaderDiag) +
            ") — best (methodHandle, parameterStart) pair produced DISTINCT readable parameter "
            "names (both within each method AND varying across different methods) for only " +
            std::to_string(best.agree) + "/" + std::to_string(anchors.size()) + " multi-param anchor "
            "method(s), need " + std::to_string(kMinAgreeingAnchors) + " — try again once more "
            "multi-parameter methods have been dumped | typeScore skipped " +
            std::to_string(candsSkippedByTypeScore) + "/" + std::to_string(baseCands.size()) +
            " candidates, typePtrToIndex_ has " + std::to_string(typePtrToIndex_.size()) + " entries" +
            " | names-ok (cand,psOff) " + std::to_string(dbgNamesOk) + ", type-killed " +
            std::to_string(dbgTypeKilled) + (dbgTypeSample.empty() ? "" : " [" + dbgTypeSample + "]");
        {
            const auto* mp = anchors.front();
            uint32_t psOff = goodPs.empty() ? 0x10 : *goodPs.begin();
            auto handleRaw = ReadPtr(mp->methodInfoAddress + methodHandleOffGuess_);
            if (handleRaw && FixValue(*handleRaw) >= 0x10000) {
                uint64_t handle = FixValue(*handleRaw);
                uint32_t hDwords[8] = {0};
                mem_.Read(handle, hDwords, sizeof(hDwords));
                char b[256];
                snprintf(b, sizeof(b), " | anchor '%s' pc=%u h=0x%" PRIx64 " [0x0C=%u 0x10=%u 0x14=%u]",
                         mp->methodName.c_str(), mp->paramCount, handle,
                         hDwords[3], hDwords[4], hDwords[5]);
                parameterTableDiag_ += b;

                
                int hitCand = -1;
                uint32_t hitTok = 0, hitPsOff = 0;
                std::string hitName, hitFailReason;
                for (uint32_t testPsOff : { (uint32_t)0x10, (uint32_t)0x0C }) {
                    uint32_t testPs = (testPsOff == 0x10) ? hDwords[4] : hDwords[3];
                    if (testPs == 0 || testPs > 2000000) continue;
                    for (size_t ci = 0; ci < baseCands.size(); ++ci) {
                        uint64_t rec = baseCands[ci].base + (static_cast<uint64_t>(testPs) * kParameterDefinitionSize);
                        uint32_t ni = 0, t = 0;
                        mem_.Read(rec, &ni, 4);
                        mem_.Read(rec + 4, &t, 4);
                        if ((t >> 24) == 0x08) {
                            hitCand = static_cast<int>(ci);
                            hitTok = t;
                            hitPsOff = testPsOff;
                            hitName = mem_.ReadCString(stringTableBase_ + ni, 32);
                            if (rec + mp->paramCount * 12 > baseCands[ci].end) hitFailReason = "rec_exceeds_end";
                            else if (!looksLikeIdentifier(hitName)) hitFailReason = "name_not_ident:" + hitName;
                            else {
                                uint32_t t2 = 0, ni2 = 0;
                                mem_.Read(rec + 12, &ni2, 4);
                                mem_.Read(rec + 16, &t2, 4);
                                if ((t2 >> 24) != 0x08) {
                                    char x[16]; snprintf(x, sizeof(x), "%X", t2);
                                    hitFailReason = std::string("p1_not_param_tok:") + x;
                                } else if (t2 != t + 1) {
                                    char x1[16], x2[16]; snprintf(x1, sizeof(x1), "%X", t); snprintf(x2, sizeof(x2), "%X", t2);
                                    hitFailReason = std::string("p1_tok_not_consec(t0=") + x1 + ",t1=" + x2 + ")";
                                } else {
                                    std::string s2 = mem_.ReadCString(stringTableBase_ + ni2, 32);
                                    if (s2 == hitName) hitFailReason = "dup_name:" + s2;
                                    else if (!looksLikeIdentifier(s2)) hitFailReason = "p1_not_ident:" + s2;
                                    else hitFailReason = "p0=" + hitName + ",p1=" + s2;
                                }
                            }
                            break;
                        }
                    }
                    if (hitCand >= 0) break;
                }

                if (hitCand >= 0) {
                    char hb[256];
                    snprintf(hb, sizeof(hb), " | HIT: cand#%d psOff=0x%X tok=0x%08X name='%s' [%s]",
                             hitCand, hitPsOff, hitTok, hitName.c_str(), hitFailReason.c_str());
                    parameterTableDiag_ += hb;
                } else {
                    uint32_t ps10 = hDwords[4];
                    uint64_t rec0 = baseCands.empty() ? 0 : (baseCands[0].base + (static_cast<uint64_t>(ps10) * 12));
                    uint32_t rDwords[3] = {0};
                    if (rec0) mem_.Read(rec0, rDwords, sizeof(rDwords));
                    std::string s0 = (rec0 && rDwords[0] < 0x08000000) ? mem_.ReadCString(stringTableBase_ + rDwords[0], 24) : "";
                    char sb[256];
                    snprintf(sb, sizeof(sb), " | c0_base=0x%" PRIx64 " rec=0x%" PRIx64 " [n=%X,tok=%X,t=%X] s='%s' (end-rec=%" PRId64 ")",
                             baseCands.empty() ? 0 : baseCands[0].base, rec0, rDwords[0], rDwords[1], rDwords[2],
                             s0.c_str(), baseCands.empty() ? 0 : (int64_t)(baseCands[0].end - rec0));
                    parameterTableDiag_ += sb;
                }
            }
        }
        return false;
    }

    parameterTableBase_ = bestCandidateBase;
    parameterTableExact_ = (bestHeaderOffset == 0xFFFFFFFEu);
    parameterTableEnd_ = bestCandidateEnd;
    methodHandleOffsetInMethodInfo_ = best.handleOff;
    parameterStartOffsetInMethodHandle_ = best.psOff;
    char d[256];
    snprintf(d, sizeof(d),
             "parameter table base = 0x%" PRIx64 " (header field +0x%X, verified — methodHandle@+0x%X, "
             "parameterStart@+0x%X, %zu/%zu anchor method%s produced readable names, quality=%d)",
             bestCandidateBase, bestHeaderOffset, best.handleOff, best.psOff, best.agree, anchors.size(),
             best.agree == 1 ? "" : "s", bestQualityScore);
    parameterTableDiag_ = std::string(d) + candDbg;
    (void)cls;
    return true;
}

std::vector<std::string> Il2CppContext::GetParameterNamesFromMetadata(uint64_t methodInfoAddr, uint16_t paramCount) {
    std::vector<std::string> names;
    if (parameterTableBase_ == 0 || paramCount == 0 || paramCount > 64) return names;

    auto handleRaw = ReadPtr(methodInfoAddr + methodHandleOffsetInMethodInfo_);
    if (!handleRaw || FixValue(*handleRaw) < 0x10000) return names;
    uint64_t handle = FixValue(*handleRaw);

    
    std::optional<uint32_t> paramStartRaw;
    {
        uint32_t v = 0;
        if (mem_.Read(handle + parameterStartOffsetInMethodHandle_, &v, psWidth_)) paramStartRaw = v;
        if (paramStartRaw && ((psWidth_ == 1 && v == 0xFF) || (psWidth_ == 2 && v == 0xFFFF))) paramStartRaw = 0xFFFFFFFFu;
    }
    if (!paramStartRaw || *paramStartRaw == 0xFFFFFFFFu) return names;
    if (paramStride_ == 12) {
        uint8_t defBytes[0x40];
        if (mem_.Read(handle, defBytes, sizeof(defBytes))) LearnTypeIndex(methodInfoAddr, defBytes);
    }
    uint64_t paramsBase = 0;
    if (auto pRaw = ReadPtr(methodInfoAddr + MethodParamsOffset())) paramsBase = FixValue(*pRaw);

    names.reserve(paramCount);
    for (uint16_t i = 0; i < paramCount; ++i) {
        uint64_t recordAddr = parameterTableBase_ +
            (static_cast<uint64_t>(*paramStartRaw + i) * paramStride_);
        if (recordAddr < parameterTableBase_ || recordAddr + paramStride_ > parameterTableEnd_) return {}; 
        auto nameIndex = mem_.ReadU32(recordAddr);
        if (!nameIndex) return {};
        auto tok = mem_.ReadU32(recordAddr + 4); 
        if (!tok || (*tok >> 24) != 0x08) return {};
        std::string n = mem_.ReadCString(stringTableBase_ + *nameIndex, 64);
        if (n.empty()) return {}; 
                                   
                                   
        names.push_back(std::move(n));
    }
    
    std::unordered_set<std::string> distinct(names.begin(), names.end());
    if (distinct.size() != names.size()) return {};
    return names;
}

void Il2CppContext::LearnTypeIndex(uint64_t methodInfoAddr, const uint8_t* defBytes) {
    uint32_t retIdx; memcpy(&retIdx, defBytes + 8, 4); 
    if (retIdx >= 0x00FFFFFFu) return;
    auto rp = ReadPtr(methodInfoAddr + offsets_.MethodsApiReturnType);
    if (!rp || FixValue(*rp) < 0x10000) return;
    typePtrToIndex_.emplace(FixValue(*rp), retIdx);
}

bool Il2CppContext::CalibrateClassTable(const std::vector<ClassAnchor>& anchors) {
    if (classTableBase_ != 0) return true; 

    std::vector<ClassAnchor> usable;
    for (const auto& a : anchors) {
        if (a.classAddr >= 0x10000 && a.typeDefIndex >= 0 && !a.imageName.empty()) usable.push_back(a);
    }

    
    
    
    
    
    std::vector<std::vector<ClassAnchor>> groups;
    for (const auto& a : usable) {
        bool placed = false;
        for (auto& g : groups) {
            if (g.front().imageName == a.imageName) { g.push_back(a); placed = true; break; }
        }
        if (!placed) groups.push_back({a});
    }
    std::sort(groups.begin(), groups.end(),
              [](const auto& x, const auto& y) { return x.size() > y.size(); });

    if (groups.empty() || groups.front().size() < 2) {
        char d[256];
        std::string breakdown;
        for (const auto& g : groups) {
            if (!breakdown.empty()) breakdown += ", ";
            breakdown += g.front().imageName + "=" + std::to_string(g.size());
        }
        snprintf(d, sizeof(d),
                 "class table: need 2+ verified classes from the SAME assembly to calibrate "
                 "(have %zu total across %zu image%s: %s) — FIND one more class%s",
                 usable.size(), groups.size(), groups.size() == 1 ? "" : "s",
                 breakdown.empty() ? "none yet" : breakdown.c_str(),
                 groups.empty() ? "" : " from the same assembly as an existing one");
        classListDiag_ = d;
        return false;
    }

    const auto& best = groups.front();
    size_t ptrSize = is64Bit_ ? 8 : 4;
    uint64_t candidateBase = best[0].classAddr - static_cast<uint64_t>(best[0].typeDefIndex) * ptrSize;

    for (size_t i = 1; i < best.size(); ++i) {
        uint64_t slotAddr = candidateBase + static_cast<uint64_t>(best[i].typeDefIndex) * ptrSize;
        auto slotVal = ReadPtr(slotAddr);
        if (!slotVal || FixValue(*slotVal) != best[i].classAddr) {
            char d[320];
            snprintf(d, sizeof(d),
                     "class table: calibration failed even within one image (%s) — anchor #%zu "
                     "(addr=0x%" PRIx64 ", idx=%d) didn't round-trip (base=0x%" PRIx64 ")",
                     best[0].imageName.c_str(), i, best[i].classAddr, best[i].typeDefIndex, candidateBase);
            classListDiag_ = d;
            return false;
        }
    }

    classTableBase_ = candidateBase;
    char d[256];
    snprintf(d, sizeof(d), "class table base = 0x%" PRIx64 " (%zu anchors from '%s' agree; "
                           "list will cover that assembly's classes)",
             candidateBase, best.size(), best[0].imageName.c_str());
    classListDiag_ = d;
    return true;
}

std::vector<Il2CppContext::ClassListEntry> Il2CppContext::EnumerateAllClasses(size_t maxResults) {
    std::vector<ClassListEntry> results;
    if (classTableBase_ == 0 && !CalibrateClassTable(knownClassAnchors_)) {
        return results; 
    }

    size_t ptrSize = is64Bit_ ? 8 : 4;
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    constexpr size_t kMaxSlotsToScan = 12000;
    constexpr auto kTimeBudget = std::chrono::milliseconds(6000);
    auto deadline = std::chrono::steady_clock::now() + kTimeBudget;

    std::vector<uint8_t> buf(kMaxSlotsToScan * ptrSize);
    size_t gotBytes = mem_.ReadPartial(classTableBase_, buf.data(), buf.size());
    size_t gotSlots = gotBytes / ptrSize;
    if (gotSlots == 0) {
        classListDiag_ = "class table: bulk read at base returned 0 bytes";
        return results;
    }

    maps_.Refresh();
    
    
    
    auto isSafeToRead = [&](uint64_t addr) {
        const MemoryRegion* r = maps_.FindContaining(addr);
        return r != nullptr && r->readable;
    };

    Il2CppTypeResolver resolver(mem_, globalMetadataStart_, globalMetadataEnd_,
                                metadataVersion_, offsets_, is64Bit_, il2cppStart_,
                                stringTableBase_, &typeHandleNames_);
                                resolver.SetTypeKeyOffset(typeEnumKnown_ ? SIZE_MAX : typeKeyOff_);
                                if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) resolver.SetDataOffset(typeKeyOff_);
                                resolver.SetClassNameReader([this](uint64_t a) { return ClassNameAt(a); });
    size_t consecutiveEmpty = 0;
    size_t liveSlots = 0;
    size_t scanned = 0;
    size_t skippedUnmapped = 0;
    bool timedOut = false;
    for (size_t i = 0; i < gotSlots && results.size() < maxResults; ++i) {
        
        
        
        if ((i & 63) == 0 && std::chrono::steady_clock::now() >= deadline) {
            timedOut = true;
            break;
        }
        ++scanned;

        uint64_t raw = (ptrSize == 8)
            ? *reinterpret_cast<uint64_t*>(buf.data() + i * 8)
            : *reinterpret_cast<uint32_t*>(buf.data() + i * 4);
        uint64_t classAddr = FixValue(raw);
        if (classAddr < 0x10000) {
            
            
            
            
            
            if (++consecutiveEmpty > 2000 && liveSlots > 0) break;
            continue;
        }
        consecutiveEmpty = 0;

        
        
        
        if (!isSafeToRead(classAddr + offsets_.ClassApiNameOffset)) { ++skippedUnmapped; continue; }

        auto namePtrRaw = ReadPtr(classAddr + offsets_.ClassApiNameOffset);
        if (!namePtrRaw || FixValue(*namePtrRaw) < 0x10000) continue;
        uint64_t namePtr = FixValue(*namePtrRaw);
        if (!isSafeToRead(namePtr)) continue;
        std::string name = mem_.ReadCString(namePtr, 128);
        if (name.empty()) continue;

        ClassListEntry entry;
        entry.classAddress = classAddr;
        entry.typeDefIndex = static_cast<int32_t>(i);
        entry.className = name;
        auto nsPtrRaw = ReadPtr(classAddr + offsets_.ClassApiNameSpaceOffset);
        if (nsPtrRaw && FixValue(*nsPtrRaw) >= 0x10000 && isSafeToRead(FixValue(*nsPtrRaw))) {
            entry.classNameSpace = mem_.ReadCString(FixValue(*nsPtrRaw), 128);
        }
        results.push_back(std::move(entry));
        ++liveSlots;
    }

    char d[300];
    snprintf(d, sizeof(d), "class table: scanned %zu/%zu slots%s, %zu skipped as unmapped, "
                           "%zu live classes resolved (cap %zu)",
             scanned, gotSlots, timedOut ? " (stopped: time budget spent)" : "",
             skippedUnmapped, results.size(), maxResults);
    classListDiag_ = d;
    return results;
}










bool Il2CppContext::CalibrateMetadataFields() {
    GG_TIMED("CalibrateMetadataFields");
    if (metaFieldsState_ != 0) return metaFieldsState_ == 1;
    if (stringTableBase_ == 0 || classIndex_.empty()) {
        metaFieldsDiag_ = "metadata fields: string table / class index not ready";
        return false; 
    }
    
    if (metaFieldsAnchorsTriedAt_ != SIZE_MAX && classIndex_.size() <= metaFieldsAnchorsTriedAt_) return false;
    metaFieldsState_ = -1;

    struct Anchor {
        uint64_t td; uint16_t fc, mc; std::vector<std::string> live;
        uint32_t fs = 0xFFFFFFFFu;        
        std::vector<uint32_t> liveIdx;    
    };
    std::vector<Anchor> anchors;
    for (const auto& e : classIndex_) {
        if (anchors.size() >= 80) break;
        auto fc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountFields);
        auto mc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountMethods);
        auto td = ReadPtr(e.classAddress + offsets_.ClassApiTypeMetadataHandle);
        if (!fc || !mc || !td || *fc == 0 || *fc > 512 || FixValue(*td) < 0x10000) continue;
        Anchor a{FixValue(*td), *fc, *mc, {}};
        auto fl = ReadPtr(e.classAddress + offsets_.ClassApiFieldsLink);
        if (fl && FixValue(*fl) >= 0x10000) a.live = GetMemberNames(e.classAddress, false);
        if (!a.live.empty() && a.live.size() != a.fc) a.live.clear();
        if (!a.live.empty() && fl) {
            
            
            
            for (uint16_t i = 0; i < a.fc && i < 8; ++i) {
                auto np = ReadPtr(FixValue(*fl) + static_cast<uint64_t>(i) * offsets_.ClassApiFieldsStep + fieldNameOff_);
                const uint64_t nv = np ? FixValue(*np) : 0;
                if (!np || nv < stringTableBase_ || nv - stringTableBase_ >= 0x08000000ull) { a.liveIdx.clear(); break; }
                a.liveIdx.push_back(static_cast<uint32_t>(nv - stringTableBase_));
            }
        }
        anchors.push_back(std::move(a));
    }
    if (anchors.size() < 5) {
        metaFieldsDiag_ = "metadata fields: fewer than 5 classes with fields to calibrate on";
        
        
        
        
        metaFieldsState_ = 0;
        metaFieldsAnchorsTriedAt_ = classIndex_.size();
        return false;
    }

    
    
    
    
    uint32_t bestOff = 0; size_t bestOk = 0;
    for (uint32_t off = 0x28; off <= 0x70; off += 2) {
        size_t ok = 0;
        for (const auto& a : anchors) {
            uint16_t v[3];
            if (mem_.Read(a.td + off - 4, v, sizeof(v)) && v[2] == a.fc && v[0] == a.mc) ++ok;
        }
        if (ok > bestOk) { bestOk = ok; bestOff = off; }
    }
    if (bestOk * 10 < anchors.size() * 9) {
        char d[160];
        snprintf(d, sizeof(d), "metadata fields: typeDefinition field_count not found (best +0x%X %zu/%zu)",
                 bestOff, bestOk, anchors.size());
        metaFieldsDiag_ = d;
        return false;
    }
    tdFieldCountOff_ = bestOff;
    tdFieldStartOff_ = bestOff - 0x24;
    for (auto& a : anchors) {
        auto f = mem_.ReadU32(a.td + tdFieldStartOff_);
        a.fs = f ? *f : 0xFFFFFFFFu;
    }

    auto isIdent = [](const std::string& s) {
        if (s.empty() || s.size() > 128) return false;
        for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false;
        return true;
    };
    
    
    auto verify = [&](uint64_t base, uint64_t end, uint32_t stride) -> size_t {
        size_t ok = 0, bad = 0;
        for (const auto& a : anchors) {
            if (a.fs == 0xFFFFFFFFu) continue;
            
            
            if (bad * 10 > anchors.size()) return ok;
            const uint32_t* fs = &a.fs;
            bool good = true;
            uint32_t tok0 = 0;
            for (uint16_t i = 0; i < a.fc && good; ++i) {
                const uint64_t row = base + (static_cast<uint64_t>(*fs) + i) * stride;
                if (row < base || row + stride > end) { good = false; break; }
                auto ni = mem_.ReadU32(row), tok = mem_.ReadU32(row + stride - 4);
                if (!ni || !tok || (*tok >> 24) != 0x04) { good = false; break; }
                if (i == 0) tok0 = *tok; else if (*tok != tok0 + i) { good = false; break; }
                std::string n = mem_.ReadCString(stringTableBase_ + *ni, 128);
                if (!isIdent(n) || (!a.live.empty() && n != a.live[i])) good = false;
            }
            if (good) ++ok; else ++bad;
        }
        return ok;
    };

    const uint64_t hdr = globalMetadataStart_;
    auto magic = hdr ? mem_.ReadU32(hdr) : std::nullopt;
    auto ver = hdr ? mem_.ReadU32(hdr + 4) : std::nullopt;
    std::string how;
    if (magic && *magic == 0xFAB11BAF && ver && *ver >= 38) {
        
        uint32_t s[3];
        if (mem_.Read(hdr + 8 + 12 * 11, s, sizeof(s)) && s[2] && s[1] / s[2] >= 9 && s[1] / s[2] <= 12) {
            fieldStride_ = s[1] / s[2];
            metaFieldTableBase_ = hdr + s[0];
            metaFieldTableEnd_ = metaFieldTableBase_ + s[1];
            how = "Unity 6 header";
        }
    } else if (magic && *magic == 0xFAB11BAF) {
        
        auto off = mem_.ReadU32(hdr + 0x60), size = mem_.ReadU32(hdr + 0x64);
        if (off && size && *off && *size) {
            fieldStride_ = 12;
            metaFieldTableBase_ = hdr + *off;
            metaFieldTableEnd_ = metaFieldTableBase_ + *size;
            how = "header";
        }
    }
    const size_t need = std::min<size_t>(anchors.size(), 5) * 9 / 10 + 1;
    if (metaFieldTableBase_ && verify(metaFieldTableBase_, metaFieldTableEnd_, fieldStride_) * 10 < anchors.size() * 9) {
        metaFieldTableBase_ = 0; 
    }
    if (!metaFieldTableBase_) {
        GgTimer ggSweep(this, "MetaFields.regionSweep");
        
        
        
        
        
        
        
        
        fieldStride_ = 12;
        LocateDecryptedMetadata(); 
        maps_.Refresh();

        std::vector<std::pair<uint32_t, uint16_t>> quick;
        for (const auto& a : anchors) {
            if (a.fs != 0xFFFFFFFFu && a.fc >= 2) quick.push_back({a.fs, a.fc});
            if (quick.size() >= 4) break;
        }
        
        
        
        struct LiveKey { uint32_t fs; std::vector<uint32_t> idx; };
        std::vector<LiveKey> liveKeys;
        for (const auto& a : anchors) {
            if (a.fs != 0xFFFFFFFFu && a.liveIdx.size() >= 2) liveKeys.push_back({a.fs, a.liveIdx});
            if (liveKeys.size() >= 6) break;
        }

        std::vector<const MemoryRegion*> order;
        std::unordered_set<uint64_t> queued;
        auto enqueue = [&](const MemoryRegion* r) {
            if (r && r->readable && !r->executable && queued.insert(r->start).second) order.push_back(r);
        };
        if (stringTableBase_) enqueue(maps_.FindContaining(stringTableBase_));
        for (const auto& o : decOwners_) enqueue(maps_.FindContaining(o.first));
        for (const auto& r : maps_.Regions()) enqueue(&r);

        std::vector<uint8_t> buf;
        size_t verifyCalls = 0, regionsRead = 0;
        for (size_t oi = 0; oi < order.size() && !metaFieldTableBase_; ++oi) {
            const MemoryRegion* r = order[oi];
            const uint64_t size = r->end - r->start;
            if (size < 4096 || size > 256ull * 1024 * 1024) continue;
            buf.resize(static_cast<size_t>(size));
            if (mem_.ReadPartial(r->start, buf.data(), buf.size()) != buf.size()) continue;
            ++regionsRead;

            bool hasRuns = false;
            for (size_t i = 0; i + 32 <= buf.size(); i += 4) {
                uint32_t t0, t1;
                memcpy(&t0, &buf[i + 8], 4);
                if (t0 != 0x04000001u) continue;
                memcpy(&t1, &buf[i + 20], 4);
                if (t1 != 0x04000002u) continue;
                hasRuns = true;
                break;
            }
            if (!hasRuns) continue;

            for (uint64_t b = 0; b + 12 <= size; b += 4) {
                bool q = true;
                for (const auto& lk : liveKeys) {
                    const uint64_t o = b + static_cast<uint64_t>(lk.fs) * 12;
                    if (o + lk.idx.size() * 12 > size) { q = false; break; }
                    for (size_t j = 0; j < lk.idx.size(); ++j) {
                        uint32_t nameIdx;
                        memcpy(&nameIdx, &buf[o + j * 12], 4);
                        if (nameIdx != lk.idx[j]) { q = false; break; }
                    }
                    if (!q) break;
                }
                if (!q) continue;
                for (const auto& [fs, fc] : quick) {
                    const uint64_t o = b + static_cast<uint64_t>(fs) * 12;
                    if (o + static_cast<uint64_t>(fc) * 12 > size) { q = false; break; }
                    uint32_t t0, t1;
                    memcpy(&t0, &buf[o + 8], 4);
                    memcpy(&t1, &buf[o + 20], 4);
                    if ((t0 >> 24) != 0x04 || t1 != t0 + 1) { q = false; break; }
                }
                if (!q) continue;
                ++verifyCalls;
                if (verify(r->start + b, r->end, 12) * 10 >= anchors.size() * 9) {
                    metaFieldTableBase_ = r->start + b;
                    metaFieldTableEnd_ = r->end;
                    how = "solved; " + std::to_string(liveKeys.size()) + " live key(s), " +
                          std::to_string(verifyCalls) + " verify call(s), " + std::to_string(regionsRead) + " region(s) read";
                    break;
                }
            }
        }
    }
    (void)need;
    if (!metaFieldTableBase_) {
        metaFieldsDiag_ = "metadata fields: field table not found";
        return false;
    }
    metaFieldsState_ = 1;
    char d[200];
    snprintf(d, sizeof(d), "metadata fields: table 0x%" PRIx64 " (%s, stride %u), typeDef fieldStart@+0x%X count@+0x%X, %zu anchors",
             metaFieldTableBase_, how.c_str(), fieldStride_, tdFieldStartOff_, tdFieldCountOff_, anchors.size());
    metaFieldsDiag_ = d;
    return true;
}




uint64_t Il2CppContext::FindTypesArray() {
    GG_TIMED("FindTypesArray");
    if (typesArray_) return typesArray_;
    
    
    const size_t key = classMethodGroups_.size() * 1000003u + typePtrToIndex_.size() * 131u +
                       (parameterTableBase_ ? 7u : 0u) + (metaFieldTableBase_ ? 3u : 0u);
    if (key == typesTriedKey_) return 0;
    typesTriedKey_ = key;
    
    
    
    
    if (typesScans_ >= 3) return 0;
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    std::vector<std::pair<uint32_t, uint64_t>> pairs;
    for (const auto& [ptr, idx] : typePtrToIndex_) pairs.push_back({idx, ptr});
    
    
    
    
    if (metaFieldTableBase_ && fieldStride_ >= 9) {
        const uint32_t tW = fieldStride_ - 8;
        size_t classesUsed = 0;
        for (const auto& e : classIndex_) {
            if (classesUsed >= 40 || pairs.size() >= 160) break;
            if (e.className.find('`') != std::string::npos) continue; 
            auto fl = ReadPtr(e.classAddress + offsets_.ClassApiFieldsLink);
            if (!fl || FixValue(*fl) < 0x10000) continue;
            auto fc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountFields);
            auto td = ReadPtr(e.classAddress + offsets_.ClassApiTypeMetadataHandle);
            if (!fc || *fc == 0 || *fc > 256 || !td || FixValue(*td) < 0x10000) continue;
            auto fs = mem_.ReadU32(FixValue(*td) + tdFieldStartOff_);
            if (!fs) continue;
            ++classesUsed;
            for (uint16_t i = 0; i < *fc; ++i) {
                const uint64_t row = metaFieldTableBase_ + (static_cast<uint64_t>(*fs) + i) * fieldStride_;
                if (row + fieldStride_ > metaFieldTableEnd_) break;
                uint32_t ti = 0;
                if (!mem_.Read(row + 4, &ti, tW)) break;
                auto tp = ReadPtr(FixValue(*fl) + static_cast<uint64_t>(i) * offsets_.ClassApiFieldsStep +
                                  offsets_.FieldApiType);
                if (tp && FixValue(*tp) >= 0x10000) pairs.push_back({ti, FixValue(*tp)});
            }
        }
    }
    
    if (parameterTableBase_ && paramStride_ >= 9) {
        const uint32_t tW = paramStride_ - 8;
        for (const auto& group : classMethodGroups_) {
            for (const auto& [mi, pc] : group) {
                if (pairs.size() >= 64) break;
                if (pc == 0) continue;
                auto h = ReadPtr(mi + methodHandleOffsetInMethodInfo_);
                auto pr = ReadPtr(mi + MethodParamsOffset());
                if (!h || !pr || FixValue(*h) < 0x10000 || FixValue(*pr) < 0x10000) continue;
                uint32_t ps = 0;
                if (!mem_.Read(FixValue(*h) + parameterStartOffsetInMethodHandle_, &ps, psWidth_)) continue;
                if ((psWidth_ == 2 && ps == 0xFFFF) || ps == 0xFFFFFFFFu) continue;
                for (uint16_t i = 0; i < pc; ++i) {
                    uint32_t ti = 0;
                    if (!mem_.Read(parameterTableBase_ + (static_cast<uint64_t>(ps) + i) * paramStride_ + 8, &ti, tW)) break;
                    auto tp = ReadPtr(FixValue(*pr) + i * ptrSz);
                    if (tp && FixValue(*tp) >= 0x10000) pairs.push_back({ti, FixValue(*tp)});
                }
            }
        }
    }
    std::sort(pairs.begin(), pairs.end());
    pairs.erase(std::unique(pairs.begin(), pairs.end()), pairs.end());
    if (pairs.size() < 3) {
        typesDiag_ = "types[]: only " + std::to_string(pairs.size()) + " known typeIndex pairs yet";
        return 0; 
    }
    
    if (typesArraySearched_ && (pairs.size() < typesPairsTried_ + 10 || typesScans_ >= 3)) return 0;
    typesArraySearched_ = true;
    typesPairsTried_ = pairs.size();
    ++typesScans_;
    
    
    const size_t needOk = std::max<size_t>(3, pairs.size() * 7 / 10);
    std::vector<std::pair<uint32_t, uint64_t>> probes;
    for (size_t i = 0; i < pairs.size() && probes.size() < 4; i += std::max<size_t>(1, pairs.size() / 4)) probes.push_back(pairs[i]);

    maps_.Refresh();
    
    std::vector<const MemoryRegion*> order;
    for (const auto& r : maps_.Regions())
        if (r.readable && !r.executable && (r.pathname.find("libil2cpp") != std::string::npos ||
                                            r.pathname.find("libunity") != std::string::npos)) order.push_back(&r);
    for (const auto& r : maps_.Regions())
        if (r.readable && !r.executable && r.pathname.find("libil2cpp") == std::string::npos &&
            r.pathname.find("libunity") == std::string::npos && r.end - r.start <= 512ull * 1024 * 1024) order.push_back(&r);
    constexpr size_t kChunk = 4 * 1024 * 1024;
    std::vector<uint8_t> buf(kChunk);
    for (const MemoryRegion* r : order) {
        for (uint64_t pos = r->start; pos < r->end; pos += kChunk) {
            const size_t len = static_cast<size_t>(std::min<uint64_t>(kChunk, r->end - pos));
            if (mem_.ReadPartial(pos, buf.data(), len) != len) continue;
            for (size_t i = 0; i + ptrSz <= len; i += ptrSz) {
                uint64_t v = 0;
                memcpy(&v, &buf[i], ptrSz);
                v = FixValue(v);
                for (const auto& probe : probes) {
                    if (v != probe.second) continue;
                    const uint64_t base = pos + i - static_cast<uint64_t>(probe.first) * ptrSz;
                    size_t ok = 0;
                    for (const auto& [idx, ptr] : pairs) {
                        auto p = ReadPtr(base + static_cast<uint64_t>(idx) * ptrSz);
                        if (p && FixValue(*p) == ptr) ++ok;
                    }
                    if (ok >= needOk) {
                        typesArray_ = base;
                        char d[128];
                        snprintf(d, sizeof(d), "types[] = 0x%" PRIx64 " (%zu/%zu pairs agree)", base, ok, pairs.size());
                        typesDiag_ = d;
                        return typesArray_;
                    }
                }
            }
        }
    }
    typesDiag_ = "types[]: not found (" + std::to_string(pairs.size()) + " pairs, " +
                 std::to_string(order.size()) + " regions scanned)";
    return 0;
}


std::vector<FieldInfo> Il2CppContext::GetClassFieldsFromTypeDef(const ClassInfo& cls) {
    GG_TIMED("GetClassFieldsFromTypeDef");
    std::vector<FieldInfo> fields;
    
    
    if (stringTableBase_ == 0) CalibrateStringTableBase(cls.classAddress);
    if (stringTableBase_ == 0) {
        for (const auto& e : classIndex_) {
            if (CalibrateStringTableBase(e.classAddress)) break;
            if (&e - &classIndex_[0] > 200) break;
        }
    }
    if (!CalibrateMetadataFields()) return fields;
    auto td = ReadPtr(cls.classAddress + offsets_.ClassApiTypeMetadataHandle);
    if (!td || FixValue(*td) < 0x10000) return fields;
    auto fs = mem_.ReadU32(FixValue(*td) + tdFieldStartOff_);
    auto fc = mem_.ReadU16(FixValue(*td) + tdFieldCountOff_);
    if (!fs || !fc || *fc == 0 || *fc > 1024) return fields;
    const uint64_t types = FindTypesArray();
    const size_t ptrSz = is64Bit_ ? 8 : 4;
    const uint32_t typeW = fieldStride_ - 8;

    
    
    
    
    uint64_t offsetsEntry = 0;
    if (cls.typeDefIndex >= 0) {
        if (const uint64_t table = FindFieldOffsetsTable()) {
            auto ep = ReadPtr(table + static_cast<uint64_t>(cls.typeDefIndex) * ptrSz);
            if (ep && FixValue(*ep) >= 0x10000) offsetsEntry = FixValue(*ep);
        }
    }
    const bool classIsValueType = cls.isEnum || cls.parentClassName == "ValueType" || cls.parentClassName == "Enum";

    Il2CppTypeResolver resolver(mem_, globalMetadataStart_, globalMetadataEnd_,
                                metadataVersion_, offsets_, is64Bit_, il2cppStart_,
                                stringTableBase_, &typeHandleNames_);
    resolver.SetTypeKeyOffset(typeEnumKnown_ ? SIZE_MAX : typeKeyOff_);
    if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) resolver.SetDataOffset(typeKeyOff_);
    resolver.SetClassNameReader([this](uint64_t a) { return ClassNameAt(a); });

    for (uint16_t i = 0; i < *fc; ++i) {
        const uint64_t row = metaFieldTableBase_ + (static_cast<uint64_t>(*fs) + i) * fieldStride_;
        if (row + fieldStride_ > metaFieldTableEnd_) break;
        auto ni = mem_.ReadU32(row);
        if (!ni) break;
        FieldInfo f;
        f.fieldName = mem_.ReadCString(stringTableBase_ + *ni, 128);
        f.offsetUnknown = true;
        f.type = "?";
        
        
        int32_t bakedOffset = -1;
        if (offsetsEntry) {
            if (auto ov = mem_.ReadU32(offsetsEntry + static_cast<uint64_t>(i) * 4)) bakedOffset = static_cast<int32_t>(*ov);
        }
        uint32_t ti = 0;
        if (types && mem_.Read(row + 4, &ti, typeW)) {
            auto tp = ReadPtr(types + static_cast<uint64_t>(ti) * ptrSz);
            if (tp && FixValue(*tp) >= 0x10000) {
                const uint64_t typeAddr = FixValue(*tp);
                f.type = resolver.ResolveType(typeAddr);
                uint16_t attrs = mem_.ReadU16(typeAddr + offsets_.TypeApiType - 2).value_or(0);
                if (fieldAttrShift_ >= 0)
                    attrs = static_cast<uint16_t>((mem_.ReadU32(typeAddr + fieldAttrWordOff_).value_or(0) >> fieldAttrShift_) & 0xFFFF);
                else if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX)
                    attrs = static_cast<uint16_t>((mem_.ReadU32(typeAddr).value_or(0) >> 5) & 0xFFFF);
                switch (attrs & 0x0007) {
                    case 2: f.access = "private protected"; break;
                    case 3: f.access = "internal"; break;
                    case 4: f.access = "protected"; break;
                    case 5: f.access = "protected internal"; break;
                    case 6: f.access = "public"; break;
                    default: f.access = "private"; break;
                }
                f.isConst = (attrs & 0x0040) != 0;
                f.isStatic = !f.isConst && (attrs & 0x0010) != 0;
                f.isReadonly = (attrs & 0x0020) != 0;
                
                
                
                if (!f.isConst && bakedOffset >= 0) {
                    int32_t off = bakedOffset;
                    if (classIsValueType && !f.isStatic && off > 0) off -= is64Bit_ ? 16 : 8;
                    if (off >= 0) {
                        f.offset = static_cast<uint32_t>(off);
                        f.offsetUnknown = false;
                    }
                }
            }
        }
        fields.push_back(std::move(f));
    }
    return fields;
}

std::vector<FieldInfo> Il2CppContext::GetClassFields(const ClassInfo& cls) {
    GG_TIMED("GetClassFields");
    std::vector<FieldInfo> fields;

    lastFieldsRawHexDiag_.clear();

    auto fieldCount = mem_.ReadU16(cls.classAddress + offsets_.ClassApiCountFields);
    auto fieldsLinkRaw = ReadPtr(cls.classAddress + offsets_.ClassApiFieldsLink);
    lastFieldCountDiag_ = fieldCount.value_or(0xFFFF);
    lastFieldsLinkDiag_ = fieldsLinkRaw.value_or(0);

    if (!fieldCount || *fieldCount == 0 || *fieldCount > 1024) return fields;

    
    
    
    
    
    
    
    if (!fieldsLinkRaw || FixValue(*fieldsLinkRaw) < 0x10000) {
        
        auto meta = GetClassFieldsFromTypeDef(cls);
        if (!meta.empty()) return meta;
        
        
        if (!metaFieldTableBase_) {
            auto raw = GetClassFieldsFromRawMetadata(cls);
            if (!raw.empty()) return raw;
        }
        
        
        
        
        
        
        
        
        
        
        std::ostringstream note;
        note << "[DIAG] field_count=" << *fieldCount
             << " but Il2CppClass::fields is null (class not initialized by the runtime yet"
                " — fields are populated lazily on first use; trigger the class in-game, then re-dump)";
        lastFieldsRawHexDiag_ = note.str();
        return fields;
    }

    uint64_t fieldsLink = FixValue(*fieldsLinkRaw);
    if (fieldsLink < 0x10000) return fields;

    Il2CppTypeResolver resolver(mem_, globalMetadataStart_, globalMetadataEnd_,
                                metadataVersion_, offsets_, is64Bit_, il2cppStart_,
                                stringTableBase_, &typeHandleNames_);
                                resolver.SetTypeKeyOffset(typeEnumKnown_ ? SIZE_MAX : typeKeyOff_);
                                if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) resolver.SetDataOffset(typeKeyOff_);
                                resolver.SetClassNameReader([this](uint64_t a) { return ClassNameAt(a); });

    for (uint16_t i = 0; i < *fieldCount; ++i) {
        uint64_t fieldAddr = fieldsLink + (static_cast<uint64_t>(i) * offsets_.ClassApiFieldsStep);

        
        
        
        FieldInfo fInfo;
        auto namePtrRaw = ReadPtr(fieldAddr + fieldNameOff_);
        if (namePtrRaw && *namePtrRaw >= 0x10000) {
            uint64_t fnAddr = FixValue(*namePtrRaw);
            fInfo.fieldName = mem_.ReadCString(fnAddr, 128);
        }

        auto offsetVal = mem_.ReadU32(fieldAddr + offsets_.FieldApiOffset);
        fInfo.offset = offsetVal.value_or(0);

        auto typePtrRaw = ReadPtr(fieldAddr + offsets_.FieldApiType);
        if (typePtrRaw && *typePtrRaw >= 0x10000) {
            uint64_t typeAddr = FixValue(*typePtrRaw);
            fInfo.type = resolver.ResolveType(typeAddr);

            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            
            auto attrsVal = mem_.ReadU16(typeAddr + offsets_.TypeApiType - 2);
            uint16_t attrs = attrsVal.value_or(0);
            if (fieldAttrShift_ >= 0) {
                attrs = static_cast<uint16_t>((mem_.ReadU32(typeAddr + fieldAttrWordOff_).value_or(0) >> fieldAttrShift_) & 0xFFFF);
            } else if (typeEnumKnown_ && typeKeyOff_ != SIZE_MAX) {
                
                
                
                auto w = mem_.ReadU32(typeAddr);
                attrs = static_cast<uint16_t>((w.value_or(0) >> 5) & 0xFFFF);
            }

            
            
            
            uint16_t accessVal = attrs & 0x0007;
            switch (accessVal) {
                case 1: fInfo.access = "private"; break;
                case 2: fInfo.access = "private protected"; break;
                case 3: fInfo.access = "internal"; break;
                case 4: fInfo.access = "protected"; break;
                case 5: fInfo.access = "protected internal"; break;
                case 6: fInfo.access = "public"; break;
                default: fInfo.access = "private"; break;
            }

            
            
            
            
            fInfo.isConst = (attrs & 0x0040) != 0;
            fInfo.isStatic = (!fInfo.isConst) && ((attrs & 0x0010) != 0);
            fInfo.isReadonly = (attrs & 0x0020) != 0;
        } else {
            fInfo.type = "object";
            fInfo.access = "private";
            fInfo.isStatic = (fInfo.offset == 0);
        }

        fields.push_back(std::move(fInfo));
    }
    return fields;
}


static std::string DumperMethodModifiers(uint16_t flags) {
    std::string str;
    switch (flags & 0x0007) {                  
        case 1: str += "private "; break;      
        case 6: str += "public "; break;       
        case 4: str += "protected "; break;    
        case 3: case 2: str += "internal "; break; 
        case 5: str += "protected internal "; break; 
    }
    const bool reuseSlot = (flags & 0x0100) == 0; 
    if (flags & 0x0010) str += "static ";
    if (flags & 0x0400) {                      
        str += "abstract ";
        if (reuseSlot) str += "override ";
    } else if (flags & 0x0020) {               
        if (reuseSlot) str += "sealed override ";
    } else if (flags & 0x0040) {               
        str += reuseSlot ? "override " : "virtual ";
    }
    if (flags & 0x2000) str += "extern ";      
    return str;
}











std::string Il2CppContext::MetadataLayoutDiag() {
    std::map<uint64_t, std::pair<uint16_t, uint16_t>> byHandle; 
    for (const auto& e : classIndex_) {
        auto th = ReadPtr(e.classAddress + offsets_.ClassApiTypeMetadataHandle);
        if (!th || FixValue(*th) < 0x10000) continue;
        auto fc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountFields);
        auto mc = mem_.ReadU16(e.classAddress + offsets_.ClassApiCountMethods);
        if (!fc || !mc) continue;
        byHandle.emplace(FixValue(*th), std::make_pair(*fc, *mc));
        if (byHandle.size() >= 8000) break;
    }
    if (byHandle.size() < 50) return "typedef layout: too few records (" + std::to_string(byHandle.size()) + ")";
    std::map<uint64_t, size_t> diffs;
    uint64_t prev = 0;
    for (const auto& kv : byHandle) {
        if (prev && kv.first - prev <= 256) ++diffs[kv.first - prev];
        prev = kv.first;
    }
    uint64_t rec = 0; size_t rc = 0;
    for (const auto& kv : diffs) if (kv.second > rc) { rc = kv.second; rec = kv.first; }
    if (rec < 16) return "typedef layout: no record size";
    struct Pair { std::vector<uint8_t> a, b; uint16_t fc, mc; };
    std::vector<Pair> pairs;
    for (auto it = byHandle.begin(); it != byHandle.end(); ++it) {
        auto nx = std::next(it);
        if (nx == byHandle.end()) break;
        if (nx->first - it->first != rec) continue;
        Pair p;
        p.a.assign(rec + 4, 0); p.b.assign(rec + 4, 0);
        if (mem_.ReadPartial(it->first, p.a.data(), p.a.size()) != p.a.size()) continue;
        if (mem_.ReadPartial(nx->first, p.b.data(), p.b.size()) != p.b.size()) continue;
        p.fc = it->second.first; p.mc = it->second.second;
        pairs.push_back(std::move(p));
        if (pairs.size() >= 4000) break;
    }
    if (pairs.size() < 30) return "typedef layout: record " + std::to_string(rec) + " bytes, only " + std::to_string(pairs.size()) + " consecutive pairs";
    auto u32 = [](const std::vector<uint8_t>& v, size_t o) { uint32_t x; memcpy(&x, &v[o], 4); return x; };
    auto u16 = [](const std::vector<uint8_t>& v, size_t o) { uint16_t x; memcpy(&x, &v[o], 2); return x; };
    
    
    std::vector<std::vector<size_t>> votes(6, std::vector<size_t>(rec + 1, 0));
    size_t eligF = 0, eligM = 0;
    for (const auto& p : pairs) {
        if (p.fc > 0) {
            ++eligF;
            for (size_t o = 0; o + 4 <= rec; ++o) if (u32(p.b, o) - u32(p.a, o) == p.fc) ++votes[0][o];
            for (size_t o = 0; o + 2 <= rec; ++o) {
                if (static_cast<uint16_t>(u16(p.b, o) - u16(p.a, o)) == p.fc) ++votes[2][o];
                if (u16(p.a, o) == p.fc) ++votes[4][o];
            }
        }
        if (p.mc > 0) {
            ++eligM;
            for (size_t o = 0; o + 4 <= rec; ++o) if (u32(p.b, o) - u32(p.a, o) == p.mc) ++votes[1][o];
            for (size_t o = 0; o + 2 <= rec; ++o) {
                if (static_cast<uint16_t>(u16(p.b, o) - u16(p.a, o)) == p.mc) ++votes[3][o];
                if (u16(p.a, o) == p.mc) ++votes[5][o];
            }
        }
    }
    static const char* names[] = {"fieldStart(u32)", "methodStart(u32)", "fieldStart(u16)", "methodStart(u16)", "field_count(u16)", "method_count(u16)"};
    std::string out = "typedef layout: record " + std::to_string(rec) + " bytes, " + std::to_string(pairs.size()) + " consecutive pairs;";
    for (int k = 0; k < 6; ++k) {
        const size_t elig = (k == 0 || k == 2 || k == 4) ? eligF : eligM;
        std::vector<std::pair<size_t, size_t>> top;
        for (size_t o = 0; o <= rec; ++o) if (votes[k][o]) top.push_back({votes[k][o], o});
        std::sort(top.begin(), top.end(), [](const auto& x, const auto& y) { return x.first > y.first; });
        out += std::string(" ") + names[k] + ":";
        for (size_t i = 0; i < top.size() && i < 2; ++i) {
            char b[48];
            snprintf(b, sizeof(b), " 0x%zx=%zu%%", top[i].second, elig ? top[i].first * 100 / elig : 0);
            out += b;
        }
        if (top.empty()) out += " -";
        out += ";";
    }
    {
        auto top1 = [&](int k, size_t& off, size_t elig) {
            size_t bo = 0, bv = 0;
            for (size_t o = 0; o <= rec; ++o) if (votes[k][o] > bv) { bv = votes[k][o]; bo = o; }
            off = bo;
            return elig ? bv * 100 / elig : 0;
        };
        size_t fsO, msO, fcO, mcO;
        const size_t fsP = top1(0, fsO, eligF), msP = top1(1, msO, eligM), fcP = top1(4, fcO, eligF), mcP = top1(5, mcO, eligM);
        
        if (fcP >= 90 && mcP >= 90 && fsP >= 40) {
            rawRecSize_ = static_cast<uint32_t>(rec); rawFsOff_ = static_cast<uint32_t>(fsO); rawFcOff_ = static_cast<uint32_t>(fcO);
            rawMsOff_ = static_cast<uint32_t>(msO); rawMcOff_ = static_cast<uint32_t>(mcO);
            rawLayoutOk_ = true; (void)msP;
        }
    }
    return out;
}



std::string Il2CppContext::EmptyClassDiag(const ClassInfo& cls) {
    char b[320];
    auto mc = mem_.ReadU16(cls.classAddress + offsets_.ClassApiCountMethods);
    auto fc = mem_.ReadU16(cls.classAddress + offsets_.ClassApiCountFields);
    auto mp = ReadPtr(cls.classAddress + offsets_.ClassApiMethodsLink);
    auto fp = ReadPtr(cls.classAddress + offsets_.ClassApiFieldsLink);
    auto th = ReadPtr(cls.classAddress + offsets_.ClassApiTypeMetadataHandle);
    uint32_t tdw[6] = {0};
    if (th && FixValue(*th) >= 0x10000) mem_.Read(FixValue(*th), tdw, sizeof(tdw));
    
    
    const bool hasTd = th && FixValue(*th) >= 0x10000;
    const char kind = !hasTd ? 'P' : ((mc && *mc > 0) || (fc && *fc > 0)) ? 'L' : 'Z';
    snprintf(b, sizeof(b), "%c %s: method_count=%d methods@=%llx field_count=%d fields@=%llx typedef=%llx [%x %x %x %x %x %x]",
             kind, cls.className.c_str(), mc ? int(*mc) : -1, (unsigned long long)(mp ? FixValue(*mp) : 0), fc ? int(*fc) : -1,
             (unsigned long long)(fp ? FixValue(*fp) : 0), (unsigned long long)(th ? FixValue(*th) : 0),
             tdw[0], tdw[1], tdw[2], tdw[3], tdw[4], tdw[5]);
    return b;
}

std::string Il2CppContext::DumpClassAsCSharp(const ClassInfo& cls, bool noTruncate) {
    GG_TIMED("DumpClassAsCSharp");
    std::ostringstream out;
    auto truncated = [&]() {
        if (noTruncate || out.tellp() <= 49152) return false;
        out << "\t// ... [Truncated to prevent UI OOM crash]\n}\n";
        return true;
    };

    out << "\n// Namespace: " << cls.classNameSpace << "\n";
    out << "public " << (cls.isEnum ? "enum " : "class ") << cls.className;
    if (!cls.isEnum && !cls.parentClassName.empty() && cls.parentClassName != "object" &&
        cls.parentClassName != "ValueType") {
        out << " : " << cls.parentClassName;
    }
    if (cls.typeDefIndex >= 0) out << " // TypeDefIndex: " << cls.typeDefIndex;
    out << "\n{";

    auto fields = GetClassFields(cls);
    auto methods = GetClassMethods(cls);

    if (!fields.empty()) {
        out << "\n\t// Fields\n";
        for (const auto& f : fields) {
            if (truncated()) return out.str();
            if (f.isFromMetadataFallback) {
                
                out << "\t" << f.fieldName << ";\n";
                continue;
            }
            out << "\t" << (f.access == "private protected" ? "internal" : f.access) << " ";
            if (f.isConst) {
                out << "const ";
            } else {
                if (f.isStatic) out << "static ";
                if (f.isReadonly) out << "readonly ";
            }
            out << f.type << " " << f.fieldName;
            if (f.isConst || f.offsetUnknown) out << ";\n";
            else out << "; // 0x" << std::hex << std::uppercase << f.offset << std::dec << "\n";
        }
    }

    
    
    std::vector<std::string> properties;
    std::unordered_set<std::string> seenProps;
    for (const auto& m : methods) {
        const bool isGet = m.methodName.rfind("get_", 0) == 0 && m.methodName.size() > 4 && m.parameters.empty();
        const bool isSet = m.methodName.rfind("set_", 0) == 0 && m.methodName.size() > 4 && m.parameters.size() == 1;
        if (!isGet && !isSet) continue;
        std::string propName = m.methodName.substr(4);
        if (!seenProps.insert(propName).second) continue;
        const MethodInfo* getter = isGet ? &m : nullptr;
        const MethodInfo* setter = isSet ? &m : nullptr;
        for (const auto& o : methods) {
            if (!getter && o.methodName == "get_" + propName && o.parameters.empty()) getter = &o;
            if (!setter && o.methodName == "set_" + propName && o.parameters.size() == 1) setter = &o;
        }
        const MethodInfo* src = getter ? getter : setter;
        std::string type = getter ? getter->returnType : setter->parameters[0].type;
        std::string line = "\t" + DumperMethodModifiers(src->flags) + type + " " + propName + " { ";
        if (getter) line += "get; ";
        if (setter) line += "set; ";
        line += "}";
        
        auto rvaText = [](const MethodInfo* a) {
            char b[40];
            if (a->rva != 0 && (a->flags & 0x0400) == 0) snprintf(b, sizeof(b), "0x%llX", static_cast<unsigned long long>(a->rva));
            else snprintf(b, sizeof(b), "-1");
            return std::string(b);
        };
        line += " //";
        if (getter) line += " get: " + rvaText(getter);
        if (setter) line += std::string(getter ? "," : "") + " set: " + rvaText(setter);
        properties.push_back(line);
    }
    if (!properties.empty()) {
        out << "\n\t// Properties\n";
        for (const auto& p : properties) {
            if (truncated()) return out.str();
            out << p << "\n";
        }
    }

    if (!methods.empty()) {
        out << "\n\t// Methods\n";
        for (const auto& m : methods) {
            if (truncated()) return out.str();
            out << "\n";
            const bool isAbstract = (m.flags & 0x0400) != 0;
            
            if (!isAbstract && m.rva != 0)
                out << "\t// RVA: 0x" << std::hex << std::uppercase << m.rva << std::dec << "\n";
            else
                out << "\t// RVA: -1\n";
            out << "\t" << DumperMethodModifiers(m.flags) << m.returnType << " " << m.methodName << "(";
            for (size_t p = 0; p < m.parameters.size(); ++p) {
                if (p > 0) out << ", ";
                out << m.parameters[p].type << " " << m.parameters[p].name;
            }
            out << (isAbstract ? ");\n" : ") { }\n");
        }
    }

    out << "}\n";
    return out.str();
}

std::string Il2CppContext::DebugInfo(const std::string& probeClassName) {
    std::ostringstream out;

    
    
    
    
    
    maps_.Refresh();
    out << "--- raw libil2cpp.so mappings ---\n";
    out << std::hex;
    for (const auto& r : maps_.FindByPathContains("libil2cpp.so")) {
        out << "0x" << r.start << "-0x" << r.end
            << " r=" << r.readable << " w=" << r.writable << " x=" << r.executable
            << " " << r.pathname << "\n";
    }
    out << "--- raw global-metadata.dat mappings ---\n";
    for (const auto& r : maps_.FindByPathContains("global-metadata.dat")) {
        out << "0x" << r.start << "-0x" << r.end
            << " r=" << r.readable << " w=" << r.writable << " x=" << r.executable
            << " " << r.pathname << "\n";
    }
    out << std::dec;

    out << "--- resolved ranges ---\n";
    out << std::hex;
    out << "il2cpp_range=0x" << il2cppStart_ << "-0x" << il2cppEnd_
        << " (size=0x" << (il2cppEnd_ - il2cppStart_) << ")\n";
    out << "global_metadata_range=0x" << globalMetadataStart_ << "-0x" << globalMetadataEnd_
        << " (size=0x" << (globalMetadataEnd_ - globalMetadataStart_) << ")\n";
    out << std::dec;
    out << "metadata_version=" << metadataVersion_ << "\n";
    out << "is64Bit=" << (is64Bit_ ? "true" : "false") << "\n";

    
    
    
    
    
    
    out << "metadata_header_bytes=";
    out << std::hex << std::setfill('0');
    for (int i = 0; i < 32; ++i) {
        auto b = mem_.ReadU8(globalMetadataStart_ + i);
        out << std::setw(2) << (b ? static_cast<int>(*b) : 0xFF) << " ";
    }
    out << std::dec << std::setfill(' ') << "\n";
    auto magic = mem_.ReadU32(globalMetadataStart_);
    out << "metadata_magic_ok=" << (magic && *magic == 0xFAB11BAF ? "true" : "false")
        << " (expected 0xfab11baf, got 0x" << std::hex << magic.value_or(0) << std::dec << ")\n";

    
    
    
    
    auto rawHits = scan_->FindString(probeClassName, globalMetadataStart_, globalMetadataEnd_, 10);
    out << "raw_string_hits_for('" << probeClassName << "')=" << rawHits.size();
    if (!rawHits.empty()) {
        out << " at: ";
        out << std::hex;
        for (size_t i = 0; i < rawHits.size(); ++i) {
            if (i) out << ", ";
            out << "0x" << rawHits[i];
        }
        out << std::dec;
    }
    out << "\n";

    
    
    
    auto markerHits = scan_->FindString(":EnsureCapacity", globalMetadataStart_, globalMetadataEnd_, 3);
    out << "ensure_capacity_marker_hits=" << markerHits.size() << "\n";

    
    
    
    
    
    
    
    out << "--- whole-process fallback scan (slow, capped) ---\n";
    
    
    
    constexpr uint64_t kMaxDebugScanBytes = 256ull * 1024 * 1024;
    maps_.Refresh();
    size_t probeWholeProcessHits = 0, markerWholeProcessHits = 0;
    uint64_t firstProbeHit = 0;
    uint64_t scannedBytes = 0;
    bool capped = false;
    for (const auto& r : maps_.Regions()) {
        if (!r.readable || r.pathname.empty()) continue;
        if (scannedBytes >= kMaxDebugScanBytes) { capped = true; break; }
        auto pHits = scan_->FindString(probeClassName, r.start, r.end, 1);
        if (!pHits.empty() && firstProbeHit == 0) firstProbeHit = pHits[0];
        probeWholeProcessHits += pHits.size();
        markerWholeProcessHits += scan_->FindString(":EnsureCapacity", r.start, r.end, 1).size();
        scannedBytes += (r.end - r.start);
    }
    out << "probe_hits_anywhere_in_process=" << probeWholeProcessHits;
    if (firstProbeHit) out << std::hex << " (first at 0x" << firstProbeHit << ")" << std::dec;
    out << "\n";
    out << "ensure_capacity_hits_anywhere_in_process=" << markerWholeProcessHits << "\n";
    out << "scan_capped_at_256mb=" << (capped ? "true" : "false") << "\n";

    
    
    
    
    
    
    out << "--- step 2-4 trace (using first raw hit) ---\n";
    if (!rawHits.empty()) {
        uint64_t stringAddr = rawHits[0];
        maps_.Refresh();
        std::vector<MemoryRegion> scanRegions;
        uint64_t regionsBudget = 0;
        
        
        
        
        
        
        constexpr uint64_t kTraceMaxBytes = 256ull * 1024 * 1024;
        for (const auto& r : maps_.Regions()) {
            if (!r.readable || !r.writable || r.executable) continue;
            if (!r.pathname.empty()) {
                if (r.pathname.find(".apk") != std::string::npos ||
                    r.pathname.find(".dex") != std::string::npos ||
                    r.pathname.find(".jar") != std::string::npos ||
                    r.pathname.find(".oat") != std::string::npos ||
                    r.pathname.find(".art") != std::string::npos ||
                    r.pathname.find("/dev/") != std::string::npos ||
                    r.pathname.find("dalvik") != std::string::npos) {
                    continue;
                }
            }
            if (regionsBudget >= kTraceMaxBytes) break;
            scanRegions.push_back(r);
            regionsBudget += (r.end - r.start);
        }
        out << "scan_regions_count=" << scanRegions.size()
            << " total_bytes=0x" << std::hex << regionsBudget << std::dec << "\n";

        auto pointerHits = scan_->FindPointersTo(stringAddr, scanRegions, is64Bit_);
        out << "pointer_hits_to_string=" << pointerHits.size();
        if (!pointerHits.empty()) {
            out << " at: " << std::hex;
            for (size_t i = 0; i < pointerHits.size() && i < 10; ++i) {
                if (i) out << ", ";
                out << "0x" << pointerHits[i];
            }
            out << std::dec;
        }
        out << "\n";

        out << "NameOffset=0x" << std::hex << offsets_.ClassApiNameOffset << std::dec << "\n";
        for (size_t i = 0; i < pointerHits.size() && i < 5; ++i) {
            if (pointerHits[i] < offsets_.ClassApiNameOffset) {
                out << "candidate[" << i << "]=0x" << std::hex << pointerHits[i]
                    << " (SKIPPED: address less than NameOffset)\n" << std::dec;
                continue;
            }
            uint64_t candidateClassAddr = pointerHits[i] - offsets_.ClassApiNameOffset;
            auto imagePtr = ReadPtr(FixValue(candidateClassAddr));
            out << "candidate[" << i << "]=0x" << std::hex << candidateClassAddr
                << " imagePtr=" << (imagePtr ? "0x" + std::to_string(*imagePtr) : std::string("READ_FAILED"))
                << std::dec;
            if (imagePtr && *imagePtr != 0) {
                auto namePtr = ReadPtr(FixValue(*imagePtr));
                if (namePtr && *namePtr != 0) {
                    std::string imageStr = mem_.ReadCString(FixValue(*namePtr), 64);
                    out << " imageNamePtr=0x" << std::hex << *namePtr << std::dec
                        << " imageStr='" << imageStr << "'";
                } else {
                    out << " imageNamePtr=READ_FAILED_OR_NULL";
                }
            }
            auto verified = IsClassInfoAt(candidateClassAddr);
            out << " verified=" << (verified ? "true" : "false") << "\n";
        }
    } else {
        out << "(no raw hits to trace)\n";
    }

    return out.str();
}

std::vector<std::string> Il2CppContext::CaptureDecryptedStrings(uint64_t fileOffset, int durationSeconds,
                                                                  size_t maxStrings,
                                                                  std::function<void(const std::string&)> onDiag) {
    std::vector<std::string> results;
    std::unordered_set<std::string> seen;

    
    
    
    
    
    auto logDiag = [&](const std::string& msg) {
        if (onDiag) onDiag(msg);
    };

    char hexBuf[128];
    uint64_t runtimeAddress = il2cppStart_ + fileOffset;
    pid_t pid = mem_.Pid();

    snprintf(hexBuf, sizeof(hexBuf), "il2cppStart=0x%" PRIx64 ", fileOffset=0x%" PRIx64 " -> runtimeAddress=0x%" PRIx64 " (pid=%d)",
             il2cppStart_, fileOffset, runtimeAddress, pid);
    logDiag(hexBuf);

    
    uint8_t probe[4] = {0};
    if (mem_.Read(runtimeAddress, probe, 4)) {
        snprintf(hexBuf, sizeof(hexBuf), "Probe bytes at target: %02x %02x %02x %02x%s",
                 probe[0], probe[1], probe[2], probe[3],
                 (probe[0] == 0xe1 && probe[1] == 0x03 && probe[2] == 0x00 && probe[3] == 0xaa)
                     ? " [EXACT MATCH for 'mov x1, x0']" : "");
        logDiag(hexBuf);
    } else {
        logDiag("Probe bytes at target: FAILED (address unreadable or unmapped)");
    }

    
    
    
    
    if (!mem_.IsViaPtraceAttach()) {
        if (!mem_.EnsurePtraceAttach()) {
            logDiag("ERROR: EnsurePtraceAttach failed — cannot receive SIGTRAP without a real ptrace attach. "
                    "Breakpoint capture is not possible for this process (permission denied or process gone).");
            return results;
        }
        logDiag("EnsurePtraceAttach: forced a real ptrace attach on the main thread (pid=" + std::to_string(pid) + ").");
    }

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    ArmBreakpointTracer tracer(mem_, pid);

    struct TracerGuard {
        ArmBreakpointTracer& tracer;
        MemoryIO& mem;
        ~TracerGuard() {
            if (tracer.IsInstalled()) {
                tracer.Remove();
            }
            mem.DetachTracedThreads();
            mem.ContinueAllThreads();
        }
    } tracerGuard{tracer, mem_};

    if (!tracer.Install(runtimeAddress)) {
        logDiag("ERROR: tracer.Install failed: " + tracer.GetInstallError());
        return results;
    }
    logDiag("BRK #0 breakpoint successfully planted at 0x" + ([&](){
        char b[32]; snprintf(b, sizeof(b), "%" PRIx64, runtimeAddress); return std::string(b);
    })());

    
    
    
    
    
    
    
    
    
    logDiag("Multi-thread attach disabled (PTRACE_SEIZE also confirmed to eventually hang this "
            "target) — catching hits on the main thread only.");
    {
        std::string tidsStr = "Attached TIDs: ";
        for (pid_t t : mem_.GetAttachedThreads()) {
            tidsStr += std::to_string(t) + " ";
        }
        logDiag(tidsStr.empty() ? "Attached TIDs: (none via ptrace — using /proc/pid/mem direct access path)" : tidsStr);
    }

    auto startTime = std::chrono::steady_clock::now();
    auto captureDeadline = startTime + std::chrono::seconds(durationSeconds);
    auto hardCeiling = startTime + std::chrono::seconds(durationSeconds + 5);

    int consecutiveMisses = 0;
    constexpr int kPerWaitTimeoutMs = 500;
    auto lastHeartbeat = startTime;

    logDiag("Waiting for hits (duration=" + std::to_string(durationSeconds) + "s, hardCeiling=" +
            std::to_string(durationSeconds + 5) + "s)...");

    while (std::chrono::steady_clock::now() < captureDeadline && results.size() < maxStrings) {
        if (std::chrono::steady_clock::now() >= hardCeiling) {
            logDiag("Hard timeout ceiling reached (" + std::to_string(durationSeconds + 5) + "s) — exiting capture loop.");
            break;
        }

        auto now = std::chrono::steady_clock::now();
        
        
        
        if (now - lastHeartbeat >= std::chrono::seconds(2)) {
            auto st = tracer.GetStats();
            snprintf(hexBuf, sizeof(hexBuf),
                     "  ...still waiting (waitCalls=%" PRIu64 " hits=%" PRIu64 " timeouts=%" PRIu64
                     " nonTrap=%" PRIu64 " nonMatchPc=%" PRIu64 " clones=%" PRIu64 ")",
                     st.waitCalls, st.hits, st.timeouts, st.nonTrapStops, st.nonMatchingPcHits, st.cloneEvents);
            logDiag(hexBuf);
            lastHeartbeat = now;
        }
        int remainingMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(captureDeadline - now).count());
        if (remainingMs <= 0) break;
        int waitMs = std::min(kPerWaitTimeoutMs, remainingMs);

        uint64_t x0 = 0;
        ArmBreakpointTracer::HitDetails hitDetails;
        
        
        
        
        
        
        
        
        std::atomic<bool> waitDone{false};
        std::atomic<bool> waitHit{false};
        uint64_t waitX0 = 0;
        ArmBreakpointTracer::HitDetails waitDetails;
        std::thread waitThread([&]() {
            bool h = tracer.WaitForHit(waitMs, waitX0, &waitDetails);
            waitHit.store(h);
            waitDone.store(true);
        });
        auto watchdogDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs + 2000);
        while (!waitDone.load() && std::chrono::steady_clock::now() < watchdogDeadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        bool hit;
        if (!waitDone.load()) {
            logDiag("WATCHDOG: WaitForHit did not return within waitMs+2000ms — a ptrace/waitpid "
                    "syscall inside it is genuinely stuck. Detaching that thread (leaked, but the "
                    "daemon stays alive) and continuing the capture loop.");
            waitThread.detach();
            hit = false;
        } else {
            waitThread.join();
            hit = waitHit.load();
            x0 = waitX0;
            hitDetails = waitDetails;
        }
        if (!hit) {
            consecutiveMisses++;
            
            
            
            
            if (!results.empty() && consecutiveMisses >= 10) {
                logDiag("Stopping early: 10 consecutive timeouts (5s silence) after capturing " +
                        std::to_string(results.size()) + " strings");
                break;
            }
            continue;
        }
        consecutiveMisses = 0;

        snprintf(hexBuf, sizeof(hexBuf), "HIT #%" PRIu64 ": tid=%d pc=0x%" PRIx64 " x0=0x%" PRIx64,
                 tracer.GetStats().hits, hitDetails.tid, hitDetails.pc, hitDetails.x0);
        logDiag(hexBuf);

        
        std::string s = mem_.ReadCString(FixValue(x0), 256);
        if (s.empty()) {
            snprintf(hexBuf, sizeof(hexBuf), "  -> ReadCString(0x%" PRIx64 ") returned EMPTY (x0 is null or non-string)", FixValue(x0));
            logDiag(hexBuf);
        } else {
            std::string sample = s.substr(0, 48);
            if (s.size() > 48) sample += "...";
            snprintf(hexBuf, sizeof(hexBuf), "  -> String: \"%s\" (len=%zu)", sample.c_str(), s.size());
            logDiag(hexBuf);
            if (seen.insert(s).second) {
                results.push_back(s);
            }
        }
    }

    auto stats = tracer.GetStats();
    snprintf(hexBuf, sizeof(hexBuf),
             "Summary: waitCalls=%" PRIu64 ", hits=%" PRIu64 ", timeouts=%" PRIu64
             ", nonTrapStops=%" PRIu64 ", nonMatchingPc=%" PRIu64 ", cloneEvents=%" PRIu64
             ", uniqueStrings=%zu",
             stats.waitCalls, stats.hits, stats.timeouts,
             stats.nonTrapStops, stats.nonMatchingPcHits, stats.cloneEvents,
             results.size());
    logDiag(hexBuf);

    if (results.empty()) {
        if (stats.hits == 0) {
            logDiag("Diagnostic: 0 hits occurred. The execution never reached 0x" + ([&](){
                char b[32]; snprintf(b, sizeof(b), "%" PRIx64, runtimeAddress); return std::string(b);
            })() + " during the " + std::to_string(durationSeconds) + "s window.");
        } else {
            logDiag("Diagnostic: Hits occurred, but x0 did not point to valid non-empty C-strings.");
        }
    }

    return results;
}

std::string Il2CppContext::TimingReport() const {
    std::vector<std::pair<std::string, std::pair<size_t, double>>> rows(timings_.begin(), timings_.end());
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.second.second > b.second.second; });
    std::string out;
    size_t shown = 0;
    for (const auto& r : rows) {
        if (shown++ >= 9) break;
        char b[120];
        snprintf(b, sizeof(b), " %s=%.0fms(x%zu)", r.first.c_str(), r.second.second, r.second.first);
        out += b;
    }
    return out;
}
