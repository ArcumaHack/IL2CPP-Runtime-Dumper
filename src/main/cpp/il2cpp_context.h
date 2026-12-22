#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <optional>
#include <memory>
#include <functional>
#include <utility>
#include <chrono>
#include <array>
#include <unordered_map>
#include <map>
#include <unordered_set>
#include "memory_io.h"
#include "maps_scanner.h"
#include "pattern_scan.h"
#include "il2cpp_offsets.h"
#include "il2cpp_type_resolver.h"


struct ClassInfo {
    std::string className;
    std::string classNameSpace;
    std::string imageName;
    uint64_t classAddress = 0;
    uint64_t parentAddress = 0;
    std::string parentClassName;
    uint64_t staticFieldData = 0;
    bool isEnum = false;
    uint32_t instanceSize = 0;
    uint32_t token = 0;
    int32_t typeDefIndex = -1;
};

struct ParameterInfo {
    std::string name;
    std::string type;
};

struct MethodInfo {
    std::string methodName;
    std::string returnType = "void";
    std::string access = "private";
    uint64_t methodAddress = 0; 
    uint64_t methodInfoAddress = 0; 
    uint64_t rva = 0;        
    uint64_t fileOffset = 0; 
    uint16_t paramCount = 0;
    uint16_t flags = 0;     
    bool isStatic = false;
    bool isVirtual = false;
    bool isAbstract = false;
    bool isFinal = false;   
    bool isNewSlot = false; 
                            
                            
                            
                            
    std::vector<ParameterInfo> parameters;
};

struct FieldInfo {
    std::string fieldName;
    std::string type;
    std::string access = "private";
    uint32_t offset = 0; 
    bool isStatic = false;
    bool isConst = false;
    bool isReadonly = false; 
    
    
    
    
    bool isFromMetadataFallback = false;
    
    
    bool offsetUnknown = false;
};




class Il2CppContext {
public:
    
    
    
    bool Initialize(pid_t pid, bool is64Bit, std::string& error);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    bool InitializeForBreakpointCapture(pid_t pid, bool is64Bit, std::string& error,
                                         bool alreadyPtraced = false);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    bool InitializeForEncryptedMetadata(pid_t pid, bool is64Bit, const std::string& probeClassName,
                                         std::string& error);

    void SetDecryptedMetadataRange(uint64_t start, uint64_t end) {
        globalMetadataStart_ = start;
        globalMetadataEnd_ = end;
    }

    
    
    std::vector<ClassInfo> FindClassByName(const std::string& className);

    
    
    
    
    
    
    
    
    
    
    
    
    std::vector<std::string> QuickFilterPresentNames(const std::vector<std::string>& names);

    
    struct ClassIndexEntry {
        uint64_t classAddress = 0;
        std::string classNameSpace;
        std::string className;
        std::string imageName; 
    };

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    const std::vector<ClassIndexEntry>& BuildClassIndex(bool forceRebuild = false);

    
    
    
    const std::vector<std::string>& GetMemberNames(uint64_t classAddr, bool methods);

    
    std::optional<ClassInfo> FindClassByAddress(uint64_t address);

    
    
    
    
    struct ClassListEntry {
        uint64_t classAddress = 0;
        int32_t typeDefIndex = -1;
        std::string className;
        std::string classNameSpace;
    };

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    std::vector<ClassListEntry> EnumerateAllClasses(size_t maxResults = 2000);

    std::vector<MethodInfo> GetClassMethods(const ClassInfo& cls);
    std::vector<FieldInfo> GetClassFields(const ClassInfo& cls);
    
    
    
    struct ImageMeta { std::string name; int32_t typeStart = -1; uint32_t typeCount = 0; };
    bool GetImageMeta(uint64_t imageAddr, ImageMeta& out);
    uint64_t ClassImageAddr(uint64_t classAddr);

    
    std::string DumpClassAsCSharp(const ClassInfo& cls, bool noTruncate = false);

    MemoryIO& Mem() { return mem_; }

    
    
    
    
    
    
    std::string ParameterSolversDiag() const { return "struct: " + structDiag_ + " | signature: " + sigDiag_ + " | alt: " + altDiag_; }
        bool ParameterNamesCalibrated() const { return parameterTableBase_ != 0 || altOk_ || structOk_ || sigOk_; }
    
    bool ParameterNamesWork() const { return parameterTableBase_ != 0 || paramMethodsNamed_ > 0; }
    
    bool StringTableCalibrated() const { return stringTableBase_ != 0; }
    size_t MultiParamAnchorCount() const { return knownMultiParamMethods_.size(); }
    size_t MethodGroupCount() const { return classMethodGroups_.size(); }

    
    
    
    
    
    std::string DebugInfo(const std::string& probeClassName);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    std::vector<std::string> CaptureDecryptedStrings(uint64_t fileOffset, int durationSeconds,
                                                       size_t maxStrings,
                                                       std::function<void(const std::string&)> onDiag = nullptr);

private:
    MemoryIO mem_;
    MapsScanner maps_{-1};
    std::unique_ptr<PatternScan> scan_;
    bool is64Bit_ = true;

    uint64_t il2cppStart_ = 0, il2cppEnd_ = 0;
    uint64_t globalMetadataStart_ = 0, globalMetadataEnd_ = 0;
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    uint64_t stringTableBase_ = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    uint64_t fieldTableBase_ = 0;
    
    
    uint32_t fieldStartOffsetInTypeHandle_ = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    uint64_t parameterTableBase_ = 0;
    
    uint64_t parameterTableEnd_ = 0;
    
    
    bool paramTableScanDone_ = false;
    
    uint32_t methodHandleOffGuess_ = 0xFFFFFFFFu;
    
    uint64_t metadataHeaderBase_ = 0;
    bool metadataHeaderSearched_ = false;
    
    bool parameterTableExact_ = false;
    uint64_t FindMetadataHeaderBase();

    
    
    
    
    
    bool EnsureHandleIndex();
    int32_t TypeDefIndexFromHandle(uint64_t handle) const;
    std::map<std::string, std::pair<size_t, double>> timings_;
    uint64_t hiMin_ = 0;
    uint32_t hiStride_ = 1;
    int64_t hiDelta_ = 0;
    bool hiReady_ = false, hiTried_ = false;

    bool LocateDecryptedMetadata();
    bool FindDecryptedParameterTable(uint64_t& base, uint64_t& end);
    uint64_t DecryptedTypeDefinitionCount();
    uint64_t decHeader_ = 0, decParamBase_ = 0, decParamEnd_ = 0;
    uint32_t decVersion_ = 0;
    bool decLocated_ = false;
    std::vector<std::pair<uint64_t, uint64_t>> decOwners_; 
    std::vector<std::pair<uint64_t, uint64_t>> decParamCands_; 
    
    std::unordered_map<uint64_t, uint32_t> typePtrToIndex_;
    void LearnTypeIndex(uint64_t methodInfoAddr, const uint8_t* defBytes);
    
    std::vector<std::vector<std::pair<uint64_t, uint16_t>>> classMethodGroups_;
    std::vector<std::pair<uint64_t, uint64_t>> paramTableScanCache_;
    
    
    
    uint32_t parameterStartOffsetInMethodHandle_ = 0;
    
    
    
    uint32_t paramStride_ = 12, psWidth_ = 4;
    bool TryUnity6ParameterLayout(const std::vector<MethodInfo>& methods);
    
    
    
    
    
    
    uint32_t methodHandleOffsetInMethodInfo_ = 0;

    
    
    
    
    
    
    
    
    
    
    std::vector<MethodInfo> knownMultiParamMethods_;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    uint64_t classTableBase_ = 0;

    
    
    
    
    
    
    struct ClassAnchor { uint64_t classAddr; int32_t typeDefIndex; std::string imageName; };
    std::vector<ClassAnchor> knownClassAnchors_;
    
    
    
    
    
    
    
    
    
    void RecordClassAnchor(uint64_t classAddr, uint32_t token, const std::string& imageName);

    uint32_t metadataVersion_ = 0;
    il2cpp_offsets::VersionOffsets offsets_{};
    std::vector<uint64_t> lastStringHits_;
    size_t lastScanRegionsCount_ = 0;
public:
    
    
    
    uint16_t lastFieldCountDiag_ = 0;
    uint64_t lastFieldsLinkDiag_ = 0;
    std::string lastFieldsRawHexDiag_;
    
    
    std::string stringTableDiag_;
    
    
    std::string moduleDiag_;
    
    
    
    
    std::string fieldTableDiag_;
    
    
    
    std::string parameterTableDiag_;
    
    std::string classListDiag_;
    
    
    
    std::string classIndexDiag_;
private:
    std::vector<ClassIndexEntry> classIndex_;
    std::unordered_map<uint64_t, std::vector<std::string>> methodNamesCache_, fieldNamesCache_;

    
    int metaFieldsState_ = 0; 
    
    size_t metaFieldsAnchorsTriedAt_ = SIZE_MAX;
    uint32_t tdFieldStartOff_ = 0, tdFieldCountOff_ = 0, fieldStride_ = 12;
    uint64_t metaFieldTableBase_ = 0, metaFieldTableEnd_ = 0;
    uint64_t typesArray_ = 0;
    bool typesArraySearched_ = false;
    size_t typesPairsTried_ = 0;
    size_t typesTriedKey_ = SIZE_MAX;
    int typesScans_ = 0;
public:

private:
public:
    std::string metaFieldsDiag_, typesDiag_, fieldOffsetsDiag_, decryptedGlobalsDiag_, handleIndexDiag_;
    
    
    
    void AddTiming(const char* name, double ms) { auto& e = timings_[name]; ++e.first; e.second += ms; }
    std::string TimingReport() const;
    bool RefreshHandleIndex() { if (!hiReady_) hiTried_ = false; return EnsureHandleIndex(); }
private:
    bool CalibrateMetadataFields();
    uint64_t FindTypesArray();
    
    
    
    uint64_t FindFieldOffsetsTable();
    uint64_t fieldOffsetsTable_ = 0;
    bool fieldOffsetsSearched_ = false;
    std::vector<FieldInfo> GetClassFieldsFromTypeDef(const ClassInfo& cls);
    bool stringTableSweptForMethods_ = false;
    
    
    bool SolveAltParameterNames();
    
    
    bool SolveSignatureParameterNames();
    void ApplySignatureParameterNames(std::vector<MethodInfo>& methods);
    bool sigOk_ = false;
    int sigTries_ = 0, sigShift_ = 0;
    std::string sigDiag_;
    uint64_t sigStrBase_ = 0;
    std::unordered_map<uint64_t, uint32_t> sigPtrIdx_;
    std::vector<uint32_t> sigType_, sigTok_, sigName_;
    std::unordered_map<uint64_t, std::vector<uint32_t>> sigGram_;
    bool SolveStructuralParameterNames();
    void ApplyStructuralParameterNames(std::vector<MethodInfo>& methods);
    bool structOk_ = false;
    int structTries_ = 0;
    std::string structDiag_;
    uint32_t structHandleOff_ = 0, structPsOff_ = 0, structParRow_ = 12;
    int structPsW_ = 4;
    uint64_t structParBase_ = 0, structStrBase_ = 0;
    void ApplyAltParameterNames(std::vector<MethodInfo>& methods);
    bool altOk_ = false;
    int altTries_ = 0;
    std::string altDiag_;
    uint64_t altStrBase_ = 0, altTabLo_ = 0, altParBase_ = 0;
    uint32_t altRowSize_ = 0, altParRow_ = 0;
    int altPsOff_ = -1, altPsW_ = 4;
    std::vector<uint8_t> altTab_;
    std::vector<uint32_t> altTabIdx_;
    std::unordered_map<uint64_t, std::vector<uint32_t>> altPair_;
    std::unordered_map<uint32_t, std::vector<uint32_t>> altName_;
    static constexpr size_t kMaxParamSolveTries = 8;
    size_t paramSolveTries_ = 0;
    size_t lastSolvePool_ = 0;
public:
    size_t paramMethodsNamed_ = 0, paramMethodsArg_ = 0;
    
    std::string EmptyClassDiag(const ClassInfo& cls);
    
    
    std::vector<uint64_t> FindInstances(uint64_t classAddr, size_t maxResults, bool fast = false);
    std::vector<std::pair<uint64_t, uint64_t>> heapHints_;
    size_t ReadBytesPartial(uint64_t address, void* buffer, size_t n) { return mem_.ReadPartial(address, buffer, n); }
    bool WriteBytes(uint64_t address, const void* buffer, size_t n) { return mem_.Write(address, buffer, n); }
    std::string MetadataLayoutDiag();
    std::string EmbeddedMetadataDiag();
    
    bool FindRawFieldTable();
    std::vector<FieldInfo> GetClassFieldsFromRawMetadata(const ClassInfo& cls);
    std::string rawFieldDiag_;
    bool rawLayoutTried_ = false, rawLayoutOk_ = false, rawFieldTried_ = false, rawFieldOk_ = false;
    uint32_t rawRecSize_ = 0, rawFsOff_ = 0, rawFcOff_ = 0, rawMsOff_ = 0, rawMcOff_ = 0, rawFieldCol_ = 8;
    uint64_t rawFieldT0_ = 0, rawFieldBase_ = 0;
    uint32_t rawFieldStride_ = 12;
    bool rawFieldTokenless_ = false;
    std::unordered_map<uint64_t, int32_t> rawImgDelta_;
    int32_t rawDeltaDefault_ = 0;
        void ResetParameterSolveBudget() { paramSolveTries_ = 0; lastSolvePool_ = 0; altTries_ = 0; structTries_ = 0; sigTries_ = 0; paramMethodsNamed_ = paramMethodsArg_ = 0; }
private:
    bool classIndexBuilt_ = false;
    
    
    std::unordered_map<uint64_t, std::string> typeHandleNames_;

    
    
    
    
    
    
    using ClassSignatureVisitor = std::function<bool(uint64_t classAddr, const std::string& name,
                                                     const std::string& ns, const std::string& imageName,
                                                     const uint8_t* classBytes, size_t classAvail,
                                                     uint64_t namePtr)>;
    struct SignatureScanStats {
        uint64_t scannedBytes = 0;
        size_t candidates = 0, images = 0, regionsScanned = 0, regionsTotal = 0, stringTableBytes = 0;
        size_t imageOk = 0, structuralOnly = 0;
        bool timedOut = false;
        
        
        std::array<uint32_t, 128> selfPtrHist{};
        std::array<std::vector<uint64_t>, 128> selfPtrSamples; 
        std::vector<std::string> samples;
    };
    
    
    
    SignatureScanStats ScanClassSignatures(uint64_t nameOff, uint64_t nsOff, uint64_t klassOff,
                                           std::chrono::milliseconds budget, const ClassSignatureVisitor& visit,
                                           bool allowStructural = false);
    
    
    bool relaxedClassCheck_ = false;
    bool LooksLikeClassStructure(uint64_t classAddr);
    
    
    uint64_t KlassSelfOffset() const { return learnedKlassOff_ ? learnedKlassOff_ : (is64Bit_ ? 0x78 : 0x3C); }

    
    
    uint64_t classImageOff_ = 0, imageNameOff_ = 0;
    uint64_t learnedKlassOff_ = 0, learnedNameOff_ = 0, learnedNsOff_ = 0;
    bool layoutLearned_ = false;
    std::unordered_map<uint64_t, ImageMeta> imageMetaCache_;
    int32_t imgTypeCountOff_ = -1, imgHandleOff_ = -1; 
    
    
    
    
    
    bool LearnClassLayout(const SignatureScanStats& st, std::string& diag);
    std::string RelationalLayoutDiag(uint64_t K, const std::vector<uint64_t>& starts,
                                     uint64_t& methodsOff, uint64_t& methodKlassOff, double& methodsRate);
    
    
    bool learnedNoImage_ = false;
    uint64_t learnedMethodsOff_ = 0, learnedMethodKlassOff_ = 0;
    uint32_t fieldAttrWordOff_ = 0;    
    int fieldAttrShift_ = -1;          
    uint64_t methodsArrayBias_ = 0;   
    bool methodsFromTokens_ = false; 
    bool VerifyLearnedClass(uint64_t classAddr);
    
    std::string ClassNameAt(uint64_t addr);
    
    uint64_t fieldNameOff_ = 0;
    
    
    uint64_t typeKeyOff_ = SIZE_MAX;
    std::unordered_set<uint64_t> retTypeKeys_; 
    
    
    
    bool typeEnumKnown_ = false;
    
    uint64_t byvalOff_ = SIZE_MAX;
    uint64_t ByvalOffset() const { return byvalOff_ != SIZE_MAX ? byvalOff_ : (is64Bit_ ? 0x20 : 0x10); }
    
    
    uint64_t methodPointerOff_ = 0;
    uint64_t methodParamsOff_ = SIZE_MAX;
    uint64_t MethodParamsOffset() const {
        return methodParamsOff_ != SIZE_MAX ? methodParamsOff_ : offsets_.MethodsApiReturnType + (is64Bit_ ? 8 : 4);
    }
    
    
    void LearnMethodInfoLayout(const std::vector<std::pair<uint64_t, std::string>>& methods, uint64_t klassOff,
                               std::string& diag);
    
    
    void LearnMemberLayout(const std::vector<uint64_t>& classes, std::string& diag);
    
    
    bool LearnLayoutFromImageName(const std::vector<uint64_t>& namePtrLocations,
                                  const std::vector<MemoryRegion>& rw, std::string& diag);

    
    
    bool SetCodeModule(const std::vector<MemoryRegion>& regions, const std::string& how);
    
    
    bool ResolveCodeModuleFromClass(uint64_t classAddr);

    bool LocateIl2Cpp(std::string& error);

    
    
    
    bool ModuleOffsetsFor(uint64_t va, uint64_t& rva, uint64_t& fileOffset);
    bool LocateGlobalMetadata(std::string& error);
    bool DetectVersionAndLoadOffsets(std::string& error);

    uint64_t FixValue(uint64_t v) const; 

    
    
    
    
    std::optional<uint64_t> ReadPtr(uint64_t address);
    std::optional<std::string> IsClassInfoAt(uint64_t candidateClassAddress); 

    
    
    bool CalibrateStringTableBase(uint64_t classAddress);
    ClassInfo UnpackClassInfo(uint64_t classAddress, const std::string& knownName, const std::string& imageName);

    
    
    
    
    
    
    
    
    
    
    
    
    
    bool CalibrateFieldTable();

    
    
    
    
    
    std::vector<FieldInfo> GetClassFieldsFromMetadata(const ClassInfo& cls);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    bool CalibrateParameterTable(const ClassInfo& cls, const std::vector<MethodInfo>& candidateMethods);
    
    std::vector<std::pair<uint64_t, uint64_t>> ScanForParameterTables();

    
    
    
    
    
    
    
    
    std::vector<std::string> GetParameterNamesFromMetadata(uint64_t methodInfoAddr, uint16_t paramCount);

    
    
    
    
    bool CalibrateClassTable(const std::vector<ClassAnchor>& anchors);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    std::vector<uint64_t> FindPointersToString(const std::string& text, bool requireNulTerminator = true);
};


struct GgTimer {
    Il2CppContext* ctx;
    const char* name;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    GgTimer(Il2CppContext* c, const char* n) : ctx(c), name(n) {}
    ~GgTimer() {
        ctx->AddTiming(name, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    }
};
#define GG_TIMED(label) GgTimer ggTimerScope(this, label)
