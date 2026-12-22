#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <optional>
#include <functional>
#include "memory_io.h"
#include "il2cpp_offsets.h"



class Il2CppTypeResolver {
public:
    Il2CppTypeResolver(MemoryIO& mem,
                       uint64_t globalMetadataStart,
                       uint64_t globalMetadataEnd,
                       uint32_t metadataVersion,
                       const il2cpp_offsets::VersionOffsets& offsets,
                       bool is64Bit,
                       uint64_t il2cppStart,
                       
                       
                       
                       
                       
                       uint64_t stringTableBase = 0,
                       
                       
                       const std::unordered_map<uint64_t, std::string>* typeHandleNames = nullptr);

    
    std::string ResolveType(uint64_t il2CppTypeAddress);

    
    std::string GetClassNameFromIndex(uint64_t indexOrPtr);

    
    
    void SetTypeKeyOffset(uint64_t off) { typeKeyOff_ = off; }
    
    void SetDataOffset(uint64_t off) { dataOff_ = off; }
    
    
    void SetClassNameReader(std::function<std::string(uint64_t)> f) { classNameOf_ = std::move(f); }

private:
    std::function<std::string(uint64_t)> classNameOf_;
    uint64_t typeKeyOff_ = SIZE_MAX;
    uint64_t dataOff_ = 0;
    std::string ResolveTypeInternal(uint64_t il2CppTypeAddress, int depth);
    std::optional<uint64_t> ReadPtr(uint64_t address);
    uint64_t FixValue(uint64_t v) const;

    MemoryIO& mem_;
    uint64_t globalMetadataStart_ = 0;
    uint64_t globalMetadataEnd_ = 0;
    uint32_t metadataVersion_ = 0;
    il2cpp_offsets::VersionOffsets offsets_{};
    bool is64Bit_ = true;
    uint64_t il2cppStart_ = 0;
    uint64_t stringTableBase_ = 0;
    const std::unordered_map<uint64_t, std::string>* typeHandleNames_ = nullptr;
};
