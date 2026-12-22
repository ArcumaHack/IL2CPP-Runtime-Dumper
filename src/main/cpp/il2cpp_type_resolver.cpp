#include "il2cpp_type_resolver.h"
#include <algorithm>

Il2CppTypeResolver::Il2CppTypeResolver(MemoryIO& mem,
                                       uint64_t globalMetadataStart,
                                       uint64_t globalMetadataEnd,
                                       uint32_t metadataVersion,
                                       const il2cpp_offsets::VersionOffsets& offsets,
                                       bool is64Bit,
                                       uint64_t il2cppStart,
                                       uint64_t stringTableBase,
                                       const std::unordered_map<uint64_t, std::string>* typeHandleNames)
    : mem_(mem),
      globalMetadataStart_(globalMetadataStart),
      globalMetadataEnd_(globalMetadataEnd),
      metadataVersion_(metadataVersion),
      offsets_(offsets),
      is64Bit_(is64Bit),
      il2cppStart_(il2cppStart),
      stringTableBase_(stringTableBase),
      typeHandleNames_(typeHandleNames) {}

uint64_t Il2CppTypeResolver::FixValue(uint64_t v) const {
    return is64Bit_ ? (v & 0x00FFFFFFFFFFFFFFULL) : (v & 0xFFFFFFFFULL);
}

std::optional<uint64_t> Il2CppTypeResolver::ReadPtr(uint64_t address) {
    if (is64Bit_) {
        return mem_.ReadU64(address);
    }
    auto v = mem_.ReadU32(address);
    if (!v) return std::nullopt;
    return static_cast<uint64_t>(*v);
}

std::string Il2CppTypeResolver::ResolveType(uint64_t il2CppTypeAddress) {
    return ResolveTypeInternal(il2CppTypeAddress, 0);
}

std::string Il2CppTypeResolver::ResolveTypeInternal(uint64_t il2CppTypeAddress, int depth) {
    if (il2CppTypeAddress == 0 || il2CppTypeAddress < 0x10000 || depth > 4) return "object";

    uint64_t typeAddr = FixValue(il2CppTypeAddress);
    if (typeKeyOff_ != SIZE_MAX && typeHandleNames_) {
        auto key = ReadPtr(typeAddr + typeKeyOff_);
        if (key) {
            auto it = typeHandleNames_->find(FixValue(*key));
            if (it != typeHandleNames_->end()) {
                
                static const std::unordered_map<std::string, std::string> kAlias = {
                    {"Void", "void"}, {"Boolean", "bool"}, {"Char", "char"}, {"SByte", "sbyte"},
                    {"Byte", "byte"}, {"Int16", "short"}, {"UInt16", "ushort"}, {"Int32", "int"},
                    {"UInt32", "uint"}, {"Int64", "long"}, {"UInt64", "ulong"}, {"Single", "float"},
                    {"Double", "double"}, {"String", "string"}, {"Decimal", "decimal"}};
                auto a = kAlias.find(it->second);
                return a != kAlias.end() ? a->second : it->second;
            }
        }
        return "object"; 
    }
    auto dataRaw = ReadPtr(typeAddr + dataOff_);
    uint64_t data = dataRaw ? FixValue(*dataRaw) : 0;

    auto typeEnumRaw = mem_.ReadU8(typeAddr + offsets_.TypeApiType);
    if (!typeEnumRaw) return "object";
    uint8_t typeEnum = *typeEnumRaw;

    switch (typeEnum) {
        case 0x01: return "void";
        case 0x02: return "bool";
        case 0x03: return "char";
        case 0x04: return "sbyte";
        case 0x05: return "byte";
        case 0x06: return "short";
        case 0x07: return "ushort";
        case 0x08: return "int";
        case 0x09: return "uint";
        case 0x0a: return "long";
        case 0x0b: return "ulong";
        case 0x0c: return "float";
        case 0x0d: return "double";
        case 0x0e: return "string";
        case 0x16: return "TypedReference";
        case 0x18: return "IntPtr";
        case 0x19: return "UIntPtr";
        case 0x1c: return "object";
        case 0x0f: { 
            std::string inner = (data >= 0x10000) ? ResolveTypeInternal(data, depth + 1) : "void";
            return inner + "*";
        }
        case 0x10: { 
            std::string inner = (data >= 0x10000) ? ResolveTypeInternal(data, depth + 1) : "object";
            return inner;
        }
        case 0x1d: { 
            std::string inner = (data >= 0x10000) ? ResolveTypeInternal(data, depth + 1) : "object";
            return inner + "[]";
        }
        case 0x14: { 
            if (data < 0x10000) return "object[]";
            auto etypeRaw = ReadPtr(data);
            uint64_t etype = etypeRaw ? FixValue(*etypeRaw) : 0;
            auto rankVal = mem_.ReadU8(data + (is64Bit_ ? 8 : 4));
            int rank = rankVal.value_or(1);
            if (rank < 1 || rank > 16) rank = 1;
            std::string inner = (etype >= 0x10000) ? ResolveTypeInternal(etype, depth + 1) : "object";
            std::string brackets = "[";
            for (int r = 1; r < rank; ++r) brackets += ",";
            brackets += "]";
            return inner + brackets;
        }
        case 0x11: 
        case 0x12: { 
            return GetClassNameFromIndex(data);
        }
        case 0x15: { 
            if (data < 0x10000) return "GenericClass";
            uint64_t genericClass = FixValue(data);

            
            
            
            
            std::string baseName;
            if (dataOff_ != 0) {
                
                
                
                for (size_t s = 0; s < 4 && baseName.empty(); ++s) {
                    auto p = ReadPtr(genericClass + s * (is64Bit_ ? 8 : 4));
                    if (!p || FixValue(*p) < 0x10000) continue;
                    uint64_t v = FixValue(*p);
                    if (classNameOf_) baseName = classNameOf_(v);
                    if (baseName.empty() && typeHandleNames_) {
                        if (auto k = ReadPtr(v + dataOff_)) {
                            auto it = typeHandleNames_->find(FixValue(*k));
                            if (it != typeHandleNames_->end()) baseName = it->second;
                        }
                    }
                }
            } else {
                uint64_t index = genericClass;
                if (metadataVersion_ >= 27) {
                    auto p = ReadPtr(index);
                    if (p && *p != 0) index = FixValue(*p);
                }
                auto p2 = ReadPtr(index);
                if (p2 && *p2 != 0) index = FixValue(*p2);
                baseName = GetClassNameFromIndex(index);
            }
            if (baseName.empty() || baseName == "Unknown") baseName = "GenericClass";
            auto tickPos = baseName.find('`');
            if (tickPos != std::string::npos && tickPos > 0) {
                baseName = baseName.substr(0, tickPos);
            }

            size_t ptrSize = is64Bit_ ? 8 : 4;
            auto classInstRaw = ReadPtr(genericClass + ptrSize);
            if (classInstRaw && *classInstRaw >= 0x10000) {
                uint64_t classInst = FixValue(*classInstRaw);
                auto typeArgcVal = mem_.ReadU32(classInst);
                auto typeArgvVal = ReadPtr(classInst + ptrSize);
                if (typeArgcVal && *typeArgcVal > 0 && *typeArgcVal <= 8 && typeArgvVal && *typeArgvVal >= 0x10000) {
                    std::string argsStr;
                    uint64_t typeArgv = FixValue(*typeArgvVal);
                    for (uint32_t a = 0; a < *typeArgcVal; ++a) {
                        auto argTypePtr = ReadPtr(typeArgv + a * ptrSize);
                        if (a > 0) argsStr += ", ";
                        if (argTypePtr && *argTypePtr >= 0x10000) {
                            argsStr += ResolveTypeInternal(FixValue(*argTypePtr), depth + 1);
                        } else {
                            argsStr += "T";
                        }
                    }
                    return baseName + "<" + argsStr + ">";
                }
            }
            return baseName;
        }
        case 0x13: 
        case 0x1e: { 
            return "T";
        }
        default:
            return "object";
    }
}









std::string Il2CppTypeResolver::GetClassNameFromIndex(uint64_t indexOrPtr) {
    if (indexOrPtr == 0) return "object";

    uint64_t typeDefAddr = 0;
    if (metadataVersion_ < 27) {
        
        
        
        auto tableOff = mem_.ReadU32(globalMetadataStart_ + offsets_.typeDefinitionsOffset);
        if (!tableOff) return "Unknown";
        typeDefAddr = globalMetadataStart_ + *tableOff + (indexOrPtr * offsets_.typeDefinitionsSize);
    } else {
        
        
        
        typeDefAddr = FixValue(indexOrPtr);
        
        
        if (typeHandleNames_) {
            auto it = typeHandleNames_->find(typeDefAddr);
            if (it != typeHandleNames_->end()) return it->second;
        }
        
        
        if (dataOff_ != 0) return "object";
    }

    
    
    
    
    if (stringTableBase_ != 0 && typeDefAddr >= 0x10000) {
        auto nameIndex = mem_.ReadU32(typeDefAddr);
        if (nameIndex && *nameIndex < 0x08000000u) {
            std::string s = mem_.ReadCString(stringTableBase_ + *nameIndex, 128);
            if (!s.empty()) return s;
        }
    }

    
    if (typeDefAddr >= globalMetadataStart_ && typeDefAddr < globalMetadataEnd_) {
        auto stringIndex = mem_.ReadU32(typeDefAddr);
        
        
        
        auto stringTableOff = mem_.ReadU32(globalMetadataStart_ + offsets_.stringOffset);
        if (stringIndex && stringTableOff) {
            uint64_t strAddr = globalMetadataStart_ + *stringTableOff + *stringIndex;
            if (strAddr < globalMetadataEnd_) {
                std::string s = mem_.ReadCString(strAddr, 128);
                if (!s.empty()) return s;
            }
        }
    } else if (typeDefAddr >= 0x10000) {
        
        auto namePtr = ReadPtr(typeDefAddr + offsets_.ClassApiNameOffset);
        if (namePtr && *namePtr >= 0x10000) {
            std::string s = mem_.ReadCString(FixValue(*namePtr), 128);
            if (!s.empty()) return s;
        }
    }

    return "Unknown";
}
