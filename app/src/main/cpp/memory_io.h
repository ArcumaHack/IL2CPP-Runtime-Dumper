#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <optional>



class MemoryIO {
public:
    ~MemoryIO();

    
    bool Attach(pid_t pid);
    void Detach();

    bool IsAttached() const { return attached_; }
    pid_t Pid() const { return pid_; }
    bool IsViaPtraceAttach() const { return viaPtraceAttach_; }

    
    
    
    
    
    
    
    bool EnsurePtraceAttach();
    bool EnsurePtraceAttachStopped();

    
    
    
    
    
    
    
    void AdoptExistingPtraceAttach(pid_t pid);

    
    
    
    
    
    
    
    
    
    
    bool WriteCodeViaPtrace(uint64_t address, const void* buffer, size_t size);

    
    
    bool Read(uint64_t address, void* buffer, size_t size);
    bool Write(uint64_t address, const void* buffer, size_t size);

    
    
    size_t ReadPartial(uint64_t address, void* buffer, size_t size);

    std::optional<uint8_t>  ReadU8(uint64_t address);
    std::optional<uint16_t> ReadU16(uint64_t address);
    std::optional<uint32_t> ReadU32(uint64_t address);
    std::optional<uint64_t> ReadU64(uint64_t address);
    std::optional<float>    ReadF32(uint64_t address);
    std::optional<double>   ReadF64(uint64_t address);

    
    std::string ReadCString(uint64_t address, size_t maxLen = 1024);

    
    
    
    
    
    
    
    
    
    int AttachAllThreads();

    
    
    
    
    
    
    int AttachAllThreadsAndContinue();

    
    void ContinueAllThreads();

    
    void TrackNewThread(pid_t tid);
    const std::vector<pid_t>& GetAttachedThreads() const { return attachedThreads_; }

    
    
    
    void DetachTracedThreads();

    
    
    
    
    
    
    
    
    
    
    
    
    
    int SeizeAllThreads();

private:
    pid_t pid_ = -1;
    int memFd_ = -1;
    bool attached_ = false;
    bool viaPtraceAttach_ = false; 
    std::vector<pid_t> attachedThreads_; 

    bool ReadViaProcMem(uint64_t address, void* buffer, size_t size);
    bool ReadViaPtracePeek(uint64_t address, void* buffer, size_t size);
    bool WriteViaProcMem(uint64_t address, const void* buffer, size_t size);
    bool WriteViaPtracePoke(uint64_t address, const void* buffer, size_t size);
};
