#include "memory_io.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <cerrno>
#include <dirent.h>
#include <signal.h>
#include <sys/syscall.h>

static void DetachTracee(pid_t tid, pid_t tgid) {
    if (tid <= 0) return;
    
    
    if (ptrace(PTRACE_DETACH, tid, nullptr, 0) == 0) {
        return;
    }
    
    
    if (errno == ESRCH) {
#ifdef SYS_tgkill
        if (tgid > 0) {
            syscall(SYS_tgkill, tgid, tid, SIGSTOP);
        } else {
            kill(tid, SIGSTOP);
        }
#else
        kill(tid, SIGSTOP);
#endif
        int status = 0;
        for (int i = 0; i < 5; ++i) {
            pid_t w = waitpid(tid, &status, WNOHANG | __WALL);
            if (w == tid) break;
            usleep(1000);
        }
        ptrace(PTRACE_DETACH, tid, nullptr, 0);
    }
}

MemoryIO::~MemoryIO() {
    Detach();
}

int MemoryIO::AttachAllThreads() {
    char taskDir[64];
    snprintf(taskDir, sizeof(taskDir), "/proc/%d/task", pid_);
    DIR* dir = opendir(taskDir);
    if (!dir) return 0;

    int attachedCount = 0;
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        pid_t tid = atoi(entry->d_name);

        bool alreadyAttached = false;
        for (pid_t existing : attachedThreads_) {
            if (existing == tid) { alreadyAttached = true; break; }
        }
        if (alreadyAttached) { attachedCount++; continue; }

        if (ptrace(PTRACE_ATTACH, tid, nullptr, nullptr) == 0) {
            
            
            
            
            
            
            
            
            
            bool gotStop = false;
            for (int waited = 0; waited < 200; waited += 5) { 
                int status = 0;
                pid_t r = waitpid(tid, &status, WNOHANG | __WALL);
                if (r == tid) { gotStop = true; break; }
                if (r < 0) break; 
                usleep(5000);
            }
            if (gotStop) {
                ptrace(PTRACE_SETOPTIONS, tid, nullptr, PTRACE_O_TRACECLONE);
                
                
                
                attachedThreads_.push_back(tid);
                attachedCount++;
            } else {
                
                
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
            }
        }
        
        
    }
    closedir(dir);
    return attachedCount;
}

int MemoryIO::AttachAllThreadsAndContinue() {
    
    
    
    
    
    
    
    
    
    char taskDir[64];
    snprintf(taskDir, sizeof(taskDir), "/proc/%d/task", pid_);
    DIR* dir = opendir(taskDir);
    if (!dir) return 0;

    int attachedCount = 0;
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        pid_t tid = atoi(entry->d_name);

        bool alreadyAttached = false;
        for (pid_t existing : attachedThreads_) {
            if (existing == tid) { alreadyAttached = true; break; }
        }
        if (alreadyAttached) { attachedCount++; continue; }

        if (ptrace(PTRACE_ATTACH, tid, nullptr, nullptr) == 0) {
            bool gotStop = false;
            for (int waited = 0; waited < 200; waited += 5) { 
                int status = 0;
                pid_t r = waitpid(tid, &status, WNOHANG | __WALL);
                if (r == tid) { gotStop = true; break; }
                if (r < 0) break;
                usleep(5000);
            }
            if (gotStop) {
                ptrace(PTRACE_SETOPTIONS, tid, nullptr, PTRACE_O_TRACECLONE);
                ptrace(PTRACE_CONT, tid, nullptr, nullptr); 
                attachedThreads_.push_back(tid);
                attachedCount++;
            } else {
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
            }
        }
    }
    closedir(dir);
    return attachedCount;
}

int MemoryIO::SeizeAllThreads() {
    char taskDir[64];
    snprintf(taskDir, sizeof(taskDir), "/proc/%d/task", pid_);
    DIR* dir = opendir(taskDir);
    if (!dir) return 0;

    int seizedCount = 0;
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        pid_t tid = atoi(entry->d_name);

        bool alreadyAttached = false;
        for (pid_t existing : attachedThreads_) {
            if (existing == tid) { alreadyAttached = true; break; }
        }
        if (alreadyAttached) { seizedCount++; continue; }

        
        
        
        
        if (ptrace(PTRACE_SEIZE, tid, nullptr,
                   reinterpret_cast<void*>(static_cast<long>(PTRACE_O_TRACECLONE))) == 0) {
            attachedThreads_.push_back(tid);
            seizedCount++;
        }
        
        
        
    }
    closedir(dir);
    return seizedCount;
}

void MemoryIO::TrackNewThread(pid_t tid) {
    for (pid_t existing : attachedThreads_) {
        if (existing == tid) return;
    }
    ptrace(PTRACE_SETOPTIONS, tid, nullptr, PTRACE_O_TRACECLONE);
    attachedThreads_.push_back(tid);
}

void MemoryIO::ContinueAllThreads() {
    for (pid_t tid : attachedThreads_) {
        ptrace(PTRACE_CONT, tid, nullptr, nullptr);
    }
}

void MemoryIO::DetachTracedThreads() {
    for (pid_t tid : attachedThreads_) {
        if (tid == pid_ && viaPtraceAttach_) {
            continue;
        }
        DetachTracee(tid, pid_);
    }
    attachedThreads_.clear();
}

bool MemoryIO::Attach(pid_t pid) {
    if (attached_ || pid_ > 0 || memFd_ >= 0 || viaPtraceAttach_ || !attachedThreads_.empty()) {
        Detach();
    }
    pid_ = pid;
    viaPtraceAttach_ = false;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid_);
    memFd_ = open(path, O_RDWR);
    if (memFd_ < 0) {
        memFd_ = open(path, O_RDONLY);
    }

    if (memFd_ < 0) {
        
        
        
        
        
        
        
        
        
        
        
        
        if (ptrace(PTRACE_ATTACH, pid_, nullptr, nullptr) == 0) {
            bool gotStop = false;
            for (int waited = 0; waited < 200; waited += 5) { 
                int status = 0;
                pid_t r = waitpid(pid_, &status, WNOHANG);
                if (r == pid_) { gotStop = true; break; }
                if (r < 0) break;
                usleep(5000);
            }
            if (gotStop) {
                ptrace(PTRACE_SETOPTIONS, pid_, nullptr, PTRACE_O_TRACECLONE);
                ptrace(PTRACE_CONT, pid_, nullptr, nullptr);
                viaPtraceAttach_ = true;
            } else {
                
                
                ptrace(PTRACE_DETACH, pid_, nullptr, nullptr);
            }
        }
        memFd_ = open(path, O_RDWR);
        if (memFd_ < 0) {
            memFd_ = open(path, O_RDONLY);
        }
    }

    attached_ = (memFd_ >= 0) || viaPtraceAttach_;
    return attached_;
}

bool MemoryIO::EnsurePtraceAttach() {
    if (viaPtraceAttach_) return true; 
    if (pid_ <= 0) return false;

    if (ptrace(PTRACE_ATTACH, pid_, nullptr, nullptr) != 0) {
        return false;
    }
    bool gotStop = false;
    for (int waited = 0; waited < 200; waited += 5) { 
        int status = 0;
        pid_t r = waitpid(pid_, &status, WNOHANG);
        if (r == pid_) { gotStop = true; break; }
        if (r < 0) break;
        usleep(5000);
    }
    if (!gotStop) {
        ptrace(PTRACE_DETACH, pid_, nullptr, nullptr);
        return false;
    }
    ptrace(PTRACE_SETOPTIONS, pid_, nullptr, PTRACE_O_TRACECLONE);
    ptrace(PTRACE_CONT, pid_, nullptr, nullptr);
    viaPtraceAttach_ = true;
    return true;
}

bool MemoryIO::EnsurePtraceAttachStopped() {
    if (viaPtraceAttach_) return true; 
    if (pid_ <= 0) return false;

    if (ptrace(PTRACE_ATTACH, pid_, nullptr, nullptr) != 0) {
        return false;
    }
    bool gotStop = false;
    for (int waited = 0; waited < 200; waited += 5) {
        int status = 0;
        pid_t r = waitpid(pid_, &status, WNOHANG);
        if (r == pid_) { gotStop = true; break; }
        if (r < 0) break;
        usleep(5000);
    }
    if (!gotStop) {
        ptrace(PTRACE_DETACH, pid_, nullptr, nullptr);
        return false;
    }
    ptrace(PTRACE_SETOPTIONS, pid_, nullptr, PTRACE_O_TRACECLONE);
    
    
    
    viaPtraceAttach_ = true;
    return true;
}

void MemoryIO::AdoptExistingPtraceAttach(pid_t pid) {
    if (attached_ || pid_ > 0 || memFd_ >= 0 || viaPtraceAttach_ || !attachedThreads_.empty()) {
        Detach();
    }
    pid_ = pid;
    viaPtraceAttach_ = true; 
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid_);
    memFd_ = open(path, O_RDWR);
    if (memFd_ < 0) memFd_ = open(path, O_RDONLY);
    attached_ = true; 
}

void MemoryIO::Detach() {
    if (memFd_ >= 0) {
        close(memFd_);
        memFd_ = -1;
    }
    for (pid_t tid : attachedThreads_) {
        DetachTracee(tid, pid_);
    }
    attachedThreads_.clear();

    if (viaPtraceAttach_ && pid_ > 0) {
        DetachTracee(pid_, pid_);
        viaPtraceAttach_ = false;
    }
    attached_ = false;
    pid_ = -1;
}

bool MemoryIO::ReadViaProcMem(uint64_t address, void* buffer, size_t size) {
    if (memFd_ < 0) return false;
    ssize_t n = pread(memFd_, buffer, size, static_cast<off_t>(address));
    return n == static_cast<ssize_t>(size);
}

size_t MemoryIO::ReadPartial(uint64_t address, void* buffer, size_t size) {
    if (memFd_ >= 0) {
        ssize_t n = pread(memFd_, buffer, size, static_cast<off_t>(address));
        if (n > 0) return static_cast<size_t>(n);
        return 0;
    }
    return (size <= 256 && Read(address, buffer, size)) ? size : 0;
}

bool MemoryIO::WriteViaProcMem(uint64_t address, const void* buffer, size_t size) {
    if (memFd_ < 0) return false;
    ssize_t n = pwrite(memFd_, buffer, size, static_cast<off_t>(address));
    return n == static_cast<ssize_t>(size);
}

bool MemoryIO::ReadViaPtracePeek(uint64_t address, void* buffer, size_t size) {
    if (!viaPtraceAttach_) return false;
    auto* out = static_cast<uint8_t*>(buffer);
    size_t wordSize = sizeof(long);
    size_t done = 0;
    while (done < size) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid_, address + done, nullptr);
        if (word == -1 && errno != 0) return false;
        size_t chunk = std::min(wordSize, size - done);
        memcpy(out + done, &word, chunk);
        done += chunk;
    }
    return true;
}

bool MemoryIO::WriteViaPtracePoke(uint64_t address, const void* buffer, size_t size) {
    if (!viaPtraceAttach_) return false;
    const auto* in = static_cast<const uint8_t*>(buffer);
    size_t wordSize = sizeof(long);
    size_t done = 0;
    while (done < size) {
        long word;
        size_t chunk = std::min(wordSize, size - done);
        if (chunk < wordSize) {
            
            
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid_, address + done, nullptr);
            if (word == -1 && errno != 0) return false;
        }
        memcpy(&word, in + done, chunk);
        if (ptrace(PTRACE_POKEDATA, pid_, address + done, word) == -1) return false;
        done += chunk;
    }
    return true;
}

bool MemoryIO::WriteCodeViaPtrace(uint64_t address, const void* buffer, size_t size) {
    if (!viaPtraceAttach_) return false;
    const auto* in = static_cast<const uint8_t*>(buffer);
    const size_t wordSize = sizeof(long);
    size_t done = 0;
    while (done < size) {
        uint64_t curAddr = address + done;
        uint64_t alignedAddr = curAddr & ~(wordSize - 1);
        size_t byteOffset = curAddr - alignedAddr;
        size_t chunk = std::min(wordSize - byteOffset, size - done);

        long word = 0;
        errno = 0;
        word = ptrace(PTRACE_PEEKTEXT, pid_, alignedAddr, nullptr);
        if (word == -1 && errno != 0) return false;

        memcpy(reinterpret_cast<uint8_t*>(&word) + byteOffset, in + done, chunk);

        errno = 0;
        if (ptrace(PTRACE_POKETEXT, pid_, alignedAddr, word) == -1) return false;
        done += chunk;
    }
    return true;
}

bool MemoryIO::Read(uint64_t address, void* buffer, size_t size) {
    if (ReadViaProcMem(address, buffer, size)) return true;
    return ReadViaPtracePeek(address, buffer, size);
}

bool MemoryIO::Write(uint64_t address, const void* buffer, size_t size) {
    if (WriteViaProcMem(address, buffer, size)) return true;
    return WriteViaPtracePoke(address, buffer, size);
}

std::optional<uint8_t> MemoryIO::ReadU8(uint64_t address) {
    uint8_t v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::optional<uint16_t> MemoryIO::ReadU16(uint64_t address) {
    uint16_t v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::optional<uint32_t> MemoryIO::ReadU32(uint64_t address) {
    uint32_t v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::optional<uint64_t> MemoryIO::ReadU64(uint64_t address) {
    uint64_t v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::optional<float> MemoryIO::ReadF32(uint64_t address) {
    float v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::optional<double> MemoryIO::ReadF64(uint64_t address) {
    double v;
    if (!Read(address, &v, sizeof(v))) return std::nullopt;
    return v;
}

std::string MemoryIO::ReadCString(uint64_t address, size_t maxLen) {
    std::string result;
    result.reserve(64);
    const size_t chunkSize = 64;
    std::vector<char> chunk(chunkSize);
    for (size_t off = 0; off < maxLen; off += chunkSize) {
        size_t want = std::min(chunkSize, maxLen - off);
        if (!Read(address + off, chunk.data(), want)) break;
        for (size_t i = 0; i < want; ++i) {
            if (chunk[i] == '\0') return result;
            result.push_back(chunk[i]);
        }
    }
    return result;
}
