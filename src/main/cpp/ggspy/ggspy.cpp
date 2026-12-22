























#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <link.h>
#include <pthread.h>

namespace {

constexpr size_t kTrampolineSize = 32; 
constexpr uint8_t kBrkOpcode[4] = {0x00, 0x00, 0x20, 0xD4}; 

uint64_t g_targetAddress = 0;
uint8_t g_originalBytes[4] = {0};
uint8_t* g_trampoline = nullptr; 
int g_socketFd = -1;





constexpr const char* kSpySocketName = "ggnative_spy_socket";
pthread_mutex_t g_reportMutex = PTHREAD_MUTEX_INITIALIZER;

void ConnectToDaemon() {
    if (g_socketFd >= 0) return;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    strncpy(addr.sun_path + 1, kSpySocketName, sizeof(addr.sun_path) - 2);
    socklen_t addrLen = sizeof(addr.sun_family) + 1 + strlen(kSpySocketName);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), addrLen) != 0) {
        close(fd);
        return;
    }
    g_socketFd = fd;
}

void ReportString(const char* s, size_t len) {
    pthread_mutex_lock(&g_reportMutex);

    
    if (g_socketFd < 0) ConnectToDaemon();
    if (g_socketFd >= 0) {
        uint32_t len32 = static_cast<uint32_t>(len);
        write(g_socketFd, &len32, sizeof(len32));
        if (len > 0) write(g_socketFd, s, len);
    }

    
    FILE* f = fopen("/data/local/tmp/ggspy_strings.txt", "a");
    if (f) {
        fwrite(s, 1, len, f);
        fputc('\n', f);
        fclose(f);
    }

    pthread_mutex_unlock(&g_reportMutex);
}






extern "C" void GgSpyOnHit(uint64_t capturedX0) {
    if (capturedX0 < 0x1000) return; 
    const char* str = reinterpret_cast<const char*>(capturedX0);
    
    
    
    
    size_t len = 0;
    while (len < 256 && str[len] != '\0') ++len;
    if (len == 0 || len >= 256) return;
    ReportString(str, len);
}

struct FindLibArgs {
    const char* nameContains;
    uint64_t base;
};

int FindLibCallback(dl_phdr_info* info, size_t, void* data) {
    auto* args = static_cast<FindLibArgs*>(data);
    if (info->dlpi_name && strstr(info->dlpi_name, args->nameContains)) {
        args->base = info->dlpi_addr;
        return 1; 
    }
    return 0;
}

uint64_t FindLibBase(const char* nameContains) {
    FindLibArgs args{nameContains, 0};
    dl_iterate_phdr(FindLibCallback, &args);
    return args.base;
}




void InstallHook(uint64_t targetAddress, uint32_t originalInsn) {
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    uint32_t* stub = reinterpret_cast<uint32_t*>(g_trampoline);
    int i = 0;
    stub[i++] = 0xD10103FF; 
    stub[i++] = 0xA9000FE0; 
    stub[i++] = 0xA9017BFD; 
    
    
    {
        auto handlerAddr = reinterpret_cast<uint64_t>(&GgSpyOnHit);
        auto blAddr = reinterpret_cast<uint64_t>(&stub[i]);
        int64_t diff = static_cast<int64_t>(handlerAddr - blAddr);
        
        
        
        
        
        if (diff >= -(1 << 27) && diff < (1 << 27)) {
            uint32_t imm26 = static_cast<uint32_t>((diff >> 2) & 0x03FFFFFF);
            stub[i++] = 0x94000000 | imm26; 
        } else {
            
            stub[i++] = 0x58000050; 
            stub[i++] = 0xD63F0200; 
            stub[i++] = 0x14000003; 
            *reinterpret_cast<uint64_t*>(&stub[i]) = handlerAddr;
            i += 2;
        }
    }
    stub[i++] = 0xA9407BFD; 
    stub[i++] = 0xA9400FE0; 
    stub[i++] = 0x910103FF; 
    stub[i++] = originalInsn; 
    
    {
        uint64_t returnAddr = targetAddress + 4;
        stub[i++] = 0x58000051; 
        stub[i++] = 0xD61F0220; 
        stub[i++] = 0x00000000; 
        *reinterpret_cast<uint64_t*>(&stub[i]) = returnAddr;
        i += 2;
    }

    __builtin___clear_cache(reinterpret_cast<char*>(g_trampoline),
                             reinterpret_cast<char*>(g_trampoline) + kTrampolineSize * 4);

    
    
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) pageSize = 4096;
    uintptr_t pageStart = targetAddress & ~(pageSize - 1);
    if (mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return;

    auto* target = reinterpret_cast<uint32_t*>(targetAddress);
    uint64_t trampolineAddr = reinterpret_cast<uint64_t>(g_trampoline);
    int64_t diff = static_cast<int64_t>(trampolineAddr - targetAddress);
    if (diff >= -(1 << 27) && diff < (1 << 27)) {
        uint32_t imm26 = static_cast<uint32_t>((diff >> 2) & 0x03FFFFFF);
        *target = 0x14000000 | imm26; 
    } else {
        
        
        mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ | PROT_EXEC);
        return;
    }

    __builtin___clear_cache(reinterpret_cast<char*>(target), reinterpret_cast<char*>(target) + 4);
    mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ | PROT_EXEC);
}

void* SpyWorkerThread(void*) {
    
    
    const char* offsetStr = getenv("GGSPY_OFFSET");
    const char* libNameStr = getenv("GGSPY_LIB"); 
    if (!offsetStr || !libNameStr) return nullptr; 

    uint64_t offset = strtoull(offsetStr, nullptr, 16);
    if (offset == 0) return nullptr;

    
    
    
    
    uint64_t base = 0;
    for (int attempt = 0; attempt < 15000; ++attempt) { 
        base = FindLibBase(libNameStr);
        if (base != 0) break;
        usleep(2000); 
    }
    if (base == 0) return nullptr; 

    g_targetAddress = base + offset;

    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) pageSize = 4096;
    g_trampoline = static_cast<uint8_t*>(mmap(nullptr, pageSize,
                                                PROT_READ | PROT_WRITE | PROT_EXEC,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (g_trampoline == MAP_FAILED) { g_trampoline = nullptr; return nullptr; }

    memcpy(g_originalBytes, reinterpret_cast<void*>(g_targetAddress), 4);
    uint32_t originalInsn;
    memcpy(&originalInsn, g_originalBytes, 4);

    InstallHook(g_targetAddress, originalInsn);
    return nullptr;
}

} 

__attribute__((constructor))
static void GgSpyInit() {
    
    pthread_t th;
    pthread_create(&th, nullptr, SpyWorkerThread, nullptr);
    pthread_detach(th);
}
