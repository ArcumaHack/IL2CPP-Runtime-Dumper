#include "process_list.h"
#include <dirent.h>
#include <cstdio>
#include <cstring>
#include <cctype>
#include <fcntl.h>
#include <unistd.h>

std::vector<ProcessEntry> ListProcesses() {
    std::vector<ProcessEntry> result;
    DIR* proc = opendir("/proc");
    if (!proc) return result;

    struct dirent* entry;
    while ((entry = readdir(proc)) != nullptr) {
        const char* name = entry->d_name;
        bool numeric = name[0] != '\0';
        for (const char* p = name; *p; ++p) {
            if (!isdigit(static_cast<unsigned char>(*p))) { numeric = false; break; }
        }
        if (!numeric) continue;

        pid_t pid = atoi(name);
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
        FILE* f = fopen(path, "r");
        if (!f) continue;

        char buf[256] = {0};
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        if (n == 0) continue;

        result.push_back({pid, std::string(buf)}); 
    }
    closedir(proc);
    return result;
}

pid_t FindPidByPackage(const std::string& packageName) {
    for (const auto& p : ListProcesses()) {
        if (p.cmdline == packageName) return p.pid;
    }
    return -1;
}

bool IsProcess64Bit(pid_t pid) {
    char exePath[64];
    snprintf(exePath, sizeof(exePath), "/proc/%d/exe", pid);
    int fd = open(exePath, O_RDONLY);
    if (fd >= 0) {
        unsigned char header[5];
        if (read(fd, header, 5) == 5 && header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
            close(fd);
            return header[4] == 2; 
        }
        close(fd);
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    if (!f) return true; 

    char line[512];
    bool is64 = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = strtoull(line, nullptr, 16);
        if (start > 0xFFFFFFFFULL) {
            is64 = true;
            break;
        }
    }
    fclose(f);
    return is64;
}
