#pragma once
#include <string>
#include <vector>
#include <sys/types.h>

struct ProcessEntry {
    pid_t pid;
    std::string cmdline; 
};



std::vector<ProcessEntry> ListProcesses();


pid_t FindPidByPackage(const std::string& packageName);




bool IsProcess64Bit(pid_t pid);
