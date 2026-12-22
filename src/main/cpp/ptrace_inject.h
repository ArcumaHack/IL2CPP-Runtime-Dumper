#pragma once
#include <string>
#include <sys/types.h>
#include "memory_io.h"












bool PtraceInjectLibrary(MemoryIO& mem, pid_t pid, const std::string& soPath, std::string& error,
                         const std::string& channelDir = std::string());
