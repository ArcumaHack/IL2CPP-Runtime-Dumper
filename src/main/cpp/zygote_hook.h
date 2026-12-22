#pragma once
#include <sys/types.h>
#include <string>




























class ZygoteForkCatcher {
public:
    
    
    
    
    
    
    
    static bool CatchProcessAtBirth(const std::string& packageName, int timeoutMs, pid_t& outPid,
                                     std::string& error);
};
