#include <jni.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <sstream>
#include <thread>
#include <chrono>
#include "ipc_protocol.h"






namespace {

int ConnectOnce() {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    strncpy(addr.sun_path + 1, ipc::kSocketName, sizeof(addr.sun_path) - 2);
    socklen_t addrLen = sizeof(addr.sun_family) + 1 + strlen(ipc::kSocketName);

    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), addrLen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}















int ConnectToDaemon() {
    constexpr int kMaxAttempts = 25;
    constexpr auto kRetryDelay = std::chrono::milliseconds(200);
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        int fd = ConnectOnce();
        if (fd >= 0) return fd;
        if (attempt + 1 < kMaxAttempts) std::this_thread::sleep_for(kRetryDelay);
    }
    return -1; 
}

static bool ReadLine(int fd, std::string& line) {
    line.clear();
    char c;
    bool readAny = false;
    while (true) {
        ssize_t n = read(fd, &c, 1);
        if (n <= 0) return readAny;
        readAny = true;
        if (c == '\n') return true;
        line.push_back(c);
    }
}

void WriteLine(int fd, const std::string& s) {
    std::string withNewline = s + "\n";
    write(fd, withNewline.data(), withNewline.size());
}




std::string SendCommand(const std::string& command) {
    int fd = ConnectToDaemon();
    if (fd < 0) {
        return "ERROR: cannot reach ggcore daemon — is it running? (see MainActivity.startDaemon)";
    }

    WriteLine(fd, command);

    std::string status;
    if (!ReadLine(fd, status)) {
        close(fd);
        return "ERROR: failed to read status from daemon";
    }

    if (status.rfind("ERR", 0) == 0) {
        close(fd);
        return "ERROR: " + status.substr(4);
    }

    std::ostringstream out;
    bool first = true;
    std::string line;
    while (ReadLine(fd, line)) {
        if (line == "END") break;
        if (!first) out << "\n";
        out << line;
        first = false;
    }
    close(fd);
    return out.str();
}

static std::string SanitizeUtf8(const std::string& str) {
    std::string clean;
    clean.reserve(str.size());
    size_t i = 0;
    while (i < str.size()) {
        unsigned char c = static_cast<unsigned char>(str[i]);
        if (c == '\0') {
            clean += ' ';
            i++;
        } else if (c < 0x80) {
            clean += static_cast<char>(c);
            i++;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < str.size()) {
            unsigned char c2 = static_cast<unsigned char>(str[i + 1]);
            if ((c2 & 0xC0) == 0x80 && c >= 0xC2) {
                clean += static_cast<char>(c);
                clean += static_cast<char>(c2);
                i += 2;
            } else {
                clean += '?';
                i++;
            }
        } else if ((c & 0xF0) == 0xE0 && i + 2 < str.size()) {
            unsigned char c2 = static_cast<unsigned char>(str[i + 1]);
            unsigned char c3 = static_cast<unsigned char>(str[i + 2]);
            if ((c2 & 0xC0) == 0x80 && (c3 & 0xC0) == 0x80) {
                clean += static_cast<char>(c);
                clean += static_cast<char>(c2);
                clean += static_cast<char>(c3);
                i += 3;
            } else {
                clean += '?';
                i++;
            }
        } else {
            clean += '?';
            i++;
        }
    }
    return clean;
}








static jstring SendCommandStreaming(JNIEnv* env, const std::string& command, jobject onLine) {
    jclass function1Class = env->FindClass("kotlin/jvm/functions/Function1");
    jmethodID invokeMethod = function1Class ? env->GetMethodID(function1Class, "invoke",
                                                                "(Ljava/lang/Object;)Ljava/lang/Object;") : nullptr;
    auto emit = [&](const std::string& line) {
        if (!invokeMethod) return;
        std::string clean = SanitizeUtf8(line);
        jstring jline = env->NewStringUTF(clean.c_str());
        jobject result = env->CallObjectMethod(onLine, invokeMethod, jline);
        if (result) env->DeleteLocalRef(result);
        env->DeleteLocalRef(jline);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    int fd = ConnectToDaemon();
    if (fd < 0) {
        return env->NewStringUTF("ERROR: cannot reach ggcore daemon — is it running? (see MainActivity.startDaemon)");
    }
    WriteLine(fd, command);

    std::string status;
    if (!ReadLine(fd, status)) {
        close(fd);
        return env->NewStringUTF("ERROR: failed to read status from daemon");
    }
    if (status.rfind("ERR", 0) == 0) {
        close(fd);
        std::string res = SanitizeUtf8("ERROR: " + status.substr(4));
        return env->NewStringUTF(res.c_str());
    }

    std::string line;
    bool completed = false;
    while (ReadLine(fd, line)) {
        if (line == "END") { completed = true; break; }
        emit(line);
    }
    close(fd);
    return env->NewStringUTF(completed ? "" : "ERROR: ggcore disconnected before END (possible daemon crash)");
}

} 

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeListProcesses(JNIEnv* env, jobject  ) {
    std::string res = SanitizeUtf8(SendCommand("LIST_PROCESSES"));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_ggnative_app_NativeBridge_nativeAttach(JNIEnv* env, jobject  , jint pid, jobjectArray errorOut) {
    std::string result = SendCommand("ATTACH " + std::to_string(pid));
    if (result.rfind("ERROR", 0) == 0) {
        std::string res = SanitizeUtf8(result);
        env->SetObjectArrayElement(errorOut, 0, env->NewStringUTF(res.c_str()));
        return JNI_FALSE;
    }
    return JNI_TRUE;
}






extern "C" JNIEXPORT jboolean JNICALL
Java_com_ggnative_app_NativeBridge_nativeAttachEncrypted(JNIEnv* env, jobject  , jint pid,
                                                          jstring probeClassName, jobjectArray errorOut) {
    if (!probeClassName) {
        env->SetObjectArrayElement(errorOut, 0, env->NewStringUTF("ERROR: null probeClassName"));
        return JNI_FALSE;
    }
    const char* nameChars = env->GetStringUTFChars(probeClassName, nullptr);
    if (!nameChars) {
        env->SetObjectArrayElement(errorOut, 0, env->NewStringUTF("ERROR: failed to get probeClassName"));
        return JNI_FALSE;
    }
    std::string cmd = "ATTACH_ENCRYPTED " + std::to_string(pid) + " " + std::string(nameChars);
    env->ReleaseStringUTFChars(probeClassName, nameChars);
    std::string result = SendCommand(cmd);
    if (result.rfind("ERROR", 0) == 0) {
        std::string res = SanitizeUtf8(result);
        env->SetObjectArrayElement(errorOut, 0, env->NewStringUTF(res.c_str()));
        return JNI_FALSE;
    }
    
    
    
    
    {
        std::string diag;
        size_t pos = 0;
        while (pos < result.size()) {
            size_t nl = result.find('\n', pos);
            std::string line = result.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
            if (line.rfind("[DIAG]", 0) == 0) {
                if (!diag.empty()) diag += "\n";
                diag += line;
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
        }
        if (!diag.empty()) {
            std::string san = SanitizeUtf8(diag);
            env->SetObjectArrayElement(errorOut, 0, env->NewStringUTF(san.c_str()));
        }
    }
    return JNI_TRUE;
}

extern "C" JNIEXPORT void JNICALL
Java_com_ggnative_app_NativeBridge_nativeDetach(JNIEnv*  , jobject  ) {
    SendCommand("DETACH");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeFindClass(JNIEnv* env, jobject  , jstring className) {
    if (!className) return env->NewStringUTF("");
    const char* nameChars = env->GetStringUTFChars(className, nullptr);
    if (!nameChars) return env->NewStringUTF("");
    std::string cmd = std::string("FIND_CLASS ") + nameChars;
    env->ReleaseStringUTFChars(className, nameChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeListClasses(JNIEnv* env, jobject  , jint maxResults) {
    std::string cmd = "LIST_CLASSES " + std::to_string(maxResults);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}





extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeQuickFilterNames(JNIEnv* env, jobject  , jstring spaceSeparatedNames) {
    if (!spaceSeparatedNames) return env->NewStringUTF("");
    const char* chars = env->GetStringUTFChars(spaceSeparatedNames, nullptr);
    if (!chars) return env->NewStringUTF("");
    std::string cmd = "QUICK_FILTER_NAMES " + std::string(chars);
    env->ReleaseStringUTFChars(spaceSeparatedNames, chars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}



extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeClassIndex(JNIEnv* env, jobject  , jboolean rebuild) {
    std::string res = SanitizeUtf8(SendCommand(rebuild ? "CLASS_INDEX rebuild" : "CLASS_INDEX"));
    return env->NewStringUTF(res.c_str());
}


extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeSearchMembers(JNIEnv* env, jobject  , jboolean methods,
                                                        jboolean caseSensitive, jstring image, jstring query) {
    auto str = [&](jstring s) {
        if (!s) return std::string();
        const char* c = env->GetStringUTFChars(s, nullptr);
        std::string r = c ? c : "";
        if (c) env->ReleaseStringUTFChars(s, c);
        return r;
    };
    std::string img = str(image);
    if (img.empty()) img = "*";
    std::string cmd = std::string("SEARCH_MEMBERS ") + (methods ? "m " : "f ") + (caseSensitive ? "1 " : "0 ") +
                      img + " " + str(query);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeGetMethods(JNIEnv* env, jobject  , jstring hexClassAddress) {
    if (!hexClassAddress) return env->NewStringUTF("");
    const char* addrChars = env->GetStringUTFChars(hexClassAddress, nullptr);
    if (!addrChars) return env->NewStringUTF("");
    std::string cmd = std::string("GET_METHODS ") + addrChars;
    env->ReleaseStringUTFChars(hexClassAddress, addrChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeDebugInfo(JNIEnv* env, jobject  , jstring probeClassName) {
    if (!probeClassName) return env->NewStringUTF("");
    const char* nameChars = env->GetStringUTFChars(probeClassName, nullptr);
    if (!nameChars) return env->NewStringUTF("");
    std::string cmd = std::string("DEBUG_INFO ") + nameChars;
    env->ReleaseStringUTFChars(probeClassName, nameChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeGetFields(JNIEnv* env, jobject  , jstring hexClassAddress) {
    if (!hexClassAddress) return env->NewStringUTF("");
    const char* addrChars = env->GetStringUTFChars(hexClassAddress, nullptr);
    if (!addrChars) return env->NewStringUTF("");
    std::string cmd = std::string("GET_FIELDS ") + addrChars;
    env->ReleaseStringUTFChars(hexClassAddress, addrChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeCaptureStrings(JNIEnv* env, jobject  ,
                                                         jstring hexFileOffset, jint durationSeconds) {
    if (!hexFileOffset) return env->NewStringUTF("ERROR: null offset");
    const char* offsetChars = env->GetStringUTFChars(hexFileOffset, nullptr);
    if (!offsetChars) return env->NewStringUTF("ERROR: failed to get offset string");
    std::string cmd = std::string("CAPTURE_STRINGS ") + offsetChars + " " + std::to_string(durationSeconds);
    env->ReleaseStringUTFChars(hexFileOffset, offsetChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeCaptureStringsStreaming(JNIEnv* env, jobject  ,
                                                                  jstring hexFileOffset, jint durationSeconds,
                                                                  jobject onLine) {
    if (!hexFileOffset) return env->NewStringUTF("ERROR: null offset");
    const char* offsetChars = env->GetStringUTFChars(hexFileOffset, nullptr);
    if (!offsetChars) return env->NewStringUTF("ERROR: failed to get offset string");
    std::string cmd = std::string("CAPTURE_STRINGS ") + offsetChars + " " + std::to_string(durationSeconds);
    env->ReleaseStringUTFChars(hexFileOffset, offsetChars);
    return SendCommandStreaming(env, cmd, onLine);
}







extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeLaunchAndCaptureStreaming(JNIEnv* env, jobject  ,
                                                                    jstring packageName, jstring hexFileOffset,
                                                                    jint durationSeconds, jobject onLine) {
    if (!packageName || !hexFileOffset) return env->NewStringUTF("ERROR: null argument");
    const char* pkgChars = env->GetStringUTFChars(packageName, nullptr);
    const char* offsetChars = env->GetStringUTFChars(hexFileOffset, nullptr);
    if (!pkgChars || !offsetChars) return env->NewStringUTF("ERROR: failed to get argument strings");
    std::string cmd = std::string("LAUNCH_AND_CAPTURE ") + pkgChars + " " + offsetChars + " " +
                       std::to_string(durationSeconds);
    env->ReleaseStringUTFChars(packageName, pkgChars);
    env->ReleaseStringUTFChars(hexFileOffset, offsetChars);
    return SendCommandStreaming(env, cmd, onLine);
}







extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeSpyLaunch(JNIEnv* env, jobject  ,
                                                    jstring packageName, jstring hexVaddr,
                                                    jint durationSeconds, jstring ggspySrcPath,
                                                    jobject onLine) {
    if (!packageName || !hexVaddr || !ggspySrcPath) return env->NewStringUTF("ERROR: null argument");
    const char* pkgChars = env->GetStringUTFChars(packageName, nullptr);
    const char* vaddrChars = env->GetStringUTFChars(hexVaddr, nullptr);
    const char* srcChars = env->GetStringUTFChars(ggspySrcPath, nullptr);
    if (!pkgChars || !vaddrChars || !srcChars) return env->NewStringUTF("ERROR: failed to get argument strings");
    std::string cmd = std::string("SPY_LAUNCH ") + pkgChars + " " + vaddrChars + " " +
                       std::to_string(durationSeconds) + " " + srcChars;
    env->ReleaseStringUTFChars(packageName, pkgChars);
    env->ReleaseStringUTFChars(hexVaddr, vaddrChars);
    env->ReleaseStringUTFChars(ggspySrcPath, srcChars);
    return SendCommandStreaming(env, cmd, onLine);
}








extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeDecryptMetadata(JNIEnv* env, jobject  ,
                                                          jstring packageName, jstring hexRawPtrVaddr,
                                                          jstring hexStringsPtrVaddr, jint waitMs,
                                                          jobject onLine) {
    if (!packageName || !hexRawPtrVaddr || !hexStringsPtrVaddr) return env->NewStringUTF("ERROR: null argument");
    const char* pkgChars = env->GetStringUTFChars(packageName, nullptr);
    const char* rawChars = env->GetStringUTFChars(hexRawPtrVaddr, nullptr);
    const char* strChars = env->GetStringUTFChars(hexStringsPtrVaddr, nullptr);
    if (!pkgChars || !rawChars || !strChars) return env->NewStringUTF("ERROR: failed to get argument strings");
    std::string cmd = std::string("DECRYPT_METADATA ") + pkgChars + " " + rawChars + " " + strChars + " " +
                       std::to_string(waitMs);
    env->ReleaseStringUTFChars(packageName, pkgChars);
    env->ReleaseStringUTFChars(hexRawPtrVaddr, rawChars);
    env->ReleaseStringUTFChars(hexStringsPtrVaddr, strChars);
    return SendCommandStreaming(env, cmd, onLine);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeLaunchAndCapture(JNIEnv* env, jobject  ,
                                                           jstring packageName, jstring hexFileOffset,
                                                           jint durationSeconds) {
    if (!packageName || !hexFileOffset) return env->NewStringUTF("ERROR: null argument");
    const char* pkgChars = env->GetStringUTFChars(packageName, nullptr);
    const char* offsetChars = env->GetStringUTFChars(hexFileOffset, nullptr);
    if (!pkgChars || !offsetChars) return env->NewStringUTF("ERROR: failed to get argument strings");
    std::string cmd = std::string("LAUNCH_AND_CAPTURE ") + pkgChars + " " + offsetChars + " " +
                       std::to_string(durationSeconds);
    env->ReleaseStringUTFChars(packageName, pkgChars);
    env->ReleaseStringUTFChars(hexFileOffset, offsetChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeRawCommand(JNIEnv* env, jobject  , jstring command) {
    if (!command) return env->NewStringUTF("ERROR: null command");
    const char* chars = env->GetStringUTFChars(command, nullptr);
    if (!chars) return env->NewStringUTF("ERROR: bad command");
    const std::string cmd = chars;
    env->ReleaseStringUTFChars(command, chars);
    
    if (cmd.rfind("FIND_INSTANCES ", 0) != 0 && cmd.rfind("READ_MEM ", 0) != 0 && cmd.rfind("WRITE_MEM ", 0) != 0 &&
        cmd.rfind("HK_", 0) != 0)
        return env->NewStringUTF("ERROR: command not allowed");
    return env->NewStringUTF(SanitizeUtf8(SendCommand(cmd)).c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeDumpClass(JNIEnv* env, jobject  , jstring hexClassAddress) {
    if (!hexClassAddress) return env->NewStringUTF("ERROR: null class address");
    const char* addrChars = env->GetStringUTFChars(hexClassAddress, nullptr);
    if (!addrChars) return env->NewStringUTF("ERROR: failed to get address string");
    std::string cmd = std::string("DUMP_CLASS ") + addrChars;
    env->ReleaseStringUTFChars(hexClassAddress, addrChars);
    std::string res = SanitizeUtf8(SendCommand(cmd));
    return env->NewStringUTF(res.c_str());
}





extern "C" JNIEXPORT jstring JNICALL
Java_com_ggnative_app_NativeBridge_nativeDumpAll(JNIEnv* env, jobject  ,
                                                  jstring outPath, jobject onLine) {
    std::string cmd = "DUMP_ALL";
    if (outPath) {
        const char* pathChars = env->GetStringUTFChars(outPath, nullptr);
        if (pathChars && pathChars[0] != '\0') {
            cmd += " ";
            cmd += pathChars;
        }
        if (pathChars) env->ReleaseStringUTFChars(outPath, pathChars);
    }
    return SendCommandStreaming(env, cmd, onLine);
}
