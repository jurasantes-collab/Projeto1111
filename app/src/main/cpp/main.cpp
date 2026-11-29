#include <android/log.h>
#include <sys/system_properties.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <cstring>
#include <vector>
#include <string>
#include <algorithm>
#include <cctype>
#include <map>
#include <cstdio>

#include "zygisk.hpp"
#include "json/single_include/nlohmann/json.hpp"
#include "dobby.h"
// #include "SelfRemap.h"

#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, "TFIX/Native", __VA_ARGS__)

#define DEX_FILE_PATH "/data/adb/modules/targetedfix/classes.dex"
#define PROP_FILE_PATH "/data/adb/modules/targetedfix/config/fix.prop"
#define JSON_FILE_PATH "/data/adb/modules/targetedfix/config/fix.json"
#define TARGET_LIST_PATH "/data/adb/modules/targetedfix/config/target.txt"

static int verboseLogs = 0;
static int spoofBuild = 1;
static int spoofProps = 1;
static int spoofProvider = 0;
static int spoofSignature = 0;

static std::map<std::string, std::string> jsonProps;

typedef void (*T_Callback)(void *, const char *, const char *, uint32_t);

static std::map<void *, T_Callback> callbacks;

namespace {

template <size_t N>
struct ObfStr {
    char data[N]{};
    char key = 0x5A;

    constexpr ObfStr(const char (&str)[N], char k = 0x5A) : key(k) {
        for (size_t i = 0; i < N; ++i) {
            data[i] = static_cast<char>(str[i] ^ k);
        }
    }

    std::string decode() const {
        std::string out(N > 0 ? N - 1 : 0, '\0');
        for (size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<char>(data[i] ^ key);
        }
        return out;
    }
};

template <size_t N>
constexpr auto makeObf(const char (&str)[N], char k = 0x5A) {
    return ObfStr<N>(str, k);
}

constexpr auto kBlockedPath = makeObf("/data/adb");
constexpr auto kFullModSoPath = makeObf("/data/adb/modules/targetedfix/zygisk/armeabi-v7a");
constexpr auto kModFolderPath = makeObf("/data/adb/modules/targetedfix");

bool isBlockedPath(const char *path) {
    if (!path) return false;
    const std::string blocked = kBlockedPath.decode();
    return std::strstr(path, blocked.c_str()) != nullptr;
}

bool isMapsPath(const char *path) {
    if (!path) return false;
    if (std::strcmp(path, "/proc/self/maps") == 0 ||
        std::strcmp(path, "/proc/self/smaps") == 0) {
        return true;
    }
    if (std::strstr(path, "/proc/self/task/") != nullptr &&
        (std::strstr(path, "/maps") != nullptr || std::strstr(path, "/smaps") != nullptr)) {
        return true;
    }
    return false;
}

int createMemFd(const char *name) {
#ifdef __NR_memfd_create
    long fd = syscall(__NR_memfd_create, name, 0);
    if (fd >= 0) return static_cast<int>(fd);
#endif
    return -1;
}

int createFilteredMapsFd(int origFd) {
    if (origFd < 0) return -1;

    FILE *fp = fdopen(origFd, "r");
    if (!fp) {
        close(origFd);
        return -1;
    }

    int memFd = createMemFd("jit-cache");
    if (memFd < 0) {
        fclose(fp);
        return -1;
    }

    const std::string fullSo = kFullModSoPath.decode();
    const std::string modFolder = kModFolderPath.decode();

    char line[1024];
    while (fgets(line, sizeof(line), fp) != nullptr) {
        if (std::strstr(line, fullSo.c_str()) != nullptr ||
            std::strstr(line, modFolder.c_str()) != nullptr) {
            continue;
        }
        size_t len = std::strlen(line);
        size_t written = 0;
        while (written < len) {
            ssize_t n = write(memFd, line + written, len - written);
            if (n <= 0) break;
            written += static_cast<size_t>(n);
        }
    }

    fclose(fp);
    lseek(memFd, 0, SEEK_SET);
    return memFd;
}

int (*orig_openat)(int dirfd, const char *pathname, int flags, mode_t mode) = nullptr;
int fake_openat(int dirfd, const char *pathname, int flags, mode_t mode) {
    if (isBlockedPath(pathname)) {
        errno = ENOENT;
        return -1;
    }
    if (!orig_openat) {
        errno = ENOENT;
        return -1;
    }
    int fd = orig_openat(dirfd, pathname, flags, mode);
    if (fd >= 0 && isMapsPath(pathname)) {
        int filtered = createFilteredMapsFd(fd);
        if (filtered >= 0) {
            return filtered;
        }
    }
    return fd;
}

int (*orig_faccessat)(int dirfd, const char *pathname, int mode, int flags) = nullptr;
int fake_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    if (isBlockedPath(pathname)) {
        errno = ENOENT;
        return -1;
    }
    if (!orig_faccessat) {
        errno = ENOENT;
        return -1;
    }
    return orig_faccessat(dirfd, pathname, mode, flags);
}

int (*orig_fstatat)(int dirfd, const char *pathname, struct stat *statbuf, int flags) = nullptr;
int fake_fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    if (isBlockedPath(pathname)) {
        errno = ENOENT;
        return -1;
    }
    if (!orig_fstatat) {
        errno = ENOENT;
        return -1;
    }
    return orig_fstatat(dirfd, pathname, statbuf, flags);
}

void doPathHideHook() {
    void *sym_openat = DobbySymbolResolver(nullptr, "openat");
    if (sym_openat) {
        if (DobbyHook(sym_openat, reinterpret_cast<dobby_dummy_func_t>(fake_openat),
                      reinterpret_cast<dobby_dummy_func_t *>(&orig_openat)) == 0) {
            LOGD("Hooked openat at %p", sym_openat);
        }
    }

    void *sym_faccessat = DobbySymbolResolver(nullptr, "faccessat");
    if (sym_faccessat) {
        if (DobbyHook(sym_faccessat, reinterpret_cast<dobby_dummy_func_t>(fake_faccessat),
                      reinterpret_cast<dobby_dummy_func_t *>(&orig_faccessat)) == 0) {
            LOGD("Hooked faccessat at %p", sym_faccessat);
        }
    }

    void *sym_fstatat = DobbySymbolResolver(nullptr, "fstatat");
    if (!sym_fstatat) {
        sym_fstatat = DobbySymbolResolver(nullptr, "fstatat64");
    }
    if (sym_fstatat) {
        if (DobbyHook(sym_fstatat, reinterpret_cast<dobby_dummy_func_t>(fake_fstatat),
                      reinterpret_cast<dobby_dummy_func_t *>(&orig_fstatat)) == 0) {
            LOGD("Hooked fstatat at %p", sym_fstatat);
        }
    }
}

} // namespace

static void modify_callback(void *cookie, const char *name, const char *value, uint32_t serial) {
    if (cookie == nullptr || name == nullptr || value == nullptr || !callbacks.contains(cookie)) return;

    const char *oldValue = value;

    std::string prop(name);

    if (jsonProps.count(prop)) {
        value = jsonProps[prop].c_str();
    } else {
        for (const auto &p: jsonProps) {
            if (p.first.starts_with("*") && prop.ends_with(p.first.substr(1))) {
                value = p.second.c_str();
                break;
            }
        }
    }

    if (oldValue == value) {
        if (verboseLogs > 99) LOGD("[%s]: %s (unchanged)", name, oldValue);
    } else {
        LOGD("[%s]: %s -> %s", name, oldValue, value);
    }

    return callbacks[cookie](cookie, name, value, serial);
}

static void (*o_system_property_read_callback)(const prop_info *, T_Callback, void *);

static void my_system_property_read_callback(const prop_info *pi, T_Callback callback, void *cookie) {
    if (pi == nullptr || callback == nullptr || cookie == nullptr) {
        return o_system_property_read_callback(pi, callback, cookie);
    }
    callbacks[cookie] = callback;
    return o_system_property_read_callback(pi, modify_callback, cookie);
}

static void doHook() {
    void *handle = DobbySymbolResolver(nullptr, "__system_property_read_callback");
    if (handle == nullptr) {
        LOGD("Couldn't find '__system_property_read_callback' handle");
        return;
    }
    LOGD("Found '__system_property_read_callback' handle at %p", handle);
    DobbyHook(handle, reinterpret_cast<dobby_dummy_func_t>(my_system_property_read_callback),
        reinterpret_cast<dobby_dummy_func_t *>(&o_system_property_read_callback));
}

static void setFieldNative(JNIEnv *env, jclass /* clazz_EntryPoint */, jclass targetClass, jobject fieldObj, jstring typeObj, jobject valueObj) {
    if (!targetClass || !fieldObj || !typeObj) return;

    jfieldID fieldID = env->FromReflectedField(fieldObj);
    if (!fieldID) return;

    const char *typeName = env->GetStringUTFChars(typeObj, nullptr);

    if (strcmp(typeName, "java.lang.String") == 0) {
        env->SetStaticObjectField(targetClass, fieldID, valueObj);
    } else if (strcmp(typeName, "int") == 0) {
        jclass intClass = env->FindClass("java/lang/Integer");
        jmethodID intValue = env->GetMethodID(intClass, "intValue", "()I");
        jint val = env->CallIntMethod(valueObj, intValue);
        env->SetStaticIntField(targetClass, fieldID, val);
    } else if (strcmp(typeName, "long") == 0) {
        jclass longClass = env->FindClass("java/lang/Long");
        jmethodID longValue = env->GetMethodID(longClass, "longValue", "()J");
        jlong val = env->CallLongMethod(valueObj, longValue);
        env->SetStaticLongField(targetClass, fieldID, val);
    } else if (strcmp(typeName, "boolean") == 0) {
        jclass boolClass = env->FindClass("java/lang/Boolean");
        jmethodID booleanValue = env->GetMethodID(boolClass, "booleanValue", "()Z");
        jboolean val = env->CallBooleanMethod(valueObj, booleanValue);
        env->SetStaticBooleanField(targetClass, fieldID, val);
    } else if (strcmp(typeName, "[Ljava.lang.String;") == 0) {
        env->SetStaticObjectField(targetClass, fieldID, valueObj);
    }

    env->ReleaseStringUTFChars(typeObj, typeName);
}

class TargetedFix : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        bool shouldSpoof = false;

        auto rawProcess = env->GetStringUTFChars(args->nice_name, nullptr);
        auto rawDir = env->GetStringUTFChars(args->app_data_dir, nullptr);

        if (rawDir == nullptr) {
            env->ReleaseStringUTFChars(args->nice_name, rawProcess);
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        pkgName = rawProcess;
        std::string_view process(rawProcess);

        long dexSize = 0, jsonSize = 0, targetSize = 0;

        int fd = api->connectCompanion();

        std::string processStr(process);
        long processSize = processStr.size();
        write(fd, &processSize, sizeof(long));
        write(fd, processStr.data(), processSize);

        read(fd, &dexSize, sizeof(long));
        read(fd, &jsonSize, sizeof(long));
        read(fd, &targetSize, sizeof(long));

        if (dexSize < 1 || jsonSize < 1) {
            close(fd);
            LOGD("Couldn't read required files");
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        dexVector.resize(dexSize);
        read(fd, dexVector.data(), dexSize);

        jsonVector.resize(jsonSize);
        read(fd, jsonVector.data(), jsonSize);

        targetVector.resize(targetSize);
        read(fd, targetVector.data(), targetSize);

        close(fd);

        parseTargetVector();

        if (isTargetPackage(process)) {
            shouldSpoof = true;
        }

        env->ReleaseStringUTFChars(args->nice_name, rawProcess);
        env->ReleaseStringUTFChars(args->app_data_dir, rawDir);

        if (!shouldSpoof) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);

        std::string configString(jsonVector.cbegin(), jsonVector.cend());
        jsonVector.clear();

        if (!nlohmann::json::accept(configString, true)) {
            LOGD("Converting config from prop format to JSON format");

            configString.erase(std::remove(configString.begin(), configString.end(), '\r'), configString.end());

            std::string jsonString = "{";
            char propDelimiter = '=';
            char commentDelimiter = '#';
            size_t beginPos = 0, endPos = 0;
            while ((endPos = configString.find('\n', beginPos)) != std::string::npos) {
                std::string line = configString.substr(beginPos, endPos - beginPos);
                beginPos = endPos + 1;
                if (line.empty() || line[0] == '#') continue;
                std::string name, value;
                size_t propDelimiterPos = line.find(propDelimiter);
                if (propDelimiterPos != std::string::npos) {
                    name = line.substr(0, propDelimiterPos);
                    value = line.substr(propDelimiterPos + 1);
                } else {
                    LOGD("Invalid prop entry, skipping");
                    continue;
                }
                size_t commentDelimiterPos = value.find(commentDelimiter);
                if (commentDelimiterPos != std::string::npos) {
                    value = value.substr(0, commentDelimiterPos);
                    size_t lastPos = value.find_last_not_of(" ");
                    if (lastPos != std::string::npos) value.resize(lastPos + 1);
                }
                if (!name.empty()) {
                    jsonString += "\n\"" + name + "\": \"" + value + "\",";
                }
            }
            if (jsonString.back() == ',') jsonString.pop_back();
            jsonString += "\n}\n";

            configString = jsonString;
        }

        json = nlohmann::json::parse(configString, nullptr, false, true);
        configString.clear();
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override {
        if (dexVector.empty() || json.empty()) return;

        readJson();

        doPathHideHook();
        if (spoofProps > 0) doHook();
        // Isolado temporariamente para testar se o SIGSEGV em 0xf7644000 vem do classes.dex
        // if (spoofBuild + spoofProvider + spoofSignature > 0) inject();

        dexVector.clear();
        json.clear();
        targetVector.clear();
        targetPackages.clear();

        // Mantido desativado para evitar SIGSEGV (SEGV_ACCERR) em 0xf7644000
        // SelfRemap::RemapByFilter("/data/adb/modules", "targetedfix");
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *args) override {
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    std::vector<char> dexVector;
    std::vector<char> jsonVector;
    std::vector<char> targetVector;
    nlohmann::json json;
    std::string pkgName;
    std::vector<std::string> targetPackages;

    void parseTargetVector() {
        if (targetVector.empty()) return;

        size_t start = 0;
        size_t totalSize = targetVector.size();

        for (size_t i = 0; i <= totalSize; ++i) {
            if (i == totalSize || targetVector[i] == '\n') {
                processLineFromVector(start, i);
                start = i + 1;
            }
        }
    }

    void processLineFromVector(size_t lineStart, size_t lineEnd) {
        size_t start = lineStart;

        while (start < lineEnd && (std::isspace((unsigned char)targetVector[start]) || targetVector[start] == '\r')) {
            start++;
        }

        if (start >= lineEnd || targetVector[start] == '#') return;

        size_t end = lineEnd;

        while (end > start && (std::isspace((unsigned char)targetVector[end - 1]) || targetVector[end - 1] == '\r')) {
            end--;
        }

        if (start < end) {
            targetPackages.emplace_back(targetVector.data() + start, end - start);
        }
    }

    bool isTargetPackage(std::string_view process) {
        std::string processStr(process);
        for (const auto &pkg : targetPackages) {
            if (pkg == processStr) {
                return true;
            }
        }
        return false;
    }

    void readJson() {
        LOGD("JSON contains %d keys!", static_cast<int>(json.size()));

        if (json.contains("verboseLogs")) {
            if (!json["verboseLogs"].is_null() && json["verboseLogs"].is_string() && json["verboseLogs"] != "") {
                verboseLogs = stoi(json["verboseLogs"].get<std::string>());
                if (verboseLogs > 0) LOGD("Verbose logging (level %d) enabled!", verboseLogs);
            } else {
                LOGD("Error parsing verboseLogs!");
            }
            json.erase("verboseLogs");
        }

        if (json.contains("spoofBuild")) {
            if (!json["spoofBuild"].is_null() && json["spoofBuild"].is_string() && json["spoofBuild"] != "") {
                spoofBuild = stoi(json["spoofBuild"].get<std::string>());
                if (verboseLogs > 0) LOGD("Spoofing Build Fields %s!", (spoofBuild > 0) ? "enabled" : "disabled");
            } else {
                LOGD("Error parsing spoofBuild!");
            }
            json.erase("spoofBuild");
        }
        if (json.contains("spoofProps")) {
            if (!json["spoofProps"].is_null() && json["spoofProps"].is_string() && json["spoofProps"] != "") {
                spoofProps = stoi(json["spoofProps"].get<std::string>());
                if (verboseLogs > 0) LOGD("Spoofing System Properties %s!", (spoofProps > 0) ? "enabled" : "disabled");
            } else {
                LOGD("Error parsing spoofProps!");
            }
            json.erase("spoofProps");
        }
        if (json.contains("spoofProvider")) {
            if (!json["spoofProvider"].is_null() && json["spoofProvider"].is_string() && json["spoofProvider"] != "") {
                spoofProvider = stoi(json["spoofProvider"].get<std::string>());
                if (verboseLogs > 0) LOGD("Spoofing Keystore Provider %s!", (spoofProvider > 0) ? "enabled" : "disabled");
            } else {
                LOGD("Error parsing spoofProvider!");
            }
            json.erase("spoofProvider");
        }
        if (json.contains("spoofSignature")) {
            if (!json["spoofSignature"].is_null() && json["spoofSignature"].is_string() && json["spoofSignature"] != "") {
                spoofSignature = stoi(json["spoofSignature"].get<std::string>());
                if (verboseLogs > 0) LOGD("Spoofing ROM Signature %s!", (spoofSignature > 0) ? "enabled" : "disabled");
            } else {
                LOGD("Error parsing spoofSignature!");
            }
            json.erase("spoofSignature");
        }

        std::vector<std::string> eraseKeys;
        for (auto &jsonList: json.items()) {
            if (verboseLogs > 1) LOGD("Parsing %s", jsonList.key().c_str());
            if (jsonList.key().find_first_of("*.") != std::string::npos) {
                if (!jsonList.value().is_null() && jsonList.value().is_string()) {
                    if (jsonList.value() == "") {
                        if (verboseLogs > 0) LOGD("Adding '%s' to properties list as clear command (value: \"\")", jsonList.key().c_str());
                        jsonProps[jsonList.key()] = "";
                    } else {
                        if (verboseLogs > 0) LOGD("Adding '%s' to properties list", jsonList.key().c_str());
                        jsonProps[jsonList.key()] = jsonList.value();
                    }
                } else {
                    LOGD("Error parsing %s!", jsonList.key().c_str());
                }
                eraseKeys.push_back(jsonList.key());
            }
        }
        for (auto key: eraseKeys) {
            if (json.contains(key)) json.erase(key);
        }
    }

    void inject() {
        const char* niceName = "APP";

        LOGD("JNI %s: Getting system classloader", niceName);
        auto clClass = env->FindClass("java/lang/ClassLoader");
        auto getSystemClassLoader = env->GetStaticMethodID(clClass, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
        auto systemClassLoader = env->CallStaticObjectMethod(clClass, getSystemClassLoader);

        LOGD("JNI %s: Creating module classloader", niceName);
        auto dexClClass = env->FindClass("dalvik/system/InMemoryDexClassLoader");
        auto dexClInit = env->GetMethodID(dexClClass, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
        auto buffer = env->NewDirectByteBuffer(dexVector.data(), static_cast<jlong>(dexVector.size()));
        auto dexCl = env->NewObject(dexClClass, dexClInit, buffer, systemClassLoader);

        LOGD("JNI %s: Loading module class", niceName);
        auto loadClass = env->GetMethodID(clClass, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
        const char* className = "es.chiteroman.playintegrityfix.EntryPoint";
        auto entryClassName = env->NewStringUTF(className);
        auto entryClassObj = env->CallObjectMethod(dexCl, loadClass, entryClassName);

        auto entryClass = (jclass) entryClassObj;

        JNINativeMethod methods[] = {
            {"setFieldNative", "(Ljava/lang/Class;Ljava/lang/reflect/Field;Ljava/lang/String;Ljava/lang/Object;)V", (void*) setFieldNative}
        };
        env->RegisterNatives(entryClass, methods, 1);

        LOGD("JNI %s: Sending JSON", niceName);
        auto receiveJson = env->GetStaticMethodID(entryClass, "receiveJson", "(Ljava/lang/String;)V");
        auto javaStr = env->NewStringUTF(json.dump().c_str());
        env->CallStaticVoidMethod(entryClass, receiveJson, javaStr);

        LOGD("JNI %s: Calling EntryPoint.init", niceName);
        auto entryInit = env->GetStaticMethodID(entryClass, "init", "(IIII)V");
        env->CallStaticVoidMethod(entryClass, entryInit, verboseLogs, spoofBuild, spoofProvider, spoofSignature);

        env->DeleteLocalRef(javaStr);
        env->DeleteLocalRef(clClass);
        env->DeleteLocalRef(dexClClass);
        env->DeleteLocalRef(systemClassLoader);
        env->DeleteLocalRef(dexCl);
        env->DeleteLocalRef(buffer);
        env->DeleteLocalRef(entryClassName);
        env->DeleteLocalRef(entryClassObj);
    }
};

static void companion(int fd) {
    long dexSize = 0, jsonSize = 0, targetSize = 0;
    std::vector<char> dexVector, jsonVector, targetVector;

    std::string processName;
    long processSize = 0;
    read(fd, &processSize, sizeof(long));
    processName.resize(processSize);
    read(fd, processName.data(), processSize);

    std::replace(processName.begin(), processName.end(), ':', '.');

    FILE *dex = fopen(DEX_FILE_PATH, "rb");

    if (dex) {
        fseek(dex, 0, SEEK_END);
        dexSize = ftell(dex);
        fseek(dex, 0, SEEK_SET);

        dexVector.resize(dexSize);
        fread(dexVector.data(), 1, dexSize, dex);

        fclose(dex);
    }

    FILE *json = nullptr;

    std::string customPropPath = "/data/adb/modules/targetedfix/config/" + processName + ".prop";
    json = fopen(customPropPath.c_str(), "r");

    if (!json) {
        std::string customJsonPath = "/data/adb/modules/targetedfix/config/" + processName + ".json";
        json = fopen(customJsonPath.c_str(), "r");
    }

    if (!json) {
        json = fopen(PROP_FILE_PATH, "r");
    }

    if (!json) {
        json = fopen(JSON_FILE_PATH, "r");
    }

    if (json) {
        fseek(json, 0, SEEK_END);
        jsonSize = ftell(json);
        fseek(json, 0, SEEK_SET);

        jsonVector.resize(jsonSize);
        fread(jsonVector.data(), 1, jsonSize, json);

        fclose(json);
    }

    FILE *target = fopen(TARGET_LIST_PATH, "r");
    if (target) {
        fseek(target, 0, SEEK_END);
        targetSize = ftell(target);
        fseek(target, 0, SEEK_SET);

        targetVector.resize(targetSize);
        fread(targetVector.data(), 1, targetSize, target);

        fclose(target);
    }

    write(fd, &dexSize, sizeof(long));
    write(fd, &jsonSize, sizeof(long));
    write(fd, &targetSize, sizeof(long));

    write(fd, dexVector.data(), dexSize);
    write(fd, jsonVector.data(), jsonSize);
    write(fd, targetVector.data(), targetSize);
}

REGISTER_ZYGISK_MODULE(TargetedFix)

REGISTER_ZYGISK_COMPANION(companion)
