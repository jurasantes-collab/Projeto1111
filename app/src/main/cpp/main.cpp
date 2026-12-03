#include <android/log.h>
#include <sys/system_properties.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <errno.h>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include <algorithm>
#include <cctype>
#include <map>
#include <cstdio>
#include <mutex>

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

// Configuracoes de simulacao de GPU, Kernel, RAM e Armazenamento
static int spoofGpu = 0;
static std::string gGpuVendor = "";
static std::string gGpuRenderer = "";

static int spoofKernel = 0;
static std::string gKernelRelease = "";
static std::string gKernelVersion = "";
static std::string gProcVersion = "";

static int spoofRam = 0;
static long gRamTotalKb = 0;
static long gRamAvailKb = 0;

static int spoofStorage = 0;
static long gStorageTotalGb = 0;
static long gStorageFreeGb = 0;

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

bool isMeminfoPath(const char *path) {
    return path && std::strcmp(path, "/proc/meminfo") == 0;
}

bool isProcVersionPath(const char *path) {
    return path && std::strcmp(path, "/proc/version") == 0;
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

int createFakeMeminfoFd() {
    if (gRamTotalKb <= 0) return -1;

    int memFd = createMemFd("meminfo-cache");
    if (memFd < 0) return -1;

    long availKb = (gRamAvailKb > 0) ? std::min(gRamAvailKb, gRamTotalKb) : (gRamTotalKb / 2);
    long freeKb = std::max(65536L, availKb / 3);
    long buffersKb = std::max(16384L, gRamTotalKb / 64);
    long cachedKb = std::max(32768L, availKb - freeKb);

    char buf[1024];
    int len = std::snprintf(
        buf, sizeof(buf),
        "MemTotal:       %8ld kB\n"
        "MemFree:        %8ld kB\n"
        "MemAvailable:   %8ld kB\n"
        "Buffers:        %8ld kB\n"
        "Cached:         %8ld kB\n"
        "SwapCached:            0 kB\n"
        "SwapTotal:             0 kB\n"
        "SwapFree:              0 kB\n",
        gRamTotalKb, freeKb, availKb, buffersKb, cachedKb
    );

    if (len > 0) {
        write(memFd, buf, static_cast<size_t>(len));
        lseek(memFd, 0, SEEK_SET);
    }
    return memFd;
}

int createFakeProcVersionFd() {
    if (gProcVersion.empty()) return -1;

    int memFd = createMemFd("version-cache");
    if (memFd < 0) return -1;

    std::string line = gProcVersion + "\n";
    write(memFd, line.data(), line.size());
    lseek(memFd, 0, SEEK_SET);
    return memFd;
}

// --- Hooks de filesystem (/data/adb, maps, meminfo, version) ---

int (*orig_openat)(int dirfd, const char *pathname, int flags, mode_t mode) = nullptr;
int fake_openat(int dirfd, const char *pathname, int flags, mode_t mode) {
    if (isBlockedPath(pathname)) {
        errno = ENOENT;
        return -1;
    }

    if (spoofRam > 0 && isMeminfoPath(pathname)) {
        int fakeFd = createFakeMeminfoFd();
        if (fakeFd >= 0) {
            if (verboseLogs > 1) LOGD("Spoofed /proc/meminfo (MemTotal=%ld kB)", gRamTotalKb);
            return fakeFd;
        }
    }

    if (spoofKernel > 0 && isProcVersionPath(pathname)) {
        int fakeFd = createFakeProcVersionFd();
        if (fakeFd >= 0) {
            if (verboseLogs > 1) LOGD("Spoofed /proc/version");
            return fakeFd;
        }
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

// --- Hooks de Kernel (uname) ---

int (*orig_uname)(struct utsname *buf) = nullptr;
int fake_uname(struct utsname *buf) {
    int res = orig_uname ? orig_uname(buf) : -1;
    if (res == 0 && buf && spoofKernel > 0) {
        if (!gKernelRelease.empty()) {
            std::strncpy(buf->release, gKernelRelease.c_str(), sizeof(buf->release) - 1);
            buf->release[sizeof(buf->release) - 1] = '\0';
        }
        if (!gKernelVersion.empty()) {
            std::strncpy(buf->version, gKernelVersion.c_str(), sizeof(buf->version) - 1);
            buf->version[sizeof(buf->version) - 1] = '\0';
        }
        if (verboseLogs > 1) LOGD("Spoofed uname: release=%s", buf->release);
    }
    return res;
}

// --- Hooks de RAM (sysinfo) ---

int (*orig_sysinfo)(struct sysinfo *info) = nullptr;
int fake_sysinfo(struct sysinfo *info) {
    int res = orig_sysinfo ? orig_sysinfo(info) : -1;
    if (res == 0 && info && spoofRam > 0 && gRamTotalKb > 0) {
        unsigned long unit = info->mem_unit ? info->mem_unit : 1;
        unsigned long long totalBytes = static_cast<unsigned long long>(gRamTotalKb) * 1024ULL;
        long availKb = (gRamAvailKb > 0) ? std::min(gRamAvailKb, gRamTotalKb) : (gRamTotalKb / 2);
        unsigned long long freeBytes = static_cast<unsigned long long>(availKb) * 1024ULL;

        info->totalram = static_cast<unsigned long>(totalBytes / unit);
        info->freeram = static_cast<unsigned long>(freeBytes / unit);
        if (verboseLogs > 1) LOGD("Spoofed sysinfo: totalram=%lu", info->totalram);
    }
    return res;
}

// --- Hooks de Armazenamento Interno (statvfs / statvfs64) ---

void applyStorageSpoof(const char *path, struct statvfs *buf) {
    if (!buf || !path || spoofStorage <= 0 || gStorageTotalGb <= 0) return;

    if (std::strncmp(path, "/data", 5) == 0 ||
        std::strncmp(path, "/storage", 8) == 0 ||
        std::strncmp(path, "/sdcard", 7) == 0 ||
        std::strncmp(path, "/mnt/user", 9) == 0) {
        unsigned long frsize = buf->f_frsize ? buf->f_frsize : (buf->f_bsize ? buf->f_bsize : 4096);
        unsigned long long totalBytes = static_cast<unsigned long long>(gStorageTotalGb) * 1024ULL * 1024ULL * 1024ULL;
        long freeGb = (gStorageFreeGb > 0) ? std::min(gStorageFreeGb, gStorageTotalGb) : (gStorageTotalGb / 2);
        unsigned long long freeBytes = static_cast<unsigned long long>(freeGb) * 1024ULL * 1024ULL * 1024ULL;

        buf->f_frsize = frsize;
        buf->f_bsize = frsize;
        buf->f_blocks = static_cast<fsblkcnt_t>(totalBytes / frsize);
        buf->f_bfree = static_cast<fsblkcnt_t>(freeBytes / frsize);
        buf->f_bavail = buf->f_bfree;
        if (verboseLogs > 1) LOGD("Spoofed statvfs(%s): %ld GB total / %ld GB free", path, gStorageTotalGb, freeGb);
    }
}

int (*orig_statvfs)(const char *path, struct statvfs *buf) = nullptr;
int fake_statvfs(const char *path, struct statvfs *buf) {
    int res = orig_statvfs ? orig_statvfs(path, buf) : -1;
    if (res == 0) applyStorageSpoof(path, buf);
    return res;
}

int (*orig_statvfs64)(const char *path, struct statvfs64 *buf) = nullptr;
int fake_statvfs64(const char *path, struct statvfs64 *buf) {
    int res = orig_statvfs64 ? orig_statvfs64(path, buf) : -1;
    if (res == 0 && buf && path && spoofStorage > 0 && gStorageTotalGb > 0) {
        if (std::strncmp(path, "/data", 5) == 0 ||
            std::strncmp(path, "/storage", 8) == 0 ||
            std::strncmp(path, "/sdcard", 7) == 0 ||
            std::strncmp(path, "/mnt/user", 9) == 0) {
            unsigned long frsize = buf->f_frsize ? buf->f_frsize : (buf->f_bsize ? buf->f_bsize : 4096);
            unsigned long long totalBytes = static_cast<unsigned long long>(gStorageTotalGb) * 1024ULL * 1024ULL * 1024ULL;
            long freeGb = (gStorageFreeGb > 0) ? std::min(gStorageFreeGb, gStorageTotalGb) : (gStorageTotalGb / 2);
            unsigned long long freeBytes = static_cast<unsigned long long>(freeGb) * 1024ULL * 1024ULL * 1024ULL;

            buf->f_frsize = frsize;
            buf->f_bsize = frsize;
            buf->f_blocks = static_cast<fsblkcnt64_t>(totalBytes / frsize);
            buf->f_bfree = static_cast<fsblkcnt64_t>(freeBytes / frsize);
            buf->f_bavail = buf->f_bfree;
        }
    }
    return res;
}

// --- Hooks de GPU (glGetString em libGLESv2.so) ---

constexpr unsigned int kGlVendor = 0x1F00;
constexpr unsigned int kGlRenderer = 0x1F01;

static std::mutex gGlesMutex;
static bool gGlesHooked = false;

const unsigned char *(*orig_glGetString)(unsigned int name) = nullptr;
const unsigned char *fake_glGetString(unsigned int name) {
    if (spoofGpu > 0) {
        if (name == kGlVendor && !gGpuVendor.empty()) {
            return reinterpret_cast<const unsigned char *>(gGpuVendor.c_str());
        }
        if (name == kGlRenderer && !gGpuRenderer.empty()) {
            return reinterpret_cast<const unsigned char *>(gGpuRenderer.c_str());
        }
    }
    return orig_glGetString ? orig_glGetString(name) : nullptr;
}

void tryHookGles() {
    if (spoofGpu <= 0) return;
    std::lock_guard<std::mutex> lock(gGlesMutex);
    if (gGlesHooked) return;

    void *sym = DobbySymbolResolver("libGLESv2.so", "glGetString");
    if (!sym) {
        sym = DobbySymbolResolver("libGLESv1_CM.so", "glGetString");
    }
    if (sym) {
        if (DobbyHook(sym, reinterpret_cast<dobby_dummy_func_t>(fake_glGetString),
                      reinterpret_cast<dobby_dummy_func_t *>(&orig_glGetString)) == 0) {
            gGlesHooked = true;
            LOGD("Hooked glGetString at %p (%s / %s)", sym, gGpuVendor.c_str(), gGpuRenderer.c_str());
        }
    }
}

void *(*orig_dlopen)(const char *filename, int flags) = nullptr;
void *fake_dlopen(const char *filename, int flags) {
    void *handle = orig_dlopen ? orig_dlopen(filename, flags) : nullptr;
    if (handle && filename && std::strstr(filename, "libGLES") != nullptr) {
        tryHookGles();
    }
    return handle;
}

void *(*orig_android_dlopen_ext)(const char *filename, int flags, const void *extinfo) = nullptr;
void *fake_android_dlopen_ext(const char *filename, int flags, const void *extinfo) {
    void *handle = orig_android_dlopen_ext ? orig_android_dlopen_ext(filename, flags, extinfo) : nullptr;
    if (handle && filename && std::strstr(filename, "libGLES") != nullptr) {
        tryHookGles();
    }
    return handle;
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

void doHardwareSpoofHooks() {
    if (spoofKernel > 0) {
        void *sym_uname = DobbySymbolResolver(nullptr, "uname");
        if (sym_uname) {
            if (DobbyHook(sym_uname, reinterpret_cast<dobby_dummy_func_t>(fake_uname),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_uname)) == 0) {
                LOGD("Hooked uname at %p", sym_uname);
            }
        }
    }

    if (spoofRam > 0) {
        void *sym_sysinfo = DobbySymbolResolver(nullptr, "sysinfo");
        if (sym_sysinfo) {
            if (DobbyHook(sym_sysinfo, reinterpret_cast<dobby_dummy_func_t>(fake_sysinfo),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_sysinfo)) == 0) {
                LOGD("Hooked sysinfo at %p", sym_sysinfo);
            }
        }
    }

    if (spoofStorage > 0) {
        void *sym_statvfs = DobbySymbolResolver(nullptr, "statvfs");
        if (sym_statvfs) {
            if (DobbyHook(sym_statvfs, reinterpret_cast<dobby_dummy_func_t>(fake_statvfs),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_statvfs)) == 0) {
                LOGD("Hooked statvfs at %p", sym_statvfs);
            }
        }
        void *sym_statvfs64 = DobbySymbolResolver(nullptr, "statvfs64");
        if (sym_statvfs64) {
            if (DobbyHook(sym_statvfs64, reinterpret_cast<dobby_dummy_func_t>(fake_statvfs64),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_statvfs64)) == 0) {
                LOGD("Hooked statvfs64 at %p", sym_statvfs64);
            }
        }
    }

    if (spoofGpu > 0) {
        tryHookGles();
        if (!gGlesHooked) {
            void *sym_dlopen = DobbySymbolResolver(nullptr, "dlopen");
            if (sym_dlopen) {
                DobbyHook(sym_dlopen, reinterpret_cast<dobby_dummy_func_t>(fake_dlopen),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_dlopen));
            }
            void *sym_android_dlopen = DobbySymbolResolver(nullptr, "android_dlopen_ext");
            if (sym_android_dlopen) {
                DobbyHook(sym_android_dlopen, reinterpret_cast<dobby_dummy_func_t>(fake_android_dlopen_ext),
                          reinterpret_cast<dobby_dummy_func_t *>(&orig_android_dlopen_ext));
            }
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
        doHardwareSpoofHooks();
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

    static int parseIntKey(nlohmann::json &j, const char *key, int defaultVal) {
        int result = defaultVal;
        if (j.contains(key)) {
            if (!j[key].is_null() && j[key].is_string() && j[key] != "") {
                result = std::stoi(j[key].get<std::string>());
            }
            j.erase(key);
        }
        return result;
    }

    static long parseLongKey(nlohmann::json &j, const char *key, long defaultVal) {
        long result = defaultVal;
        if (j.contains(key)) {
            if (!j[key].is_null() && j[key].is_string() && j[key] != "") {
                result = std::stol(j[key].get<std::string>());
            }
            j.erase(key);
        }
        return result;
    }

    static std::string parseStringKey(nlohmann::json &j, const char *key, const std::string &defaultVal) {
        std::string result = defaultVal;
        if (j.contains(key)) {
            if (!j[key].is_null() && j[key].is_string()) {
                result = j[key].get<std::string>();
            }
            j.erase(key);
        }
        return result;
    }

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

        verboseLogs = parseIntKey(json, "verboseLogs", verboseLogs);
        if (verboseLogs > 0) LOGD("Verbose logging (level %d) enabled!", verboseLogs);

        spoofBuild = parseIntKey(json, "spoofBuild", spoofBuild);
        spoofProps = parseIntKey(json, "spoofProps", spoofProps);
        spoofProvider = parseIntKey(json, "spoofProvider", spoofProvider);
        spoofSignature = parseIntKey(json, "spoofSignature", spoofSignature);

        // Simulacao de GPU, Kernel, RAM e Armazenamento
        spoofGpu = parseIntKey(json, "spoofGpu", 0);
        gGpuVendor = parseStringKey(json, "gpuVendor", "");
        gGpuRenderer = parseStringKey(json, "gpuRenderer", "");

        spoofKernel = parseIntKey(json, "spoofKernel", 0);
        gKernelRelease = parseStringKey(json, "kernelRelease", "");
        gKernelVersion = parseStringKey(json, "kernelVersion", "");
        gProcVersion = parseStringKey(json, "procVersion", "");

        spoofRam = parseIntKey(json, "spoofRam", 0);
        gRamTotalKb = parseLongKey(json, "ramTotalKb", 0);
        gRamAvailKb = parseLongKey(json, "ramAvailKb", 0);

        spoofStorage = parseIntKey(json, "spoofStorage", 0);
        gStorageTotalGb = parseLongKey(json, "storageTotalGb", 0);
        gStorageFreeGb = parseLongKey(json, "storageFreeGb", 0);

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
