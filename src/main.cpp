#include <jni.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <link.h>
#include <elf.h>
#include <dlfcn.h>
#include <atomic>
#include <sys/types.h>
#include <sys/stat.h>
#include <android/log.h>
#include "zygisk.hpp"

// 0 = jangan sentuh GOT libdl/loader (diduga bikin Zygisk Next crash)
#define KAA_LOADER_HOOKS 0

#define TAG "KaaSpoof"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

static const char *CONFIG_PATH = "/data/adb/kaaspoof/config.txt";

typedef void (*prop_cb_t)(void *, const char *, const char *, uint32_t);

static std::map<std::string, std::string> g_props;
static std::string g_cpu_path;
static std::string g_gl_r, g_gl_v, g_vk_name;
static uint32_t g_vk_id = 0;
static bool g_freq = false;
static std::string g_freq_dir;

static int (*orig_prop_get)(const char *, char *) = nullptr;
static void (*orig_read_cb)(const void *, prop_cb_t, void *) = nullptr;
static const unsigned char *(*orig_glGetString)(unsigned int) = nullptr;
static void *(*orig_eglGetProcAddress)(const char *) = nullptr;
static void *(*orig_vkGetInstanceProcAddr)(void *, const char *) = nullptr;
static void (*orig_vkProps)(void *, void *) = nullptr;
static void (*orig_vkProps2)(void *, void *) = nullptr;
static void (*orig_vkProps2KHR)(void *, void *) = nullptr;
static int (*orig_open)(const char *, int, mode_t) = nullptr;
static int (*orig_openat)(int, const char *, int, mode_t) = nullptr;
static FILE *(*orig_fopen)(const char *, const char *) = nullptr;
static int (*orig_open_2)(const char *, int) = nullptr;
static int (*orig_openat_2)(int, const char *, int) = nullptr;
static void *(*orig_loader_dlsym)(void *, const char *, const void *) = nullptr;
static void *(*orig_loader_dlvsym)(void *, const char *, const char *, const void *) = nullptr;
static void *(*orig_loader_dlopen)(const char *, int, const void *) = nullptr;
static void *(*orig_loader_dlopen_ext)(const char *, int, const void *, const void *) = nullptr;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_seen[96][64];
static int g_seen_n = 0;

static void log_once(const char *kind, const char *what, const char *extra) {
    char key[64];
    snprintf(key, sizeof(key), "%s %s", kind, what ? what : "?");
    bool added = false;
    pthread_mutex_lock(&g_mu);
    bool found = false;
    for (int i = 0; i < g_seen_n; i++) {
        if (strcmp(g_seen[i], key) == 0) { found = true; break; }
    }
    if (!found && g_seen_n < 96) {
        strncpy(g_seen[g_seen_n], key, 63);
        g_seen[g_seen_n][63] = '\0';
        g_seen_n++;
        added = true;
    }
    pthread_mutex_unlock(&g_mu);
    if (added) LOGI("%s %s", key, extra ? extra : "");
}

static bool interesting(const char *n) {
    if (!n) return false;
    return strncmp(n, "glGetString", 11) == 0 ||
           strncmp(n, "vkGetPhysicalDeviceProperties", 29) == 0;
}

// Cocokkan /proc/cpuinfo, termasuk bentuk relatif lewat openat (dirfd menunjuk / atau /proc).
static bool is_cpuinfo_at(int dirfd, const char *p) {
    if (!p) return false;
    if (strcmp(p, "/proc/cpuinfo") == 0) return true;
    const char *need = nullptr;
    if (!strcmp(p, "cpuinfo") || !strcmp(p, "./cpuinfo")) need = "/proc";
    else if (!strcmp(p, "proc/cpuinfo") || !strcmp(p, "./proc/cpuinfo")) need = "/";
    else return false;
    char t[128];
    if (dirfd == AT_FDCWD) {
        if (!getcwd(t, sizeof(t))) return false;
    } else {
        char l[64];
        snprintf(l, sizeof(l), "/proc/self/fd/%d", dirfd);
        ssize_t n = readlink(l, t, sizeof(t) - 1);
        if (n <= 0) return false;
        t[n] = '\0';
    }
    return strcmp(t, need) == 0;
}

static bool is_cpuinfo(const char *p) {
    return is_cpuinfo_at(AT_FDCWD, p);
}

// Kalau path adalah cpuinfo_max_freq / cpuinfo_min_freq milik cpu0..cpu7,
// kembalikan path file palsu di cache app. Kalau bukan, kembalikan nullptr.
static const char *freq_path(const char *p, char *buf, size_t n) {
    if (!g_freq || !p) return nullptr;
    static const char pre[] = "/sys/devices/system/cpu/cpu";
    if (strncmp(p, pre, sizeof(pre) - 1) != 0) return nullptr;
    const char *q = p + sizeof(pre) - 1;
    if (*q < '0' || *q > '7') return nullptr;
    int core = *q - '0';
    q++;
    const char *kind = nullptr;
    if (strcmp(q, "/cpufreq/cpuinfo_max_freq") == 0) kind = "fmax";
    else if (strcmp(q, "/cpufreq/cpuinfo_min_freq") == 0) kind = "fmin";
    else return nullptr;
    snprintf(buf, n, "%s/cache/.%s%d.tmp", g_freq_dir.c_str(), kind, core);
    return buf;
}

struct CbCtx { prop_cb_t cb; void *cookie; };

static int my_prop_get(const char *name, char *value) {
    if (name && value) {
        auto it = g_props.find(name);
        if (it != g_props.end()) {
            strncpy(value, it->second.c_str(), 91);
            value[91] = '\0';
            return (int) strlen(value);
        }
    }
    return orig_prop_get ? orig_prop_get(name, value) : 0;
}

static void wrap_cb(void *c, const char *name, const char *value, uint32_t serial) {
    CbCtx *x = (CbCtx *) c;
    if (name) {
        auto it = g_props.find(name);
        if (it != g_props.end()) value = it->second.c_str();
    }
    x->cb(x->cookie, name, value, serial);
}

static void my_read_cb(const void *pi, prop_cb_t cb, void *cookie) {
    if (!orig_read_cb) return;
    CbCtx x{cb, cookie};
    orig_read_cb(pi, wrap_cb, &x);
}

static void *hook_lookup(const char *name, void *r);
static void *my_eglGetProcAddress(const char *name);
static void *my_vkGetInstanceProcAddr(void *inst, const char *name);

static const unsigned char *my_glGetString(unsigned int name) {
    const unsigned char *r = orig_glGetString ? orig_glGetString(name) : nullptr;
    if (name == 0x1F01) log_once("QUERY", "GL_RENDERER", (const char *) r);
    else if (name == 0x1F00) log_once("QUERY", "GL_VENDOR", (const char *) r);
    else if (name == 0x1F02) log_once("QUERY", "GL_VERSION", (const char *) r);
    if (!g_gl_r.empty()) {
        if (name == 0x1F01) return (const unsigned char *) g_gl_r.c_str();
        if (name == 0x1F00 && !g_gl_v.empty()) return (const unsigned char *) g_gl_v.c_str();
    }
    return r;
}

// Timpa vendorID dan deviceName di struct hasil Vulkan.
// base = 0 untuk Properties, 16 untuk Properties2 (offset field properties).
static void patch_vk(void *props, size_t base) {
    if (g_gl_r.empty() || !props) return;
    char *p = (char *) props + base;
    if (g_vk_id) *(uint32_t *) (p + 8) = g_vk_id;
    else if (g_gl_v.find("Qualcomm") != std::string::npos) *(uint32_t *) (p + 8) = 0x5143;
    char *nm = p + 20;
    strncpy(nm, (g_vk_name.empty() ? g_gl_r : g_vk_name).c_str(), 255);
    nm[255] = '\0';
}

static void my_vkProps(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES", "dipanggil");
    if (orig_vkProps) orig_vkProps(d, p);
    patch_vk(p, 0);
}

static void my_vkProps2(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES2", "dipanggil");
    if (orig_vkProps2) orig_vkProps2(d, p);
    patch_vk(p, 16);
}

static void my_vkProps2KHR(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES2KHR", "dipanggil");
    if (orig_vkProps2KHR) orig_vkProps2KHR(d, p);
    patch_vk(p, 16);
}

// Kalau game nyari fungsi lewat egl/vk GetProcAddress, kasih fungsi hook kita.
static void *hook_lookup(const char *name, void *r) {
    if (!name || !r || g_gl_r.empty()) return r;
    if (!strcmp(name, "glGetString")) {
        if (r == (void *) my_glGetString) return r;
        if (!orig_glGetString) orig_glGetString = (const unsigned char *(*)(unsigned int)) r;
        return (void *) my_glGetString;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties")) {
        if (r == (void *) my_vkProps) return r;
        if (!orig_vkProps) orig_vkProps = (void (*)(void *, void *)) r;
        return (void *) my_vkProps;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) {
        if (r == (void *) my_vkProps2) return r;
        if (!orig_vkProps2) orig_vkProps2 = (void (*)(void *, void *)) r;
        return (void *) my_vkProps2;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) {
        if (r == (void *) my_vkProps2KHR) return r;
        if (!orig_vkProps2KHR) orig_vkProps2KHR = (void (*)(void *, void *)) r;
        return (void *) my_vkProps2KHR;
    }
    if (!strcmp(name, "eglGetProcAddress")) {
        if (r == (void *) my_eglGetProcAddress) return r;
        if (!orig_eglGetProcAddress) orig_eglGetProcAddress = (void *(*)(const char *)) r;
        return (void *) my_eglGetProcAddress;
    }
    if (!strcmp(name, "vkGetInstanceProcAddr")) {
        if (r == (void *) my_vkGetInstanceProcAddr) return r;
        if (!orig_vkGetInstanceProcAddr) orig_vkGetInstanceProcAddr = (void *(*)(void *, const char *)) r;
        return (void *) my_vkGetInstanceProcAddr;
    }
    return r;
}

static void *my_eglGetProcAddress(const char *name) {
    if (interesting(name)) log_once("LOOKUP", name, "via eglGetProcAddress");
    void *r = orig_eglGetProcAddress ? orig_eglGetProcAddress(name) : nullptr;
    return hook_lookup(name, r);
}

static void *my_vkGetInstanceProcAddr(void *inst, const char *name) {
    if (interesting(name)) log_once("LOOKUP", name, "via vkGetInstanceProcAddr");
    void *r = orig_vkGetInstanceProcAddr ? orig_vkGetInstanceProcAddr(inst, name) : nullptr;
    return hook_lookup(name, r);
}

static bool path_interesting(const char *p) {
    if (!p) return false;
    return strstr(p, "kgsl") || strstr(p, "mali") || strstr(p, "soc0") ||
           strstr(p, "/gpu") || strstr(p, "adreno") || strstr(p, "cpuinfo");
}

static int my_open(const char *p, int f, mode_t m) {
    if (!orig_open) return -1;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via open");
        return orig_open(g_cpu_path.c_str(), f, m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via open");
        return orig_open(fp, f, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via open");
    return orig_open(p, f, m);
}

static int my_openat(int d, const char *p, int f, mode_t m) {
    if (!orig_openat) return -1;
    if (is_cpuinfo_at(d, p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via openat");
        return orig_openat(d, g_cpu_path.c_str(), f, m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via openat");
        return orig_openat(d, fp, f, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via openat");
    return orig_openat(d, p, f, m);
}

static FILE *my_fopen(const char *p, const char *m) {
    if (!orig_fopen) return nullptr;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via fopen");
        return orig_fopen(g_cpu_path.c_str(), m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via fopen");
        return orig_fopen(fp, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via fopen");
    return orig_fopen(p, m);
}

static bool write_all(int fd, const void *b, size_t n) {
    const char *p = (const char *) b;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return false;
        p += w; n -= w;
    }
    return true;
}

static bool read_all(int fd, void *b, size_t n) {
    char *p = (char *) b;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return false;
        p += r; n -= r;
    }
    return true;
}

static bool send_str(int fd, const std::string &s) {
    uint32_t len = s.size();
    return write_all(fd, &len, sizeof(len)) && (len == 0 || write_all(fd, s.data(), len));
}

static bool recv_str(int fd, std::string &s) {
    uint32_t len = 0;
    if (!read_all(fd, &len, sizeof(len)) || len > 4096) return false;
    s.assign(len, '\0');
    return len == 0 || read_all(fd, &s[0], len);
}

static std::vector<std::string> split(const std::string &s, char d) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == d) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

static void companion_handler(int fd) {
    std::string pkg;
    if (!recv_str(fd, pkg)) return;
    std::string result, line;
    std::ifstream f(CONFIG_PATH);
    bool global_on = true;
    int stage = 3;  // 0..3, buat cari penyebab crash (baris "stage=N" di config.txt)
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (line.compare(0, 7, "global=") == 0) { global_on = line.size() > 7 && line[7] == '1'; continue; }
        if (line.compare(0, 6, "stage=") == 0) { stage = atoi(line.c_str() + 6); continue; }
        auto p = split(line, '|');
        if (result.empty() && p.size() >= 11 && p[0] == pkg && p[1] == "1") result = line;
    }
    if (!global_on) result.clear();
    if (!result.empty()) result += std::string("\x01") + std::to_string(stage);
    send_str(fd, result);
}

// Format baris config KaaSpoofer (dipisah '|'):
// 0 paket, 1 aktif, 2 SOC_MODEL, 3 nama chip, 4 produsen, 5 board/platform, 6 hardware,
// 7 GL_RENDERER, 8 GL_VENDOR, 9 vendorID Vulkan (hex), 10 nama device Vulkan,
// 11 id profil CPU, 12 id profil GPU, 13 label, 14 brand, 15 manufacturer, 16 model,
// 17 device, 18 id profil HP, 19 product, 20 board HP.
// Diubah ke urutan internal: 0 paket, 1 MODEL, 2 BRAND, 3 MANUFACTURER, 4 DEVICE, 5 PRODUCT,
// 6 HARDWARE, 7 BOARD, 8 SOC_MODEL, 9 SOC_MANUFACTURER, 10 GL_RENDERER, 11 GL_VENDOR,
// 12 vendorID Vulkan, 13 nama device Vulkan.
static std::vector<std::string> convert_config(const std::vector<std::string> &v) {
    auto g = [&](size_t i) -> std::string { return i < v.size() ? v[i] : std::string(); };
    std::vector<std::string> o(14);
    o[0] = g(0);
    o[1] = g(16);
    o[2] = g(14);
    o[3] = g(15);
    o[4] = g(17);
    o[5] = g(19);
    o[6] = g(6);
    o[7] = g(5);
    o[8] = g(2);
    o[9] = (g(4) == "Qualcomm") ? "QTI" : g(4);
    o[10] = g(7);
    o[11] = g(8);
    o[12] = g(9);
    o[13] = g(10);
    return o;
}

static void put_product(const char *suffix, const std::string &v) {
    if (v.empty()) return;
    const char *parts[] = {"", "system.", "vendor.", "odm.", "product."};
    for (auto p : parts) g_props[std::string("ro.product.") + p + suffix] = v;
}

static void build_props(const std::vector<std::string> &f) {
    auto get = [&](size_t i) -> std::string { return i < f.size() ? f[i] : std::string(); };
    put_product("model", get(1));
    put_product("brand", get(2));
    put_product("manufacturer", get(3));
    put_product("device", get(4));
    put_product("name", get(5));
    if (!get(4).empty()) g_props["ro.build.product"] = get(4);
    if (!get(6).empty()) g_props["ro.hardware"] = get(6);
    if (!get(7).empty()) {
        g_props["ro.product.board"] = get(7);
        g_props["ro.board.platform"] = get(7);
    }
    if (!get(8).empty()) g_props["ro.soc.model"] = get(8);
    if (!get(9).empty()) g_props["ro.soc.manufacturer"] = get(9);
}

// Bikin salinan /proc/cpuinfo dengan baris Hardware diganti nama chip target.
// Hasilnya ditulis ke folder cache app. Kosong = tidak ada yang di-spoof.
static std::string make_fake_cpuinfo(const std::string &dir, const std::vector<std::string> &f) {
    if (dir.empty()) return "";
    std::string soc = f.size() > 8 ? f[8] : "";
    std::string manu = f.size() > 9 ? f[9] : "";
    if (soc.empty()) return "";
    std::string name;
    if (manu == "QTI") name = "Qualcomm Technologies, Inc ";
    else if (!manu.empty()) name = manu + " ";
    name += soc;
    bool q = (manu == "QTI");

    std::string cache = dir + "/cache";
    mkdir(cache.c_str(), 0771);
    std::string path = cache + "/.cpuinfo.tmp";

    // Chip SM8850: pakai cpuinfo penuh, sama persis dengan yang dipakai Hardware Spoof.
    if (soc.compare(0, 6, "SM8850") == 0) {
        std::string t = "Processor\t: AArch64 Processor rev 5 (aarch64)\n";
        for (int i = 0; i < 8; i++) {
            char b[512];
            snprintf(b, sizeof(b),
                     "processor\t: %d\n"
                     "BogoMIPS\t: 38.40\n"
                     "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
                     "CPU implementer\t: 0x51\n"
                     "CPU architecture: 8\n"
                     "CPU variant\t: 0xb\n"
                     "CPU part\t: %s\n"
                     "CPU revision\t: 1\n\n",
                     i, i < 4 ? "0x803" : "0x802");
            t += b;
        }
        t += "Hardware\t: Qualcomm Technologies, Inc SM8850-AB\n";
        std::ofstream o8(path, std::ios::trunc);
        if (!o8) return "";
        o8 << t;
        o8.close();
        chmod(path.c_str(), 0644);
        return path;
    }

    std::ifstream in("/proc/cpuinfo");
    if (!in) return "";
    std::string out, line;
    while (std::getline(in, line)) {
        if (line.compare(0, 8, "Hardware") == 0) continue;
        if (q && line.compare(0, 15, "CPU implementer") == 0) {
            out += "CPU implementer\t: 0x51\n";
            continue;
        }
        out += line;
        out += "\n";
    }
    in.close();
    while (out.size() >= 2 && out[out.size() - 1] == '\n' && out[out.size() - 2] == '\n')
        out.pop_back();
    out += "Hardware\t: " + name + "\n";

    std::ofstream o(path, std::ios::trunc);
    if (!o) return "";
    o << out;
    o.close();
    if (!o.good() && access(path.c_str(), R_OK) != 0) return "";
    chmod(path.c_str(), 0644);
    return path;
}

// Frekuensi max per core (kHz) untuk chip yang kita kenal. Urutan cpu0..cpu7.
// Angka dari ingatan, bisa dicocokkan lagi. Chip yang nggak ada di sini = nggak di-spoof.
static bool freq_table(const std::string &soc, int *mx) {
    static const int e5[8] = {3628800, 3628800, 3628800, 3628800, 3628800, 3628800, 4608000, 4608000};
    static const int e1[8] = {3532800, 3532800, 3532800, 3532800, 3532800, 3532800, 4320000, 4320000};
    static const int g1[8] = {1804800, 1804800, 1804800, 1804800, 2515200, 2515200, 2515200, 2995200};
    const int *t = nullptr;
    if (soc.compare(0, 6, "SM8850") == 0) t = e5;
    else if (soc.compare(0, 6, "SM8750") == 0) t = e1;
    else if (soc.compare(0, 6, "SM8450") == 0) t = g1;
    if (!t) return false;
    for (int i = 0; i < 8; i++) mx[i] = t[i];
    return true;
}

// Bikin file palsu berisi frekuensi max dan min tiap core di folder cache app.
static bool make_fake_freq(const std::string &dir, const std::vector<std::string> &f) {
    if (dir.empty()) return false;
    std::string soc = f.size() > 8 ? f[8] : "";
    if (soc.empty()) return false;
    int mx[8];
    if (!freq_table(soc, mx)) return false;
    std::string cache = dir + "/cache";
    mkdir(cache.c_str(), 0771);
    for (int i = 0; i < 8; i++) {
        for (int k = 0; k < 2; k++) {
            char path[512];
            snprintf(path, sizeof(path), "%s/.%s%d.tmp", cache.c_str(), k == 0 ? "fmax" : "fmin", i);
            std::ofstream o(path, std::ios::trunc);
            if (!o) return false;
            o << (k == 0 ? mx[i] : 307200) << "\n";
            o.close();
            chmod(path, 0644);
        }
    }
    g_freq_dir = dir;
    return true;
}

// ======================================================================
// Hook lewat GOT sendiri (tanpa API PLT Zygisk), meniru cara KaaSpoofer:
// 1. dl_iterate_phdr untuk mendata semua library yang sedang dimuat.
// 2. Baca tabel relokasi tiap library, cari slot GOT milik fungsi target.
// 3. mprotect slot jadi bisa ditulis, ganti isinya dengan fungsi hook kita,
//    simpan alamat aslinya.
// 4. Library yang dimuat belakangan ditangkap lewat hook loader (dlopen) dan
//    thread poller yang mengecek ulang secara berkala.
// ======================================================================

static int my_open_2(const char *p, int f) {
    if (!orig_open_2) return -1;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via __open_2");
        return orig_open_2(g_cpu_path.c_str(), f);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via __open_2");
        return orig_open_2(fp, f);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via __open_2");
    return orig_open_2(p, f);
}

static int my_openat_2(int d, const char *p, int f) {
    if (!orig_openat_2) return -1;
    if (is_cpuinfo_at(d, p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via __openat_2");
        return orig_openat_2(d, g_cpu_path.c_str(), f);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via __openat_2");
        return orig_openat_2(d, fp, f);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via __openat_2");
    return orig_openat_2(d, p, f);
}

static void scan_libs(bool immediate);
static thread_local int t_depth = 0;
static std::atomic<bool> g_want_now(false);

// Dipanggil lewat libdl: argumen terakhir (caller) tetap diteruskan apa adanya,
// jadi namespace linker milik pemanggil asli tidak berubah.
static void *my_loader_dlsym(void *h, const char *n, const void *caller) {
    void *r = orig_loader_dlsym ? orig_loader_dlsym(h, n, caller) : nullptr;
    if (r && n) {
        if (interesting(n)) log_once("LOOKUP", n, "via dlsym");
        return hook_lookup(n, r);
    }
    return r;
}

static void *my_loader_dlvsym(void *h, const char *n, const char *v, const void *caller) {
    void *r = orig_loader_dlvsym ? orig_loader_dlvsym(h, n, v, caller) : nullptr;
    if (r && n) {
        if (interesting(n)) log_once("LOOKUP", n, "via dlvsym");
        return hook_lookup(n, r);
    }
    return r;
}

static void *my_loader_dlopen(const char *fn, int fl, const void *caller) {
    t_depth++;
    void *r = orig_loader_dlopen ? orig_loader_dlopen(fn, fl, caller) : nullptr;
    t_depth--;
    if (r && t_depth == 0) scan_libs(true);
    return r;
}

static void *my_loader_dlopen_ext(const char *fn, int fl, const void *ext, const void *caller) {
    t_depth++;
    void *r = orig_loader_dlopen_ext ? orig_loader_dlopen_ext(fn, fl, ext, caller) : nullptr;
    t_depth--;
    if (r && t_depth == 0) scan_libs(true);
    return r;
}

struct HookDef { const char *name; void *hook; void **orig; };

static const HookDef g_defs[] = {
    {"__system_property_get", (void *) my_prop_get, (void **) &orig_prop_get},
    {"__system_property_read_callback", (void *) my_read_cb, (void **) &orig_read_cb},
    {"glGetString", (void *) my_glGetString, (void **) &orig_glGetString},
    {"eglGetProcAddress", (void *) my_eglGetProcAddress, (void **) &orig_eglGetProcAddress},
    {"vkGetInstanceProcAddr", (void *) my_vkGetInstanceProcAddr, (void **) &orig_vkGetInstanceProcAddr},
    {"vkGetPhysicalDeviceProperties", (void *) my_vkProps, (void **) &orig_vkProps},
    {"vkGetPhysicalDeviceProperties2", (void *) my_vkProps2, (void **) &orig_vkProps2},
    {"vkGetPhysicalDeviceProperties2KHR", (void *) my_vkProps2KHR, (void **) &orig_vkProps2KHR},
    {"open", (void *) my_open, (void **) &orig_open},
    {"openat", (void *) my_openat, (void **) &orig_openat},
    {"__open_2", (void *) my_open_2, (void **) &orig_open_2},
    {"__openat_2", (void *) my_openat_2, (void **) &orig_openat_2},
    {"fopen", (void *) my_fopen, (void **) &orig_fopen},
#if KAA_LOADER_HOOKS
    {"__loader_dlsym", (void *) my_loader_dlsym, (void **) &orig_loader_dlsym},
    {"__loader_dlvsym", (void *) my_loader_dlvsym, (void **) &orig_loader_dlvsym},
    {"__loader_dlopen", (void *) my_loader_dlopen, (void **) &orig_loader_dlopen},
    {"__loader_android_dlopen_ext", (void *) my_loader_dlopen_ext, (void **) &orig_loader_dlopen_ext},
#endif
};

static pthread_mutex_t g_scan_mu = PTHREAD_MUTEX_INITIALIZER;
static std::set<uintptr_t> g_done, g_pending;
static bool g_hooks_on = false;
static size_t g_pagesz = 4096;

struct ScanCtx { bool immediate; int libs; int slots; };

#if defined(__aarch64__)
static const uint32_t kGlobDat = 1025;   // R_AARCH64_GLOB_DAT
static const uint32_t kJumpSlot = 1026;  // R_AARCH64_JUMP_SLOT
#else
static const uint32_t kGlobDat = 6;      // R_X86_64_GLOB_DAT (cuma buat uji di PC)
static const uint32_t kJumpSlot = 7;     // R_X86_64_JUMP_SLOT
#endif

// Pastikan alamat a..a+n ada di dalam segmen PT_LOAD library ini (biar nggak crash).
static bool in_seg(const dl_phdr_info *info, uintptr_t a, size_t n) {
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr &p = info->dlpi_phdr[i];
        if (p.p_type != PT_LOAD) continue;
        uintptr_t lo = info->dlpi_addr + p.p_vaddr;
        uintptr_t hi = lo + p.p_memsz;
        if (a >= lo && a + n <= hi) return true;
    }
    return false;
}

static const HookDef *find_def(const char *nm) {
    for (const HookDef &d : g_defs) {
        if (nm[0] == d.name[0] && strcmp(nm, d.name) == 0) return &d;
    }
    return nullptr;
}

static bool patch_slot(void **slot, const HookDef *h, uintptr_t rlo, uintptr_t rhi) {
    void *cur = *slot;
    if (cur == h->hook || cur == nullptr) return false;
    uintptr_t page = (uintptr_t) slot & ~((uintptr_t) g_pagesz - 1);
    bool relro = (uintptr_t) slot >= rlo && (uintptr_t) slot < rhi;
    if (mprotect((void *) page, g_pagesz, PROT_READ | PROT_WRITE) != 0) return false;
    if (!*h->orig) *h->orig = cur;
    *slot = h->hook;
    if (relro) mprotect((void *) page, g_pagesz, PROT_READ);
    log_once("HOOK", h->name, "terpasang");
    return true;
}

static void patch_table(const dl_phdr_info *info, const Elf64_Rela *r, size_t bytes,
                        const Elf64_Sym *symtab, const char *strtab, size_t strsz,
                        uintptr_t rlo, uintptr_t rhi, ScanCtx *ctx) {
    if (!r || !bytes || !in_seg(info, (uintptr_t) r, bytes)) return;
    size_t n = bytes / sizeof(Elf64_Rela);
    for (size_t i = 0; i < n; i++) {
        uint32_t type = (uint32_t) (r[i].r_info & 0xffffffffu);
        if (type != kGlobDat && type != kJumpSlot) continue;
        uint32_t sym = (uint32_t) (r[i].r_info >> 32);
        if (!sym) continue;
        const Elf64_Sym *s = symtab + sym;
        if (!in_seg(info, (uintptr_t) s, sizeof(*s))) continue;
        if (s->st_name >= strsz) continue;
        const HookDef *h = find_def(strtab + s->st_name);
        if (!h) continue;
        void **slot = (void **) (info->dlpi_addr + r[i].r_offset);
        if (!in_seg(info, (uintptr_t) slot, sizeof(void *))) continue;
        if (patch_slot(slot, h, rlo, rhi)) ctx->slots++;
    }
}

static int phdr_cb(dl_phdr_info *info, size_t, void *arg) {
    ScanCtx *ctx = (ScanCtx *) arg;
    uintptr_t bias = info->dlpi_addr;
    if (!bias || g_done.count(bias)) return 0;
    // Dari poller: library baru baru diproses kalau terlihat dua kali berturut-turut,
    // supaya nggak menyentuh library yang relokasinya belum selesai.
    if (!ctx->immediate && !g_pending.count(bias)) { g_pending.insert(bias); return 0; }
    g_pending.erase(bias);
    g_done.insert(bias);
    if (info->dlpi_name) {
        const char *nm = info->dlpi_name;
        if (strstr(nm, "linker") || strstr(nm, "zygisk") || strstr(nm, "/data/adb/") ||
            strstr(nm, "memfd:") || strstr(nm, "app_process") || strstr(nm, "libdl.so")) {
            if (strstr(nm, "zygisk") || strstr(nm, "/data/adb/") || strstr(nm, "memfd:"))
                log_once("SKIP", nm, "dilewati");
            return 0;
        }
    }
    if (in_seg(info, (uintptr_t) &phdr_cb, 1)) return 0;  // jangan sentuh library modul sendiri
    ctx->libs++;

    const Elf64_Dyn *dyn = nullptr;
    uintptr_t rlo = 0, rhi = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr &p = info->dlpi_phdr[i];
        if (p.p_type == PT_DYNAMIC) dyn = (const Elf64_Dyn *) (bias + p.p_vaddr);
        else if (p.p_type == PT_GNU_RELRO) { rlo = bias + p.p_vaddr; rhi = rlo + p.p_memsz; }
    }
    if (!dyn) return 0;

    const Elf64_Sym *symtab = nullptr;
    const char *strtab = nullptr;
    size_t strsz = 0, relasz = 0, pltsz = 0;
    const Elf64_Rela *rela = nullptr, *jmprel = nullptr;
    auto fix = [&](uintptr_t v) -> uintptr_t { return v < bias ? v + bias : v; };
    const Elf64_Dyn *d = dyn;
    for (int k = 0; k < 256 && in_seg(info, (uintptr_t) d, sizeof(*d)) && d->d_tag != DT_NULL; k++, d++) {
        switch (d->d_tag) {
            case DT_SYMTAB: symtab = (const Elf64_Sym *) fix(d->d_un.d_ptr); break;
            case DT_STRTAB: strtab = (const char *) fix(d->d_un.d_ptr); break;
            case DT_STRSZ: strsz = d->d_un.d_val; break;
            case DT_RELA: rela = (const Elf64_Rela *) fix(d->d_un.d_ptr); break;
            case DT_RELASZ: relasz = d->d_un.d_val; break;
            case DT_JMPREL: jmprel = (const Elf64_Rela *) fix(d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltsz = d->d_un.d_val; break;
            default: break;
        }
    }
    if (!symtab || !strtab || !strsz) return 0;
    patch_table(info, rela, relasz, symtab, strtab, strsz, rlo, rhi, ctx);
    patch_table(info, jmprel, pltsz, symtab, strtab, strsz, rlo, rhi, ctx);
    return 0;
}

static void scan_libs(bool immediate) {
    if (!g_hooks_on) return;
    // trylock supaya nggak deadlock dengan lock linker; kalau gagal, poller yang ngulang.
    if (pthread_mutex_trylock(&g_scan_mu) != 0) {
        if (immediate) g_want_now = true;
        return;
    }
    ScanCtx c{immediate, 0, 0};
    dl_iterate_phdr(phdr_cb, &c);
    pthread_mutex_unlock(&g_scan_mu);
}

// Thread yang ngecek ulang tiap 0,3 detik selama 3 menit pertama.
static void *poller(void *) {
    for (int i = 0; i < 100; i++) {   // 5 detik pertama: tiap 50 ms
        usleep(50000);
        scan_libs(g_want_now.exchange(false));
    }
    for (int i = 0; i < 600; i++) {   // lalu tiap 0,3 detik
        usleep(300000);
        scan_libs(g_want_now.exchange(false));
    }
    return nullptr;
}

static int install_hooks(bool with_poller) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) g_pagesz = (size_t) ps;
    g_hooks_on = true;
    scan_libs(true);
    if (!with_poller) { LOGI("stage 2: tanpa poller"); return (int) g_done.size(); }
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    if (pthread_create(&th, &at, poller, nullptr) != 0) LOGI("poller gagal dibuat");
    return (int) g_done.size();
}

class KaaSpoof : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args->nice_name) { unload(); return; }
        const char *raw = env->GetStringUTFChars(args->nice_name, nullptr);
        std::string pkg = raw ? raw : "";
        if (raw) env->ReleaseStringUTFChars(args->nice_name, raw);
        size_t c = pkg.find(':');
        if (c != std::string::npos) pkg.resize(c);
        if (pkg.empty()) { unload(); return; }
        LOGI("cek app: %s", pkg.c_str());
        int fd = api->connectCompanion();
        if (fd < 0) { LOGI("companion gagal"); unload(); return; }
        std::string line;
        bool ok = send_str(fd, pkg) && recv_str(fd, line);
        close(fd);
        if (!ok || line.empty()) { unload(); return; }
        size_t sep = line.find('\x01');
        if (sep != std::string::npos) { stage = atoi(line.c_str() + sep + 1); line.resize(sep); }
        fields = convert_config(split(line, '|'));
        if (args->app_data_dir) {
            const char *d = env->GetStringUTFChars(args->app_data_dir, nullptr);
            if (d) { data_dir = d; env->ReleaseStringUTFChars(args->app_data_dir, d); }
        }
        active = true;
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!active) return;
        LOGI("stage=%d", stage);
        if (stage <= 0) { LOGI("stage 0: post nggak ngapa-ngapain"); return; }
        jclass build = env->FindClass("android/os/Build");
        if (!build) { env->ExceptionClear(); return; }
        const char *names[] = {"MODEL", "BRAND", "MANUFACTURER", "DEVICE", "PRODUCT",
                               "HARDWARE", "BOARD", "SOC_MODEL", "SOC_MANUFACTURER"};
        for (size_t i = 0; i < 9; i++) {
            size_t idx = i + 1;
            if (idx >= fields.size() || fields[idx].empty()) continue;
            jfieldID fid = env->GetStaticFieldID(build, names[i], "Ljava/lang/String;");
            if (!fid) { env->ExceptionClear(); continue; }
            jstring s = env->NewStringUTF(fields[idx].c_str());
            env->SetStaticObjectField(build, fid, s);
        }
        build_props(fields);
        g_cpu_path = make_fake_cpuinfo(data_dir, fields);
        g_freq = make_fake_freq(data_dir, fields);
        if (fields.size() > 10) g_gl_r = fields[10];
        if (fields.size() > 11) g_gl_v = fields[11];
        if (fields.size() > 12 && !fields[12].empty()) g_vk_id = (uint32_t) strtoul(fields[12].c_str(), nullptr, 16);
        if (fields.size() > 13) g_vk_name = fields[13];
        if (stage <= 1) { LOGI("stage 1: Build + file palsu saja, tanpa hook"); return; }
        int n = install_hooks(stage >= 3);
        LOGI("spoof dipasang untuk %s, hook di %d lib, get=%d cb=%d gl=%d egl=%d vk=%d open=%d fopen=%d cpu=%d freq=%d gpu=%d",
             fields[0].c_str(), n, orig_prop_get != nullptr, orig_read_cb != nullptr,
             orig_glGetString != nullptr, orig_eglGetProcAddress != nullptr,
             orig_vkGetInstanceProcAddr != nullptr || orig_vkProps != nullptr,
             orig_open != nullptr || orig_openat != nullptr, orig_fopen != nullptr,
             !g_cpu_path.empty(), g_freq, !g_gl_r.empty());
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool active = false;
    int stage = 3;
    std::vector<std::string> fields;
    std::string data_dir;
    void unload() { api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY); }
};

REGISTER_ZYGISK_MODULE(KaaSpoof)
REGISTER_ZYGISK_COMPANION(companion_handler)
