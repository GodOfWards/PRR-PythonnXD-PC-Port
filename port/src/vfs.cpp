#include "vfs.h"
#include "port_folder_marker.h"  // PRR: Clear data marker (V4)

#include <algorithm>
#include <atomic>   // PRR: refusal log counter (S4)
#include <cctype>   // PRR: std::toupper (S4)
#include <cstdio>
#include <cstring>
#include <fstream>

namespace {
std::string NormalizeSlashes(std::string_view s) {
    std::string out(s);
    std::replace(out.begin(), out.end(), '\\', '/');
    while (out.find("//") != std::string::npos) {
        out.replace(out.find("//"), 2, "/");
    }
    return out;
}

// PRR: S4 (pc_port/analysis/pc-security-review.md, issue #1223). The game
// lib only ever gets Android paths (/storage/rr3/..., getcwd() is
// /storage/rr3), so a guest path is refused before any host call if it:
// - starts with two slashes of either kind: UNC (\\server\share, an SMB
//   connection that sends the user's NTLM hash), \\?\ and \\.\ device paths;
// - holds ':' (drive letters, NTFS alternate data streams) or a control
//   character;
// - names a DOS device in any component (CON, NUL, COM1, LPT1, ...), which
//   Windows opens as a device in any folder.
bool IsReservedDosName(std::string_view comp) {
    std::string stem(comp.substr(0, comp.find('.')));
    while (!stem.empty() && (stem.back() == ' ')) stem.pop_back();
    for (auto& ch : stem) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
        stem == "CONIN$" || stem == "CONOUT$") return true;
    if (stem.size() == 4 && (stem.rfind("COM", 0) == 0 || stem.rfind("LPT", 0) == 0)) {
        const unsigned char d = static_cast<unsigned char>(stem[3]);
        // COM0-9/LPT0-9 and the superscript digits (CP-1252 0xB9, 0xB2, 0xB3).
        return (d >= '0' && d <= '9') || d == 0xB9 || d == 0xB2 || d == 0xB3;
    }
    return false;
}

bool IsSafeGuestPath(std::string_view s) {
    if (s.empty()) return false;
    if (s.size() >= 2 && (s[0] == '/' || s[0] == '\\') && (s[1] == '/' || s[1] == '\\')) return false;
    for (char ch : s) {
        if (ch == ':' || static_cast<unsigned char>(ch) < 0x20) return false;
    }
    size_t start = 0;
    while (start <= s.size()) {
        size_t end = s.find_first_of("/\\", start);
        if (end == std::string_view::npos) end = s.size();
        if (end > start && IsReservedDosName(s.substr(start, end - start))) return false;
        start = end + 1;
    }
    return true;
}

// PRR: S4. One log line per refused path (the first 32, so a game that
// probes many paths can't flood the console).
void LogRefused(const char* what, std::string_view s) {
    static std::atomic<int> count{0};
    const int n = count.fetch_add(1);
    if (n > 32) return;
    if (n == 32) {
        std::fprintf(stderr, "[VFS] further refused paths not logged\n");
        return;
    }
    std::string shown;
    for (char ch : s.substr(0, 200)) {
        const unsigned char u = static_cast<unsigned char>(ch);
        shown.push_back((u < 0x20 || u == 0x7F) ? '?' : ch);
    }
    std::fprintf(stderr, "[VFS] refused %s: %s\n", what, shown.c_str());
}

// PRR: S4. Normalises a relative path ('.' and '..' folded) and refuses it
// if it is absolute or climbs above its root. Purely lexical: the guest
// can't make links (symlink/link are refused), and a junction the player
// made inside the data folder (a .depot on another drive) keeps working.
bool NormalizeRelative(const std::string& rel, std::string& out) {
    std::filesystem::path norm = std::filesystem::path(rel).lexically_normal();
    if (norm.has_root_name() || norm.has_root_directory()) return false;
    auto it = norm.begin();
    if (it != norm.end() && *it == "..") return false;
    out = norm.generic_string();
    if (out == ".") out.clear();
    return true;
}
} // namespace

void LayeredVfs::Initialize(const std::filesystem::path& readonly_files_dir,
                            const std::filesystem::path& userdata_dir,
                            bool is_arm32) {
    std::error_code ec;
    readonly_files_dir_ = readonly_files_dir.empty()
                              ? std::filesystem::path()
                              : std::filesystem::weakly_canonical(readonly_files_dir, ec);
    userdata_dir_ = std::filesystem::weakly_canonical(userdata_dir, ec);
    if (userdata_dir_.empty()) userdata_dir_ = userdata_dir;
    std::filesystem::create_directories(userdata_dir_, ec);
    std::filesystem::create_directories(userdata_dir_ / "cache", ec);
    std::filesystem::create_directories(userdata_dir_ / ".depot", ec);
    proc_dir_ = userdata_dir_ / "_proc";
    std::filesystem::create_directories(proc_dir_, ec);
    // PRR: mark userdata as made by the port while it holds only port files, so "Clear data"
    // may delete it later (V4, pc_port/docs/pc-clear-data.md).
    MarkPortFolderIfOurs(userdata_dir_, PortFolderKind::Userdata);

    // Write synthetic /proc/cpuinfo and /proc/meminfo for engine hardware probing.
    // On 32-bit ARMv7 builds, NDK cpufeatures (used by FMODEx) parses /proc/cpuinfo
    // for "CPU architecture: 7" and "vfpv3"/"neon" before registering OpenSL ES output.
    {
        std::ofstream f(proc_dir_ / "cpuinfo", std::ios::binary);
        if (is_arm32) {
            f << "Processor\t: ARMv7 Processor rev 0 (v7l)\n"
              << "processor\t: 0\n"
              << "BogoMIPS\t: 38.40\n"
              << "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\n"
              << "CPU implementer\t: 0x41\n"
              << "CPU architecture: 7\n"
              << "CPU variant\t: 0x0\n"
              << "CPU part\t: 0xd05\n"
              << "CPU revision\t: 0\n"
              << "Hardware\t: Qualcomm Technologies, Inc SM8550\n";
        } else {
            f << "Processor\t: AArch64 Processor rev 0 (aarch64)\n"
              << "processor\t: 0\n"
              << "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n"
              << "Hardware\t: Qualcomm Technologies, Inc SM8550\n";
        }
    }
    {
        std::ofstream f(proc_dir_ / "meminfo", std::ios::binary);
        f << "MemTotal:        8388608 kB\n"
          << "MemFree:         6291456 kB\n"
          << "MemAvailable:    7340032 kB\n";
    }

    // One-time seed of writable doc/ saves from read-only com.ea.games.r3_row/files/doc/.
    auto dst_doc = userdata_dir_ / "doc";
    if (!readonly_files_dir_.empty()) {
        auto src_doc = readonly_files_dir_ / "doc";
        if (std::filesystem::exists(src_doc, ec) && !std::filesystem::exists(dst_doc, ec)) {
            std::filesystem::copy(src_doc, dst_doc,
                                  std::filesystem::copy_options::recursive |
                                  std::filesystem::copy_options::skip_existing,
                                  ec);
            if (ec) {
                std::fprintf(stderr, "[VFS] Warning seeding doc/: %s\n", ec.message().c_str());
            }
        }
    }
    std::filesystem::create_directories(dst_doc, ec);
}

bool LayeredVfs::StripToRelative(std::string_view android_path, std::string& out_rel) const {
    std::string p = NormalizeSlashes(android_path);
    // Check /storage/rr3_cache BEFORE /storage/rr3 so cache paths map to userdata/cache/!
    if (p == "/storage/rr3_cache" || p.rfind("/storage/rr3_cache/", 0) == 0) {
        out_rel = "cache/" + (p.size() > 19 ? p.substr(19) : "");
        return true;
    }
    static const char* kPrefixes[] = {
        "/storage/rr3/",
        "/storage/rr3",
        "/sdcard/Android/data/com.ea.games.r3_row/files/",
        "/storage/emulated/0/Android/data/com.ea.games.r3_row/files/",
        "/data/data/com.ea.games.r3_row/files/",
        "/data/user/0/com.ea.games.r3_row/files/",
    };
    for (const char* pref : kPrefixes) {
        size_t len = std::strlen(pref);
        if (p.rfind(pref, 0) == 0) {
            if (p.size() > len && pref[len - 1] != '/' && p[len] != '/') continue;
            out_rel = p.substr(len);
            while (!out_rel.empty() && out_rel.front() == '/') out_rel.erase(out_rel.begin());
            return true;
        }
    }
    if (p.rfind("/data/data/com.ea.games.r3_row/", 0) == 0) {
        out_rel = p.substr(31);
        return true;
    }
    if (p.rfind("/data/user/0/com.ea.games.r3_row/", 0) == 0) {
        out_rel = p.substr(33);
        return true;
    }
    // Relative path (e.g. ".depot/..." or "doc/...")
    if (!p.empty() && p[0] != '/' && !(p.size() >= 2 && p[1] == ':')) {
        out_rel = p;
        return true;
    }
    return false;
}

bool LayeredVfs::IsVirtualPath(std::string_view android_path) const {
    std::string rel;
    return StripToRelative(android_path, rel);
}

std::filesystem::path LayeredVfs::ResolveRead(std::string_view android_path) const {
    // PRR: S4, refuse UNC, \\?\, drive letters, streams and DOS devices.
    if (!IsSafeGuestPath(android_path)) { LogRefused("read", android_path); return {}; }
    std::string p = NormalizeSlashes(android_path);
    if (p == "/proc/cpuinfo") return proc_dir_ / "cpuinfo";
    if (p == "/proc/meminfo") return proc_dir_ / "meminfo";
    if (p == "/storage/rr3/base.apk") {
        std::error_code ec;
        if (!apk_path_.empty() && std::filesystem::exists(apk_path_, ec)) {
            return apk_path_;
        }
        if (!readonly_files_dir_.empty()) {
            std::filesystem::path apk = readonly_files_dir_.parent_path().parent_path() / "RR3 14.0.1.apk";
            if (std::filesystem::exists(apk, ec)) return apk;
        }
    }

    std::string rel;
    if (StripToRelative(p, rel)) {
        // PRR: S4, '..' may not climb out of userdata/ or the data folder.
        if (!NormalizeRelative(rel, rel)) { LogRefused("read", android_path); return {}; }
        std::error_code ec;
        auto overlay = userdata_dir_ / std::filesystem::path(rel);
        if (std::filesystem::exists(overlay, ec)) {
            return overlay;
        }
        if (!readonly_files_dir_.empty()) {
            auto ro = readonly_files_dir_ / std::filesystem::path(rel);
            if (std::filesystem::exists(ro, ec)) {
                return ro;
            }
        }
        // Cross-tier GUI asset fallback: if a user's .depot only ships one gui_assets/<W>x<H>/ pack
        // (e.g. Project Resurrection's 2048x1536 pack or a 960x640 backup), fall back to the
        // installed tier so missing textures never return NULL or stall AssetDownloadService.
        static constexpr const char* kGuiPrefixes[] = {
            ".depot/gui_assets/",
            "apk/res/gui_assets/",
        };
        for (const char* gpref : kGuiPrefixes) {
            const size_t glen = std::strlen(gpref);
            if (rel.rfind(gpref, 0) == 0 && rel.size() > glen) {
                const size_t slash = rel.find('/', glen);
                if (slash != std::string::npos && slash + 1 < rel.size()) {
                    const std::string req_tier = rel.substr(glen, slash - glen);
                    if (req_tier == "2048x1536" || req_tier == "960x640" || req_tier == "480x320") {
                        const std::string rest = rel.substr(slash + 1);
                        const char* candidates[] = {
                            preferred_gui_tier_.empty() ? nullptr : preferred_gui_tier_.c_str(),
                            "2048x1536",
                            "960x640",
                            "480x320",
                        };
                        for (const char* cand : candidates) {
                            if (!cand || req_tier == cand) continue;
                            std::string alt_rel = std::string(gpref) + cand + "/" + rest;
                            auto alt_ov = userdata_dir_ / std::filesystem::path(alt_rel);
                            if (std::filesystem::exists(alt_ov, ec)) return alt_ov;
                            if (!readonly_files_dir_.empty()) {
                                auto alt_ro = readonly_files_dir_ / std::filesystem::path(alt_rel);
                                if (std::filesystem::exists(alt_ro, ec)) return alt_ro;
                            }
                        }
                    }
                }
                break;
            }
        }
        // Default to overlay path if neither exists yet
        return overlay;
    }
    // PRR: S4, any other path (C:/..., /system/..., which Windows reads as
    // the current drive's root) is refused instead of passed to the host.
    LogRefused("read", android_path);
    return {};
}

std::vector<std::filesystem::path> LayeredVfs::ResolveReadDirs(std::string_view android_path) const {
    std::vector<std::filesystem::path> dirs;
    // PRR: S4, same rules as ResolveRead.
    if (!IsSafeGuestPath(android_path)) { LogRefused("dir", android_path); return dirs; }
    std::string p = NormalizeSlashes(android_path);
    std::string rel;
    if (StripToRelative(p, rel)) {
        if (!NormalizeRelative(rel, rel)) { LogRefused("dir", android_path); return dirs; }  // PRR: S4
        auto overlay = userdata_dir_ / std::filesystem::path(rel);
        std::error_code ec;
        if (std::filesystem::is_directory(overlay, ec)) dirs.push_back(overlay);
        if (!readonly_files_dir_.empty()) {
            auto ro = readonly_files_dir_ / std::filesystem::path(rel);
            ec.clear();
            if (std::filesystem::is_directory(ro, ec) && ro != overlay) dirs.push_back(ro);
        }
        return dirs;
    }
    // PRR: S4, no listing of host folders outside the two roots.
    LogRefused("dir", android_path);
    return dirs;
}

std::filesystem::path LayeredVfs::ResolveWrite(std::string_view android_path) const {
    if (android_path.empty()) return {};
    // PRR: S4, refused before weakly_canonical below touches the path: on a
    // UNC path that alone would open an SMB connection.
    if (!IsSafeGuestPath(android_path)) { LogRefused("write", android_path); return {}; }
    auto is_within = [](const std::filesystem::path& child, const std::filesystem::path& parent) -> bool {
        std::error_code ec;
        auto c = std::filesystem::weakly_canonical(child, ec);
        if (ec) return false;
        auto p = std::filesystem::weakly_canonical(parent, ec);
        if (ec) return false;
        auto cs = c.wstring();
        auto ps = p.wstring();
        if (cs.size() < ps.size()) return false;
        if (_wcsnicmp(cs.c_str(), ps.c_str(), ps.size()) != 0) return false;
        return cs.size() == ps.size() || cs[ps.size()] == L'\\' || cs[ps.size()] == L'/';
    };

    std::string p = NormalizeSlashes(android_path);
    std::string rel;
    if (StripToRelative(p, rel)) {
        auto candidate = (userdata_dir_ / std::filesystem::path(rel)).lexically_normal();
        // Reject '..' traversal escaping userdata_dir_!
        if (!is_within(candidate, userdata_dir_)) {
            return {};
        }
        if (candidate.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(candidate.parent_path(), ec);
        }
        return candidate;
    }
    // Non-virtual host path: redirect read-only inputs into userdata_dir_, block writes outside userdata_dir_!
    std::filesystem::path direct(android_path);
    if (is_within(direct, userdata_dir_)) {
        if (direct.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(direct.parent_path(), ec);
        }
        return direct;
    }
    if (!readonly_files_dir_.empty() && is_within(direct, readonly_files_dir_)) {
        std::error_code ec;
        auto rel_from_ro = std::filesystem::relative(std::filesystem::weakly_canonical(direct, ec),
                                                     readonly_files_dir_, ec);
        if (!ec && !rel_from_ro.empty()) {
            auto redirected = (userdata_dir_ / rel_from_ro).lexically_normal();
            if (is_within(redirected, userdata_dir_)) {
                if (redirected.has_parent_path()) {
                    std::filesystem::create_directories(redirected.parent_path(), ec);
                }
                return redirected;
            }
        }
    }
    // Strictly refuse writes anywhere outside userdata_dir_ (protects com.ea.games.r3_row and RR3 14.0.1.apk).
    return {};
}
