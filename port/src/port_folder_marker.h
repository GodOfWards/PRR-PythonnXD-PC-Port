#pragma once

// PRR: marker file for folders the port itself made (V4 fix, pc_port/docs/pc-clear-data.md).
// "Clear data" deletes only a folder that carries this marker (or, for installs made before
// the marker existed, a folder that holds nothing but port files). Header-only so both the
// launcher (dist_tools.cpp, rr3_config_lib) and the VFS (vfs.cpp, rr3_bionic) can use it.

#include <cwctype>
#include <filesystem>
#include <fstream>
#include <string>

inline constexpr const wchar_t* kPortFolderMarkerName = L".prr-port-folder";

enum class PortFolderKind {
    Userdata,  // userdata_dir: the game's writable files/ folder (saves in doc/)
    WorkBins,  // work_bins root: the ARM libraries extracted from the APK (arm64-v8a or armeabi-v7a)
    VersionRoot,  // PRR (issue #1223): versions\<id>, upstream 1.3.1's per-version folder
};

// PRR: case-insensitive compare of two path components (Windows file names).
inline bool PortNameEquals(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    }
    return true;
}

inline bool PortNameStartsWith(const std::wstring& s, const std::wstring& prefix) {
    return s.size() >= prefix.size() && PortNameEquals(s.substr(0, prefix.size()), prefix);
}

inline bool PortNameEndsWith(const std::wstring& s, const std::wstring& suffix) {
    return s.size() >= suffix.size() && PortNameEquals(s.substr(s.size() - suffix.size()), suffix);
}

// PRR: the two ABI folders the port extracts libraries into (upstream cc69c45 added the
// 32-bit armeabi-v7a next to arm64-v8a; a version holds one of them).
inline bool PortIsAbiDirName(const std::wstring& name) {
    return PortNameEquals(name, L"arm64-v8a") || PortNameEquals(name, L"armeabi-v7a");
}

// PRR: the folder "Clear data" may delete for a given work_bins_dir. Only one fixed form is
// accepted, no searching upwards: when work_bins_dir ends in lib\arm64-v8a or
// lib\armeabi-v7a (the default <base>\work_bins\lib\<abi>), the root is the folder two
// levels up; otherwise it is work_bins_dir itself.
inline std::filesystem::path PortWorkBinsRoot(const std::filesystem::path& work_bins_dir) {
    if (work_bins_dir.empty()) return {};
    auto p = work_bins_dir.lexically_normal();
    if (!p.has_filename()) p = p.parent_path();  // trailing separator
    const auto leaf = p.filename().wstring();
    const auto mid = p.parent_path().filename().wstring();
    if (PortIsAbiDirName(leaf) && PortNameEquals(mid, L"lib") &&
        p.parent_path().has_parent_path() && !p.parent_path().parent_path().filename().empty()) {
        return p.parent_path().parent_path();
    }
    return p;
}

// PRR: true when work_bins_dir has the lib\<abi> form, so its root is two levels up.
inline bool PortWorkBinsIsNested(const std::filesystem::path& work_bins_dir) {
    if (work_bins_dir.empty()) return false;
    auto p = work_bins_dir.lexically_normal();
    if (!p.has_filename()) p = p.parent_path();
    return PortWorkBinsRoot(work_bins_dir) != p;
}

inline bool HasPortFolderMarker(const std::filesystem::path& dir) {
    std::error_code ec;
    return std::filesystem::is_regular_file(dir / kPortFolderMarkerName, ec);
}

inline bool WritePortFolderMarker(const std::filesystem::path& dir, PortFolderKind kind) {
    std::ofstream f(dir / kPortFolderMarkerName, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    f << "Project Resurrection PC port: "
      << (kind == PortFolderKind::Userdata ? "userdata"
          : kind == PortFolderKind::WorkBins ? "work_bins"
                                             : "version")
      << " folder made by the port. The launcher's \"Clear data\" may delete this folder.\n";
    return f.good();
}

namespace port_folder_detail {

// PRR: work_bins content: only regular *.so files (no subfolders, no links).
inline bool OnlySoFiles(const std::filesystem::path& dir, bool allow_marker) {
    std::error_code ec;
    std::filesystem::directory_iterator it(dir, ec);
    if (ec) return false;
    for (const auto& e : it) {
        const auto name = e.path().filename().wstring();
        if (e.is_symlink(ec)) return false;
        if (allow_marker && PortNameEquals(name, kPortFolderMarkerName) && e.is_regular_file(ec)) continue;
        if (!e.is_regular_file(ec) || !PortNameEndsWith(name, L".so")) return false;
    }
    return true;
}

// PRR: a directory holding exactly one subdirectory `child` (plus the marker when allowed).
inline bool OnlyChildDir(const std::filesystem::path& dir, const wchar_t* child, bool allow_marker) {
    std::error_code ec;
    std::filesystem::directory_iterator it(dir, ec);
    if (ec) return false;
    for (const auto& e : it) {
        const auto name = e.path().filename().wstring();
        if (e.is_symlink(ec)) return false;
        if (allow_marker && PortNameEquals(name, kPortFolderMarkerName) && e.is_regular_file(ec)) continue;
        if (!PortNameEquals(name, child) || !e.is_directory(ec)) return false;
    }
    return true;
}

// PRR: a lib folder holding only ABI folders (arm64-v8a, armeabi-v7a), each with only *.so.
inline bool OnlyAbiDirsOfSoFiles(const std::filesystem::path& lib) {
    std::error_code ec;
    std::filesystem::directory_iterator it(lib, ec);
    if (ec) return false;
    for (const auto& e : it) {
        if (e.is_symlink(ec)) return false;
        if (!e.is_directory(ec) || !PortIsAbiDirName(e.path().filename().wstring())) return false;
        if (!OnlySoFiles(e.path(), false)) return false;
    }
    return true;
}

}  // namespace port_folder_detail

// PRR: true when every top-level entry of `dir` is one the port itself makes, so the folder holds
// nothing of the player's but port/game data. Links are never accepted.
//  - Userdata: doc, cache, .depot, apk, _proc, doc_backup_*, device_uid.txt, the marker.
//  - WorkBins: for a lib\<abi> root: only lib\arm64-v8a\*.so and/or lib\armeabi-v7a\*.so;
//    otherwise only *.so files.
//  - VersionRoot: only the folders userdata and work_bins, profile.ini and the marker (what
//    upstream's ExtractApkToVersionProfile makes). What is inside userdata and work_bins is
//    checked separately, as for Clear data.
// `work_bins_dir` is needed for WorkBins only (to know which form the root has).
inline bool PortFolderHoldsOnlyPortEntries(const std::filesystem::path& dir,
                                           PortFolderKind kind,
                                           const std::filesystem::path& work_bins_dir = {}) {
    std::error_code ec;
    if (std::filesystem::is_symlink(dir, ec) || !std::filesystem::is_directory(dir, ec)) return false;
    if (kind == PortFolderKind::WorkBins) {
        if (!PortWorkBinsIsNested(work_bins_dir)) return port_folder_detail::OnlySoFiles(dir, true);
        if (!port_folder_detail::OnlyChildDir(dir, L"lib", true)) return false;
        if (!std::filesystem::is_directory(dir / L"lib", ec)) return true;  // empty root
        return port_folder_detail::OnlyAbiDirsOfSoFiles(dir / L"lib");  // PRR: either ABI
    }
    if (kind == PortFolderKind::VersionRoot) {
        std::filesystem::directory_iterator vit(dir, ec);
        if (ec) return false;
        for (const auto& e : vit) {
            const auto name = e.path().filename().wstring();
            if (e.is_symlink(ec)) return false;
            if (e.is_directory(ec) && (PortNameEquals(name, L"userdata") || PortNameEquals(name, L"work_bins"))) continue;
            if (e.is_regular_file(ec) &&
                (PortNameEquals(name, L"profile.ini") || PortNameEquals(name, kPortFolderMarkerName))) {
                continue;
            }
            return false;
        }
        return true;
    }
    std::filesystem::directory_iterator it(dir, ec);
    if (ec) return false;
    for (const auto& e : it) {
        const auto name = e.path().filename().wstring();
        if (e.is_symlink(ec)) return false;
        const bool is_dir = e.is_directory(ec);
        const bool is_file = e.is_regular_file(ec);
        if (is_dir && (PortNameEquals(name, L"doc") || PortNameEquals(name, L"cache") ||
                       PortNameEquals(name, L".depot") || PortNameEquals(name, L"apk") ||
                       PortNameEquals(name, L"_proc") || PortNameStartsWith(name, L"doc_backup_"))) {
            continue;
        }
        if (is_file && (PortNameEquals(name, kPortFolderMarkerName) || PortNameEquals(name, L"device_uid.txt"))) {
            continue;
        }
        return false;
    }
    return true;
}

// PRR: writes the marker into `dir` when it has none yet and everything in it is the port's
// (a folder just made by the port, or an older install that still holds only port files).
// Called where the port makes these folders: LayeredVfs::Initialize (userdata),
// ExtractArm64LibsFromApk (work_bins) and ExtractApkToVersionProfile (versions\<id> and its
// userdata and work_bins). Never marks a folder that holds anything else.
inline void MarkPortFolderIfOurs(const std::filesystem::path& dir,
                                 PortFolderKind kind,
                                 const std::filesystem::path& work_bins_dir = {}) {
    if (dir.empty() || HasPortFolderMarker(dir)) return;
    if (!PortFolderHoldsOnlyPortEntries(dir, kind, work_bins_dir)) return;
    WritePortFolderMarker(dir, kind);
}
