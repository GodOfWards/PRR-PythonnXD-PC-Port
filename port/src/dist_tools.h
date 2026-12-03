#pragma once

#include "config.h"

#include <filesystem>
#include <string>
#include <vector>

inline constexpr const char* kExpectedRr3SoSha256 =
    "57edb6314fb1f73916446dccf2aab2223a932ae63ccdf2149cffeddb5aa73051";

enum class DepotGpuFormat {
    Atc,    // Adreno: .atc.dds.z (GL_AMD_compressed_ATC_texture)
    Etc,    // Mali / generic: .etc.dds.z (GL_OES_compressed_ETC1_RGB8_texture only)
    Dxt,    // Xclipse / Tegra: .dxt.dds.z (GL_EXT_texture_compression_s3tc)
    Pvrtc,  // PowerVR: .ptc.pvr.z (GL_IMG_texture_compression_pvrtc)
};

enum class DepotGuiTier {
    Auto,
    Res480x320,
    Res960x640,
    Res2048x1536,
};

struct DepotProfile {
    DepotGpuFormat gpu_format = DepotGpuFormat::Atc;
    DepotGuiTier gui_tier = DepotGuiTier::Auto;
    size_t atc_count = 0;
    size_t etc_count = 0;
    size_t dxt_count = 0;
    size_t pvrtc_count = 0;
    size_t gui_480_count = 0;
    size_t gui_960_count = 0;
    size_t gui_2048_count = 0;
    bool has_apk_res = false;
    std::string cache_build_id;
};

const char* DepotGpuFormatToString(DepotGpuFormat fmt);
const char* DepotGpuDefaultRenderer(DepotGpuFormat fmt);
const char* DepotGuiTierToDirName(DepotGuiTier tier);

// Inspects .depot texture format (Adreno ATC / Mali ETC / Xclipse-Tegra DXT / PowerVR PVRTC),
// installed gui_assets resolution tier (2048x1536 / 960x640 / 480x320), apk/res presence, and cache build.
DepotProfile DetectDepotProfile(const std::filesystem::path& readonly_files_dir,
                                const std::filesystem::path& userdata_dir);

// Ensures Android's unpacked APK resources (res/xR.zip -> apk/res/) exist in readonly_files_dir or userdata_dir.
// Never writes to readonly_files_dir; extracts to userdata_dir/apk/ if missing.
bool EnsureApkResExtracted(const std::filesystem::path& apk_path,
                           const std::filesystem::path& readonly_files_dir,
                           const std::filesystem::path& userdata_dir,
                           std::string& out_status);

// Clears stale userdata/.depot cache files when the user switches to a different readonly data folder
// or RR3 build (never touches userdata/doc saves, and preserves userdata/.depot when no readonly .depot exists).
// PRR: V5 (issue #1223). Clears only when the data folder's own cache build id or cache-list size differs
// from the stamp written when the cache was made (prr_depot_stamp.h); what the game writes into
// userdata/.depot never triggers it. *out_cleared (optional) tells the caller to show a note.
bool EnsureDepotOverlayConsistent(const std::filesystem::path& readonly_files_dir,
                                  const std::filesystem::path& userdata_dir,
                                  std::string& out_status,
                                  bool* out_cleared = nullptr);

// PRR: "Clear data" (V4 fix, pc_port/docs/pc-clear-data.md).
// Folders "Clear data" must never delete, nor delete a folder that contains them.
struct ClearDataGuard {
    std::vector<std::filesystem::path> keep;  // exe/base/ini folders, APK file and folder, data folder, shell folders
    std::filesystem::path data_dir;           // readonly_files_dir: nothing inside it is deleted either
    std::filesystem::path default_userdata;   // <base>\userdata: older unmarked installs are accepted only here
                                              // (PRR, issue #1223: <base>\versions\<id>\userdata for a version)
};

struct ClearDataTarget {
    std::filesystem::path path;
    std::string label;  // "userdata", "work_bins" or "version folder"
    std::string how;    // why it is accepted (marker, port files only, older default folder)
};

// PRR: the real guard: GetExecutableDir, the default base and ini folders, cfg's APK and data
// folder, and the user's home and known shell folders (SHGetKnownFolderPath).
ClearDataGuard MakeClearDataGuard(const PcConfig& cfg);

// PRR: works out what "Clear data" would delete: userdata_dir, and the work_bins root
// (work_bins_dir, or two levels up when it ends in lib\arm64-v8a; no searching). A folder is
// accepted only when it carries the port's marker, holds only port files, or is the default
// userdata of an older install. Any refusal fails the whole call (empty out_targets).
bool ResolveClearTargets(const std::filesystem::path& userdata_dir,
                         const std::filesystem::path& work_bins_dir,
                         const ClearDataGuard& guard,
                         std::vector<ClearDataTarget>& out_targets,
                         std::string& out_status);

// PRR: checks the targets (as above), zips userdata\doc to backup_dir\prr_clear_backup_<time>.zip
// and checks the zip, then deletes. Nothing is deleted when a check or the backup fails.
bool ClearPortRuntimeFolders(const std::filesystem::path& userdata_dir,
                             const std::filesystem::path& work_bins_dir,
                             const ClearDataGuard& guard,
                             const std::filesystem::path& backup_dir,
                             std::string& out_status);

struct GameDataStatus {
    bool has_libs = false;
    bool is_arm32 = false;
    bool hash_matches = false;
    bool is_patched_14_0_1 = false;
    bool is_project_resurrection = false;
    bool has_depot = false;
    bool has_save_data = false;
    size_t save_file_count = 0;
    DepotProfile depot_profile{};
    std::string rr3_sha256;
    std::string summary;

    bool CanLaunch() const { return has_libs && (has_depot || is_project_resurrection); }
};

// Returns true if path is a stock OR binary-patched RR3 v14.0.1 libRealRacing3.so
// (matching exact v14.0.1 ELF layout and all 5 PC patch instruction signatures, e.g. Project Resurrection).
bool IsCompatibleRr3_14_0_1So(const std::filesystem::path& so_path);

// Version-independent detection of Project Resurrection builds via embedded strings in libRealRacing3.so.
bool IsProjectResurrectionSo(const std::filesystem::path& so_path);

struct ApkManifestInfo {
    std::string version_name;
    std::string package_name;
};

// Reads AndroidManifest.xml (binary AXML) inside an APK to extract android:versionName and package.
ApkManifestInfo DetectApkManifestInfo(const std::filesystem::path& apk_path);

// Detects the installed RR3 game version (e.g. "7.6.0", "14.0.1") from the APK manifest,
// active version folder name, or filename fallback.
std::string DetectInstalledGameVersion(const PcConfig& cfg);

// Sanitizes a string into a single folder name for versions/<id>/.
std::string SanitizeVersionProfileId(const std::string& raw);

// Builds a folder name from the APK and extracted binary (e.g. "Project-Resurrection", "RR3-v14.0.1", "RR3-v7.6.0").
std::string SuggestVersionProfileId(const std::filesystem::path& apk_path,
                                    const std::filesystem::path& extracted_so_path);

struct VersionProfileInfo {
    std::string id;           // Folder name under versions/, or "" for legacy root
    std::string display_name; // Dropdown label
    std::filesystem::path root_dir;
    std::filesystem::path userdata_dir;
    std::filesystem::path work_bins_dir;
    std::string apk_path;
    std::string readonly_files_dir;
    bool online_mode = false;
    bool is_legacy = false;
    bool has_libs = false;
};

// Lists version folders under <base_dir>/versions/* and the legacy root if present.
std::vector<VersionProfileInfo> ListVersionProfiles(const std::filesystem::path& base_dir);

// Writes apk_path, readonly_files_dir, and online_mode into the profile's profile.ini.
// PRR (issue #1223): online_mode there is a record of the last choice, never applied as "on".
bool SaveVersionProfileMeta(const std::filesystem::path& base_dir,
                            const std::string& profile_id,
                            const PcConfig& cfg);

// Switches cfg to profile_id ("" = legacy root) and loads saved profile metadata.
// PRR (issue #1223, S1): a profile.ini can turn Online mode off but never on. When it records
// online_mode=true and Online mode is off, *out_wants_online is set so the launcher can ask the
// player. Returns false (cfg unchanged) for an id IsSafeVersionProfileId refuses.
bool LoadVersionProfileMeta(const std::filesystem::path& base_dir,
                            const std::string& profile_id,
                            PcConfig& cfg,
                            bool* out_wants_online = nullptr);

// PRR (issue #1223): the folder name versions/<id> a typed name gives, as CreateVersionProfile
// uses it. False with a reason for an empty name, no letter or digit, or a Windows device name.
bool VersionProfileIdFromName(const std::string& raw_name,
                              std::string& out_id,
                              std::string& out_error);

// Creates a new empty version folder under versions/<id>/ and switches cfg to it.
// PRR (issue #1223, V4): the folders it makes carry the port's marker.
bool CreateVersionProfile(const std::filesystem::path& base_dir,
                          const std::string& raw_name,
                          PcConfig& cfg,
                          std::string& out_profile_id,
                          std::string& out_status);

// Deletes one version folder, or legacy userdata and work_bins when profile_id is empty.
// PRR (issue #1223, V4): goes through the same checks as Clear data (ResolveClearTargets on the
// folder's userdata and work_bins, plus the version folder itself: marker or only port entries,
// no link, inside <base>\versions, no protected folder inside it) and backs up userdata\doc to
// backup_dir first. Nothing is deleted when a check or the backup fails.
bool DeleteVersionProfile(const std::filesystem::path& base_dir,
                          const std::string& profile_id,
                          const ClearDataGuard& guard,
                          const std::filesystem::path& backup_dir,
                          std::string& out_status);

// Extracts an APK into the active empty/matching version folder (or a new auto-named folder under versions/)
// without modifying any other version's saved metadata.
// PRR (issue #1223, S1): never turns Online mode on; the launcher asks after extraction.
bool ExtractApkToVersionProfile(const std::filesystem::path& apk_path,
                                const std::filesystem::path& base_dir,
                                PcConfig& cfg,
                                std::string& out_profile_id,
                                std::string& out_status);

// Computes lowercase hex SHA-256 of a file using Windows BCrypt. Returns empty string on error.
std::string ComputeFileSha256Hex(const std::filesystem::path& path);

// Checks whether extracted ARM64 or ARMv7 libraries and stock Android .depot assets are ready.
GameDataStatus CheckGameDataStatus(const PcConfig& cfg);

// Extracts lib/arm64-v8a/* (preferred) or lib/armeabi-v7a/* shared libraries
// from a user-provided RR3 APK into out_dir.
bool ExtractArm64LibsFromApk(const std::filesystem::path& apk_path,
                             const std::filesystem::path& out_arm64_dir,
                             std::string& out_status);

// Accepts com.ea.games.r3_row, com.ea.games.r3_row/files, or .depot and normalizes to the .../files folder.
bool NormalizeGameDataDir(const std::filesystem::path& chosen_dir,
                          std::filesystem::path& out_files_dir,
                          std::string& out_status);

// Exports writable user save data (userdata/doc/*) into dest_dir.
bool ExportUserData(const std::filesystem::path& userdata_dir,
                    const std::filesystem::path& dest_dir,
                    std::string& out_status);

// Imports save data from a folder (com.ea.games.r3_row, files/, doc/, or folder of .dat files)
// or a single .dat file into userdata/doc/. Always auto-backs up existing userdata/doc first.
bool ImportUserData(const std::filesystem::path& src_path,
                    const std::filesystem::path& userdata_dir,
                    std::string& out_status);

// Exports the primary save file (character.2.dat) or a full .zip backup of userdata/doc/.
bool ExportSaveFile(const std::filesystem::path& userdata_dir,
                    const std::filesystem::path& dest_file,
                    std::string& out_status);

// Imports one or more save files (.dat/.bin/.pld) and/or .zip save backups into userdata/doc/.
// Always creates a timestamped backup of existing userdata/doc/ before overwriting.
bool ImportSaveFiles(const std::vector<std::filesystem::path>& src_files,
                     const std::filesystem::path& userdata_dir,
                     std::string& out_status);
