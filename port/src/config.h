#pragma once

#include <cctype>
#include <filesystem>
#include <string>

inline constexpr const char* kPortVersion = "1.4.0";
inline constexpr const char* kGithubRepoSlug = "PythonnXD/Real-Racing-3-PC-Port";
// PRR (Project Resurrection, 2026-11-30): the self-updater installs release zips
// from GitHub with no hash or signature check, so it is off in PRR builds. When
// false, the updater never contacts GitHub and the launcher hides its controls.
inline constexpr bool kUpdaterEnabled = false;
inline constexpr const char* kDonationUrl = "https://buymeacoffee.com/paithon_xd";

enum class WindowMode {
    Windowed,
    Borderless,
    Fullscreen,
};

enum class QualityPreset {
    Low,
    Medium,
    High,
    Ultra,
};

struct WindowGeometry {
    int x = 0;
    int y = 0;
    int w = 1280;
    int h = 720;
};

struct PcConfig {
    int width = 0;  // 0 = auto-detect best fit inside monitor usable bounds
    int height = 0; // 0 = auto-detect best fit inside monitor usable bounds
    WindowMode window_mode = WindowMode::Windowed;
    bool fullscreen = false; // legacy alias (honored when window_mode is not set)
    bool borderless = false; // legacy alias (honored when window_mode is not set)
    float render_scale = 1.0f;
    int anisotropy = 16;
    int msaa_samples = 0;
    bool vsync = true;
    int fps_cap = 0; // 0 = uncapped / monitor vsync
    bool unlock_menu_fps = true;
    QualityPreset quality_preset = QualityPreset::Ultra;
    bool high_quality_preset = true; // legacy alias (true -> Ultra, false -> High)
    bool verbose_logs = false;
    bool android_tv_mode = false;
    float steer_ramp_rate = 4.5f;
    float steer_return_rate = 7.0f;
    bool mouse_wheel_scroll = true;
    bool mouse_steering = false;
    float mouse_steer_sensitivity = 1.0f;
    float gamepad_deadzone = 0.12f;
    float gamepad_sensitivity = 1.0f;
    bool gamepad_rumble = true;
    float gamepad_rumble_strength = 0.80f;
    std::string key_throttle = "W";
    std::string key_throttle_2 = "Up";
    std::string key_brake = "S";
    std::string key_brake_2 = "Space";
    std::string key_left = "A";
    std::string key_left_2 = "Left";
    std::string key_right = "D";
    std::string key_right_2 = "Right";
    std::string key_camera = "C";
    std::string key_camera_2;
    std::string key_rear_view = "V";
    std::string key_rear_view_2;
    std::string key_confirm = "Return";
    std::string key_back = "Escape";
    std::string key_pause = "Escape";
    std::string key_pause_2 = "P";
    // Paths (empty = auto-resolved portably relative to executable / dev workspace)
    std::string active_version; // Optional version profile folder under <base>/versions/<active_version>/
    std::string apk_path;
    std::string readonly_files_dir;
    std::string userdata_dir;
    std::string work_bins_dir;
    // Updater & network settings
    bool auto_check_updates = true;
    bool auto_install_updates = false;
    std::string skipped_update_version;
    bool online_mode = false;
    // Discord Rich Presence
    bool discord_rpc = true;
    std::string discord_app_id;
    // Launcher appearance
    std::string ui_theme;
};

WindowMode ParseWindowMode(const std::string& val, WindowMode fallback = WindowMode::Windowed);
const char* WindowModeToString(WindowMode mode);

QualityPreset ParseQualityPreset(const std::string& val, QualityPreset fallback = QualityPreset::Ultra);
const char* QualityPresetToString(QualityPreset preset);
const char* QualityPresetToDisplayName(QualityPreset preset);
const char* QualityPresetToAndroidStem(QualityPreset preset);

// Global lock-free verbose logging flag shared across all runtime subsystems.
void SetVerboseLogging(bool enabled);
bool IsVerboseLogging();

// Portable path resolution (works in both standalone release folder and dev port/build/ tree).
std::filesystem::path GetExecutableDir();
std::filesystem::path GetPortBaseDir();
// PRR (issue #1223): true for a version profile id the port itself makes (SanitizeVersionProfileId's
// form): 1-48 chars of A-Z a-z 0-9 . _ -, not starting with '.' or '-', not ending in '.', and not a
// Windows device name (CON, NUL, COM1, ...). versions/<id> is used only for such ids.
// Inline (no Windows headers) so tests/test_version_profiles.cpp runs on any OS.
inline bool IsSafeVersionProfileId(const std::string& id) {
    if (id.empty() || id.size() > 48) return false;
    for (unsigned char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    if (id.front() == '.' || id.front() == '-' || id.back() == '.') return false;
    // Windows opens these as devices in any folder, also with an extension (nul.txt).
    std::string stem = id.substr(0, id.find('.'));
    for (auto& ch : stem) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") {
        return false;
    }
    if (stem.size() == 4 && (stem.rfind("COM", 0) == 0 || stem.rfind("LPT", 0) == 0) &&
        stem[3] >= '0' && stem[3] <= '9') {
        return false;
    }
    return true;
}
std::filesystem::path ResolveDefaultConfigPath();
void ApplyPortableDefaultPaths(PcConfig& cfg);

// Computes safe client-area geometry so the window (including titlebar & frame borders in Windowed mode)
// never overflows the monitor bounds.
WindowGeometry ComputeSafeWindowGeometry(WindowMode mode,
                                         int req_w, int req_h,
                                         int display_x, int display_y, int display_w, int display_h,
                                         int usable_x, int usable_y, int usable_w, int usable_h,
                                         int border_top, int border_left, int border_bottom, int border_right);

PcConfig LoadConfig(const std::filesystem::path& path);
bool SaveConfig(const std::filesystem::path& path, const PcConfig& cfg);
void SaveDefaultConfigIfMissing(const std::filesystem::path& path, const PcConfig& cfg);
