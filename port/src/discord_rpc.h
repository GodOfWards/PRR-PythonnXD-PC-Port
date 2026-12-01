#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

struct DiscordActivity {
    std::string details;
    std::string state;
    std::string large_image;
    std::string large_text;
    std::string button_label;
    std::string button_url;
};

// Default Discord Application ID (set via Discord Developer Portal, or override in rr3_pc.ini).
inline constexpr const char* kDefaultDiscordAppId = "1576554798260690965";
inline constexpr const char* kDefaultDiscordIconUrl =
    "https://raw.githubusercontent.com/PythonnXD/Real-Racing-3-PC-Port/main/port/assets/rr3_icon.png";
inline constexpr const char* kGithubRepoUrl =
    "https://github.com/PythonnXD/Real-Racing-3-PC-Port";

// Pure framing/JSON helpers (exposed for unit tests).
std::string EscapeDiscordJson(const std::string& s);
std::string BuildDiscordHandshakeJson(const std::string& client_id);
std::string BuildDiscordSetActivityJson(uint32_t pid,
                                        const std::string& nonce,
                                        int64_t start_epoch_sec,
                                        const DiscordActivity& act);
std::vector<uint8_t> EncodeDiscordIpcFrame(uint32_t opcode, const std::string& payload);

class DiscordRpcClient {
public:
    DiscordRpcClient() = default;
    ~DiscordRpcClient();

    DiscordRpcClient(const DiscordRpcClient&) = delete;
    DiscordRpcClient& operator=(const DiscordRpcClient&) = delete;

    void Start(const std::string& app_id, const DiscordActivity& activity);
    void Shutdown();

private:
    void WorkerLoop();

    std::string app_id_;
    DiscordActivity activity_;
    int64_t start_epoch_ = 0;
    std::atomic<bool> stop_{false};
    std::thread worker_;
};
