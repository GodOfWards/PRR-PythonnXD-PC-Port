#include "discord_rpc.h"
#include "config.h"

#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace {

constexpr uint32_t kIpcOpHandshake = 0;
constexpr uint32_t kIpcOpFrame     = 1;
constexpr uint32_t kIpcOpClose     = 2;
constexpr uint32_t kIpcOpPing      = 3;
constexpr uint32_t kIpcOpPong      = 4;

bool WriteAllPipe(HANDLE h, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        DWORD chunk = 0;
        if (!WriteFile(h, data + sent, static_cast<DWORD>(len - sent), &chunk, nullptr) || chunk == 0) {
            return false;
        }
        sent += chunk;
    }
    return true;
}

bool ReadExactPipe(HANDLE h, uint8_t* dst, size_t len, const std::atomic<bool>& stop, int timeout_ms) {
    size_t got = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (got < len && !stop.load(std::memory_order_acquire)) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) {
            return false;
        }
        if (avail == 0) {
            if (std::chrono::steady_clock::now() >= deadline) return false;
            Sleep(25);
            continue;
        }
        DWORD to_read = static_cast<DWORD>(std::min<size_t>(avail, len - got));
        DWORD n = 0;
        if (!ReadFile(h, dst + got, to_read, &n, nullptr) || n == 0) {
            return false;
        }
        got += n;
    }
    return got == len;
}

bool ReadIpcFrame(HANDLE h, uint32_t& out_op, std::string& out_body,
                  const std::atomic<bool>& stop, int timeout_ms) {
    uint8_t hdr[8]{};
    if (!ReadExactPipe(h, hdr, sizeof(hdr), stop, timeout_ms)) return false;
    uint32_t op = 0, len = 0;
    std::memcpy(&op, hdr, 4);
    std::memcpy(&len, hdr + 4, 4);
    if (len > 1024 * 1024) return false;
    out_body.assign(len, '\0');
    if (len > 0 && !ReadExactPipe(h, reinterpret_cast<uint8_t*>(out_body.data()), len, stop, timeout_ms)) {
        return false;
    }
    out_op = op;
    return true;
}

HANDLE ConnectDiscordPipe() {
    for (int idx = 0; idx < 10; ++idx) {
        wchar_t path[64]{};
        swprintf_s(path, L"\\\\.\\pipe\\discord-ipc-%d", idx);
        HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            return h;
        }
    }
    return INVALID_HANDLE_VALUE;
}

} // namespace

std::string EscapeDiscordJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string BuildDiscordHandshakeJson(const std::string& client_id) {
    return "{\"v\":1,\"client_id\":\"" + EscapeDiscordJson(client_id) + "\"}";
}

std::string BuildDiscordSetActivityJson(uint32_t pid,
                                        const std::string& nonce,
                                        int64_t start_epoch_sec,
                                        const DiscordActivity& act) {
    std::ostringstream os;
    os << "{\"cmd\":\"SET_ACTIVITY\",\"args\":{\"pid\":" << pid << ",\"activity\":{";
    bool first = true;
    auto sep = [&]() {
        if (!first) os << ",";
        first = false;
    };
    if (!act.details.empty()) {
        sep();
        os << "\"details\":\"" << EscapeDiscordJson(act.details) << "\"";
    }
    if (!act.state.empty()) {
        sep();
        os << "\"state\":\"" << EscapeDiscordJson(act.state) << "\"";
    }
    if (start_epoch_sec > 0) {
        sep();
        os << "\"timestamps\":{\"start\":" << start_epoch_sec << "}";
    }
    if (!act.large_image.empty() || !act.large_text.empty()) {
        sep();
        os << "\"assets\":{";
        bool afirst = true;
        if (!act.large_image.empty()) {
            os << "\"large_image\":\"" << EscapeDiscordJson(act.large_image) << "\"";
            afirst = false;
        }
        if (!act.large_text.empty()) {
            if (!afirst) os << ",";
            os << "\"large_text\":\"" << EscapeDiscordJson(act.large_text) << "\"";
        }
        os << "}";
    }
    if (!act.button_label.empty() && !act.button_url.empty()) {
        sep();
        os << "\"buttons\":[{\"label\":\"" << EscapeDiscordJson(act.button_label)
           << "\",\"url\":\"" << EscapeDiscordJson(act.button_url) << "\"}]";
    }
    os << "}},\"nonce\":\"" << EscapeDiscordJson(nonce) << "\"}";
    return os.str();
}

std::vector<uint8_t> EncodeDiscordIpcFrame(uint32_t opcode, const std::string& payload) {
    const uint32_t len = static_cast<uint32_t>(payload.size());
    std::vector<uint8_t> out(8 + len);
    std::memcpy(out.data(), &opcode, 4);
    std::memcpy(out.data() + 4, &len, 4);
    if (len > 0) {
        std::memcpy(out.data() + 8, payload.data(), len);
    }
    return out;
}

DiscordRpcClient::~DiscordRpcClient() {
    Shutdown();
}

void DiscordRpcClient::Start(const std::string& app_id, const DiscordActivity& activity) {
    Shutdown();
    app_id_ = app_id.empty() ? std::string(kDefaultDiscordAppId) : app_id;
    activity_ = activity;
    if (app_id_.empty()) {
        if (IsVerboseLogging()) {
            std::fprintf(stdout, "[DISCORD] Rich Presence skipped (no discord_app_id configured).\n");
        }
        return;
    }
    start_epoch_ = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
    stop_.store(false, std::memory_order_release);
    worker_ = std::thread([this]() { WorkerLoop(); });
}

void DiscordRpcClient::Shutdown() {
    stop_.store(true, std::memory_order_release);
    if (worker_.joinable()) {
        worker_.join();
    }
}

void DiscordRpcClient::WorkerLoop() {
    const DWORD pid = GetCurrentProcessId();
    uint64_t nonce_seq = 1;

    while (!stop_.load(std::memory_order_acquire)) {
        HANDLE pipe = ConnectDiscordPipe();
        if (pipe == INVALID_HANDLE_VALUE) {
            // Discord not running yet; retry gently every 8s while staying instantly interruptible.
            for (int i = 0; i < 40 && !stop_.load(std::memory_order_acquire); ++i) Sleep(200);
            continue;
        }

        auto hs = EncodeDiscordIpcFrame(kIpcOpHandshake, BuildDiscordHandshakeJson(app_id_));
        bool ok = WriteAllPipe(pipe, hs.data(), hs.size());
        uint32_t op = 0;
        std::string resp;
        if (ok) {
            ok = ReadIpcFrame(pipe, op, resp, stop_, 5000) && op == kIpcOpFrame;
        }

        if (ok) {
            std::string nonce = "rr3-" + std::to_string(pid) + "-" + std::to_string(nonce_seq++);
            auto act_frame = EncodeDiscordIpcFrame(
                kIpcOpFrame, BuildDiscordSetActivityJson(pid, nonce, start_epoch_, activity_));
            ok = WriteAllPipe(pipe, act_frame.data(), act_frame.size());
            if (ok && IsVerboseLogging()) {
                std::fprintf(stdout, "[DISCORD] Rich Presence connected (app_id=%s)\n", app_id_.c_str());
            }
        } else if (IsVerboseLogging()) {
            std::fprintf(stderr, "[DISCORD] Handshake failed (op=%u): %s\n", op, resp.c_str());
        }

        // Keep session alive, respond to Discord pings, and exit immediately on Shutdown().
        while (ok && !stop_.load(std::memory_order_acquire)) {
            DWORD avail = 0;
            if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr)) {
                break; // Discord closed or restarted
            }
            if (avail >= 8) {
                uint32_t in_op = 0;
                std::string in_body;
                if (!ReadIpcFrame(pipe, in_op, in_body, stop_, 1000)) break;
                if (in_op == kIpcOpClose) break;
                if (in_op == kIpcOpPing) {
                    auto pong = EncodeDiscordIpcFrame(kIpcOpPong, in_body);
                    if (!WriteAllPipe(pipe, pong.data(), pong.size())) break;
                }
            } else {
                Sleep(200);
            }
        }

        if (ok && stop_.load(std::memory_order_acquire)) {
            std::string clr = "{\"cmd\":\"SET_ACTIVITY\",\"args\":{\"pid\":" + std::to_string(pid) +
                              ",\"activity\":null},\"nonce\":\"rr3-clear\"}";
            auto clr_frame = EncodeDiscordIpcFrame(kIpcOpFrame, clr);
            WriteAllPipe(pipe, clr_frame.data(), clr_frame.size());
        }
        CloseHandle(pipe);

        if (!stop_.load(std::memory_order_acquire)) {
            for (int i = 0; i < 40 && !stop_.load(std::memory_order_acquire); ++i) Sleep(200);
        }
    }
}
