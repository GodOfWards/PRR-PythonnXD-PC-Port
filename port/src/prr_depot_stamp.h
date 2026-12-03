// PRR: when to clear the writable depot cache (Project Resurrection, issue #1223, V5).
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// userdata/.depot is the writable copy-on-write layer over the data folder's
// .depot: online downloads land there, and the game rewrites its cache list
// (asset_list_base.txtCache.txt) there whenever its first line (the cache
// version) differs from the lib's client number. Upstream v1.3.0 compared that
// rewritten list with the data folder's and cleared userdata/.depot when they
// differed, so a player whose data folder carries another cache version lost
// every download at every start.
//
// Instead, the stamp records what the *data folder* looked like when the cache
// was made: the build id on the first line of its cache list and the list's
// size. The cache is cleared only when the data folder no longer matches the
// stamp, i.e. the player picked other data. What the game writes into
// userdata/.depot never triggers a clear. The data folder's path is kept for
// the log only: moving the same data elsewhere keeps the cache.
//
// Plain C++17 with no Windows or game headers, so tests/test_depot_stamp.cpp
// can check it on any compiler. Details: pc_port/docs/pc-depot-cache.md.
#pragma once

#include <cstdint>
#include <string>

namespace prr_depot {

inline constexpr const char* kStampFileName = ".prr_depot_stamp.txt";
inline constexpr const char* kStampMagic = "prr-depot-stamp 1";

struct Stamp {
    bool valid = false;             // a stamp was read and parsed (or describes real data)
    std::string build_id;           // first line of the data folder's cache list ("" if none)
    std::uint64_t cache_size = 0;   // size in bytes of that cache list (0 if none)
    std::string data_dir;           // data folder path, for the log only
};

enum class Action {
    Keep,   // cache matches the data folder (or there is no data-folder .depot): leave it
    Adopt,  // no PRR stamp yet: write one for the current data, delete nothing
    Clear,  // data folder changed since the stamp: clear userdata/.depot, write a new stamp
};

inline std::string FormatStamp(const Stamp& s) {
    std::string out = kStampMagic;
    out += "\nbuild=" + s.build_id;
    out += "\nsize=" + std::to_string(s.cache_size);
    out += "\ndir=" + s.data_dir;
    out += "\n";
    return out;
}

// Returns a stamp with valid=false for anything that is not a complete PRR stamp
// (empty file, upstream's .depot_source.txt format, missing keys, bad size).
inline Stamp ParseStamp(const std::string& text) {
    Stamp s;
    bool have_build = false, have_size = false;
    std::size_t pos = 0;
    bool first = true;
    while (pos <= text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first) {
            if (line != kStampMagic) return Stamp{};
            first = false;
            continue;
        }
        if (line.rfind("build=", 0) == 0) {
            s.build_id = line.substr(6);
            have_build = true;
        } else if (line.rfind("size=", 0) == 0) {
            const std::string v = line.substr(5);
            if (v.empty() || v.size() > 19) return Stamp{};
            std::uint64_t n = 0;
            for (char ch : v) {
                if (ch < '0' || ch > '9') return Stamp{};
                n = n * 10 + static_cast<std::uint64_t>(ch - '0');
            }
            s.cache_size = n;
            have_size = true;
        } else if (line.rfind("dir=", 0) == 0) {
            s.data_dir = line.substr(4);
        }
        if (nl == text.size()) break;
    }
    s.valid = !first && have_build && have_size;
    if (!s.valid) return Stamp{};
    return s;
}

// data_has_depot: the data folder has a .depot directory.
// saved: the stamp read from userdata/.depot (valid=false if none).
// data: what the data folder looks like now (build id and cache list size).
inline Action DecideAction(bool data_has_depot, const Stamp& saved, const Stamp& data) {
    if (!data_has_depot) return Action::Keep;  // downloads-only setup: userdata/.depot is the only copy
    if (!saved.valid) return Action::Adopt;     // first run with this code: never clear on a guess
    if (saved.build_id != data.build_id || saved.cache_size != data.cache_size) return Action::Clear;
    return Action::Keep;
}

}  // namespace prr_depot
