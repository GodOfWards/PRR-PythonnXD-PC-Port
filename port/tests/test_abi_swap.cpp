// PRR: tests for Extract's lib-folder replacement, copy before delete
// (Project Resurrection, issue #1223, X2).
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Plain C++17 std::filesystem, no Windows or game headers: runs on any compiler, e.g.
//   g++ -std=c++17 -Isrc tests/test_abi_swap.cpp -o test_abi_swap && ./test_abi_swap
// Works in a fresh folder under the system temp directory and deletes it at the end.
#include "prr_abi_swap.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "CHECK failed: %s (line %d)\n", #cond, __LINE__); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

namespace fs = std::filesystem;
using prr_abi::ReplaceAbiDir;
using prr_abi::SwapResult;

static void Write(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << s;
}

static std::string Read(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

struct Layout {
    fs::path root, staged, lib, dst, other, backup;
    explicit Layout(const fs::path& r) : root(r) {
        staged = root / "versions" / ".staging" / "lib" / "arm64-v8a";
        lib = root / "versions" / "v1" / "work_bins" / "lib";
        dst = lib / "arm64-v8a";
        other = lib / "armeabi-v7a";
        backup = root / "versions" / ".staging" / "previous";
        fs::remove_all(root);
        Write(staged / "libRealRacing3.so", "new-rr3");
        Write(staged / "libfmodex.so", "new-fmod");
        Write(staged / "libc++_shared.so", "new-cpp");
    }
};

int main() {
    std::mt19937_64 rng(std::random_device{}());
    const fs::path base = fs::temp_directory_path() / ("prr_test_abi_swap_" + std::to_string(rng()));

    // 1. Normal re-extract: old libs replaced, a stale old lib not in the new set is gone,
    //    the other ABI's folder is deleted, the backup holds the old libs until staging goes.
    {
        Layout L(base / "t1");
        Write(L.dst / "libRealRacing3.so", "old-rr3");
        Write(L.dst / "libNimble.so", "old-nimble");
        Write(L.other / "libRealRacing3.so", "old32");
        std::string err;
        CHECK(ReplaceAbiDir(L.staged, L.dst, L.other, L.backup, err) == SwapResult::Ok);
        CHECK(Read(L.dst / "libRealRacing3.so") == "new-rr3");
        CHECK(Read(L.dst / "libfmodex.so") == "new-fmod");
        CHECK(!fs::exists(L.dst / "libNimble.so"));
        CHECK(!fs::exists(L.other));
        CHECK(Read(L.backup / "libRealRacing3.so") == "old-rr3");
        CHECK(err.empty());
    }

    // 2. First extract: no current folder, no other ABI.
    {
        Layout L(base / "t2");
        std::string err;
        CHECK(ReplaceAbiDir(L.staged, L.dst, L.other, L.backup, err) == SwapResult::Ok);
        CHECK(Read(L.dst / "libc++_shared.so") == "new-cpp");
        CHECK(!fs::exists(L.backup));
    }

    // 3. A copy fails: the old libs are back exactly, the other ABI's folder is untouched,
    //    no partial new file is left.
    {
        Layout L(base / "t3");
        Write(L.dst / "libRealRacing3.so", "old-rr3");
        Write(L.dst / "libfmodex.so", "old-fmod");
        Write(L.other / "libRealRacing3.so", "old32");
        int n = 0;
        auto failing = [&](const fs::path& from, const fs::path& to, std::error_code& ec) {
            if (++n == 2) { ec = std::make_error_code(std::errc::no_space_on_device); return; }
            prr_abi::DefaultCopy(from, to, ec);
        };
        std::string err;
        CHECK(ReplaceAbiDir(L.staged, L.dst, L.other, L.backup, err, failing) == SwapResult::RolledBack);
        CHECK(!err.empty());
        CHECK(Read(L.dst / "libRealRacing3.so") == "old-rr3");
        CHECK(Read(L.dst / "libfmodex.so") == "old-fmod");
        CHECK(!fs::exists(L.dst / "libc++_shared.so"));
        CHECK(Read(L.other / "libRealRacing3.so") == "old32");
        CHECK(!fs::exists(L.backup));
    }

    // 4. A copy fails on a first extract: no folder is left behind.
    {
        Layout L(base / "t4");
        auto failing = [](const fs::path&, const fs::path&, std::error_code& ec) {
            ec = std::make_error_code(std::errc::io_error);
        };
        std::string err;
        CHECK(ReplaceAbiDir(L.staged, L.dst, L.other, L.backup, err, failing) == SwapResult::RolledBack);
        CHECK(!fs::exists(L.dst));
    }

    // 5. The current folder can't be moved aside (the backup name is taken by a file):
    //    nothing changes.
    {
        Layout L(base / "t5");
        Write(L.dst / "libRealRacing3.so", "old-rr3");
        Write(L.other / "libRealRacing3.so", "old32");
        Write(L.backup, "in the way");
        std::string err;
        CHECK(ReplaceAbiDir(L.staged, L.dst, L.other, L.backup, err) == SwapResult::NothingChanged);
        CHECK(!err.empty());
        CHECK(Read(L.dst / "libRealRacing3.so") == "old-rr3");
        CHECK(Read(L.other / "libRealRacing3.so") == "old32");
    }

    std::error_code ec;
    fs::remove_all(base, ec);
    std::printf("test_abi_swap: all checks passed\n");
    return 0;
}
