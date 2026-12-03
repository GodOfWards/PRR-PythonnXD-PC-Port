// PRR: tests for the bionic-sized libc shims (Project Resurrection, issue #1223, X7 and X8).
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Plain C++17, no Windows or game headers: runs on any compiler, e.g.
//   g++ -std=c++17 -Isrc tests/test_libc_compat.cpp -o test_libc_compat && ./test_libc_compat
// The scanf checks run the translated format through this compiler's sscanf; on MSVC the
// %p/%x sizes are what matter (MSVC %p stores 8 bytes, %x 4).
#include "prr_libc_compat.h"

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "CHECK failed: %s (line %d)\n", #cond, __LINE__); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

using prr_libc::TranslateScanfFmt;

static void Fmt(const char* in, bool a32, const char* want, int want_n) {
    auto r = TranslateScanfFmt(in, a32);
    if (r.first != want || r.second != want_n) {
        std::fprintf(stderr, "fmt %s (a32=%d): got '%s' n=%d, want '%s' n=%d\n", in, a32 ? 1 : 0,
                     r.first.c_str(), r.second, want, want_n);
        std::exit(1);
    }
}

int main() {
    // X7: %p on 32-bit becomes %x; 64-bit keeps %p.
    Fmt("%p", true, "%x", 1);
    Fmt("%p", false, "%p", 1);
    Fmt("ptr=%p n=%d", true, "ptr=%x n=%d", 2);
    Fmt("%*p %p", true, "%*x %x", 1);
    Fmt("%8p", true, "%8x", 1);

    // The rest is unchanged from upstream.
    Fmt("%ld %lu %lx", false, "%lld %llu %llx", 3);
    Fmt("%ld %lu %lx", true, "%ld %lu %lx", 3);
    Fmt("%zd %td %jd", false, "%lld %lld %lld", 3);
    Fmt("%zd %td %jd", true, "%d %d %lld", 3);
    Fmt("%lld %hhd %hd", true, "%lld %hhd %hd", 3);
    Fmt("%[^,],%s %%", true, "%[^,],%s %%", 2);
    Fmt("%[]x]", true, "%[]x]", 1);
    Fmt("%f %lf %c %n", true, "%f %lf %c %n", 4);
    Fmt(nullptr, true, "", 0);

    // The translated %x stores exactly 4 bytes and reads hex with or without 0x.
    {
        std::uint32_t slot[2] = {0, 0xA5A5A5A5u};
        auto r = TranslateScanfFmt("%p", true);
        CHECK(std::sscanf("0x1234abcd", r.first.c_str(), &slot[0]) == 1);
        CHECK(slot[0] == 0x1234abcdu);
        CHECK(slot[1] == 0xA5A5A5A5u);  // the next 4 bytes are untouched
        CHECK(std::sscanf("deadbeef", r.first.c_str(), &slot[0]) == 1);
        CHECK(slot[0] == 0xdeadbeefu);
    }

    // X8: bionic's struct lconv, "C" locale.
    CHECK(prr_libc::LconvSize(8) == 96);
    CHECK(prr_libc::LconvSize(4) == 56);
    {
        std::uint8_t b[96];
        std::memset(b, 0xEE, sizeof(b));
        prr_libc::FillBionicLconv(b, 8, 0x1122334455667788ull, 0x0102030405060708ull);
        std::uint64_t v = 0;
        std::memcpy(&v, b, 8);
        CHECK(v == 0x1122334455667788ull);  // decimal_point
        for (int i = 1; i < 10; ++i) {
            std::memcpy(&v, b + i * 8, 8);
            CHECK(v == 0x0102030405060708ull);
        }
        for (int i = 80; i < 94; ++i) CHECK(b[i] == CHAR_MAX);
        CHECK(b[94] == 0 && b[95] == 0);
    }
    {
        std::uint8_t b[56];
        std::memset(b, 0xEE, sizeof(b));
        prr_libc::FillBionicLconv(b, 4, 0x10203040u, 0x50607080u);
        std::uint32_t v = 0;
        std::memcpy(&v, b, 4);
        CHECK(v == 0x10203040u);
        for (int i = 1; i < 10; ++i) {
            std::memcpy(&v, b + i * 4, 4);
            CHECK(v == 0x50607080u);
        }
        for (int i = 40; i < 54; ++i) CHECK(b[i] == CHAR_MAX);
        CHECK(b[54] == 0 && b[55] == 0);
    }

    std::printf("test_libc_compat: all checks passed\n");
    return 0;
}
