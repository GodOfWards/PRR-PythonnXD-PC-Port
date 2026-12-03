// PRR: tests for the stack canary values (Project Resurrection, issue #1223, X5).
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Plain C++17, no Windows or game headers: runs on any compiler, e.g.
//   g++ -std=c++17 -Isrc tests/test_stack_canary.cpp -o test_stack_canary && ./test_stack_canary
// The Windows part (BCryptGenRandom, abort on failure) is not run here.
#include "prr_stack_canary.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <vector>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "CHECK failed: %s (line %d)\n", #cond, __LINE__); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

using namespace prr_canary;

int main() {
    // Only the low byte is cleared; no constant bits are added (upstream ORed 0x52523300).
    CHECK(FromRandom(0xFFFFFFFFFFFFFFFFull) == 0xFFFFFFFFFFFFFF00ull);
    CHECK(FromRandom(0x0123456789ABCDEFull) == 0x0123456789ABCD00ull);
    CHECK(FromRandom(0) == 0);
    CHECK(FromRandom(0x00000000000000FFull) == 0);
    CHECK((FromRandom(0x0000000000000100ull) & 0x52523300ull) != 0x52523300ull);

    // Usable: the 32-bit guard (low 32 bits) must not be 0.
    CHECK(!Usable(0));
    CHECK(!Usable(0xFFFFFFFF00000000ull));
    CHECK(Usable(0x100));
    CHECK(Usable(0x0000000080000000ull));

    // Make: redraws an unusable value, gives up on a failing source.
    {
        std::vector<std::uint64_t> seq = {0x00000000000000AAull, 0xABCD000000000000ull, 0x1122334455667788ull};
        size_t i = 0;
        const std::uint64_t c = Make([&](std::uint64_t& out) { out = seq[i++]; return true; });
        CHECK(c == 0x1122334455667700ull);
        CHECK(i == 3);
    }
    {
        int calls = 0;
        const std::uint64_t c = Make([&](std::uint64_t& out) { ++calls; out = 0x1234; return false; });
        CHECK(c == 0);
        CHECK(calls == 1);
    }
    {
        int calls = 0;
        const std::uint64_t c = Make([&](std::uint64_t& out) { ++calls; out = 0xFF; return true; });
        CHECK(c == 0);  // never usable: gives up after 8 draws
        CHECK(calls == 8);
    }

    // Every bit above the low byte varies across draws (no bit is stuck), on both widths.
    {
        std::mt19937_64 rng(1234);
        std::uint64_t seen_one = 0, seen_zero = 0;
        for (int n = 0; n < 4096; ++n) {
            const std::uint64_t c = Make([&](std::uint64_t& out) { out = rng(); return true; });
            CHECK(Usable(c));
            CHECK((c & 0xFF) == 0);
            seen_one |= c;
            seen_zero |= ~c;
        }
        CHECK(seen_one == 0xFFFFFFFFFFFFFF00ull);    // 56 free bits on 64-bit
        CHECK((seen_zero | 0xFF) == ~std::uint64_t{0});
        CHECK((seen_one & 0xFFFFFFFFull) == 0xFFFFFF00ull);  // 24 free bits on 32-bit
    }

    std::printf("test_stack_canary: all checks passed\n");
    return 0;
}
