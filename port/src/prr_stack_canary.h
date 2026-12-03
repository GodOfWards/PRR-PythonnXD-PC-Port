// PRR (Project Resurrection, 2026-12-03, issue #1223, X5): stack canary values.
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Upstream built every canary as (random & ~0xFF) | 0x52523300. The OR forced
// 10 bits to 1 inside the low 32 bits, so a 32-bit guest's __stack_chk_guard
// (the low 32 bits) had only 14 random bits, and a 64-bit one 46.
// Here: all random bits are kept, only the low byte is 0 (it stops overflows
// made by string functions, as glibc does). 56 random bits on 64-bit guests,
// 24 on 32-bit guests. Docs: pc_port/docs/pc-stack-canary.md.
//
// The pure part (FromRandom, Usable, Make) has no Windows dependency and is
// tested on any compiler by tests/test_stack_canary.cpp.
#pragma once

#include <cstdint>

namespace prr_canary {

// Low byte cleared; every other bit straight from the random source.
inline std::uint64_t FromRandom(std::uint64_t random_bits) {
    return random_bits & ~std::uint64_t{0xFF};
}

// A canary is usable when its low 32 bits (what a 32-bit guest reads) are not
// all zero; that also makes the 64-bit value non-zero.
inline bool Usable(std::uint64_t canary) {
    return (canary & 0xFFFFFFFFull) != 0;
}

// Draws until Usable (the chance of a redraw is 2^-24), at most 8 times.
// `fill(std::uint64_t&)` returns false when the random source fails.
// Returns 0 on failure; callers treat 0 as fatal.
template <typename Fill>
std::uint64_t Make(Fill&& fill) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::uint64_t raw = 0;
        if (!fill(raw)) return 0;
        const std::uint64_t c = FromRandom(raw);
        if (Usable(c)) return c;
    }
    return 0;
}

}  // namespace prr_canary

#ifdef _WIN32
// Needs <windows.h> and <bcrypt.h> included before this header.
#include <cstdio>
#include <cstdlib>

namespace prr_canary {

// System RNG (BCRYPT_USE_SYSTEM_PREFERRED_RNG). If it fails, the port stops:
// a known or zero canary would turn the check off silently.
inline std::uint64_t MakeStackCanary() {
    const std::uint64_t c = Make([](std::uint64_t& out) {
        return BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&out), sizeof(out),
                               BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
    });
    if (c == 0) {
        std::fprintf(stderr, "[PRR FATAL] stack canary: the system random number generator failed\n");
        std::fflush(stderr);
        std::abort();
    }
    return c;
}

}  // namespace prr_canary
#endif
