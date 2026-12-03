// PRR (Project Resurrection, 2026-12-03, issue #1223, X7 and X8): libc shims that must
// match bionic's sizes, not MSVC's.
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// - TranslateScanfFmt: rewrites a bionic scanf format for MSVC's scanf. Moved here from
//   bionic_libc.cpp unchanged, except that on 32-bit guests %p becomes %x (X7): MSVC
//   stores a %p as an 8-byte pointer, but a 32-bit guest's pointer slot is 4 bytes.
// - FillBionicLconv: bionic's `struct lconv` for the "C" locale (X8). localeconv()
//   returned MSVC's own lconv, a host pointer that a 32-bit guest gets truncated.
// Docs: pc_port/docs/pc-libc-sizes.md.
//
// Plain C++17, no Windows headers: tested on any compiler by tests/test_libc_compat.cpp.
#pragma once

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

namespace prr_libc {

// Returns {MSVC format, number of pointer arguments it consumes}.
// On AArch64 (LP64), %ld/%lu/%lx/%zd are 64-bit, while on ARM32 (ILP32) they are 32-bit like MSVC.
inline std::pair<std::string, int> TranslateScanfFmt(const char* fmt, bool a32) {
    std::string out;
    int nargs = 0;
    if (!fmt) return {out, 0};
    for (const char* p = fmt; *p; ) {
        if (*p != '%') { out.push_back(*p++); continue; }
        out.push_back(*p++);
        if (*p == '%') { out.push_back(*p++); continue; }
        bool suppress = false;
        if (*p == '*') { suppress = true; out.push_back(*p++); }
        while (*p >= '0' && *p <= '9') out.push_back(*p++);
        if (!a32 && *p == 'l' && p[1] != 'l' &&
            (p[1] == 'd' || p[1] == 'i' || p[1] == 'u' || p[1] == 'o' || p[1] == 'x' || p[1] == 'X')) {
            out.append("ll");
            ++p;
        } else if (*p == 'j' || (!a32 && (*p == 'z' || *p == 't'))) {
            out.append("ll");
            ++p;
        } else if (a32 && (*p == 'z' || *p == 't')) {
            ++p; // 32-bit int on ARM32
        } else if (*p == 'l' && p[1] == 'l') {
            out.append("ll");
            p += 2;
        } else if (*p == 'h' && p[1] == 'h') {
            out.append("hh");
            p += 2;
        } else if (*p == 'h' || *p == 'l' || *p == 'L') {
            out.push_back(*p++);
        }
        if (*p == '[') {
            out.push_back(*p++);
            if (*p == '^') out.push_back(*p++);
            if (*p == ']') out.push_back(*p++);
            while (*p && *p != ']') out.push_back(*p++);
            if (*p == ']') out.push_back(*p++);
        } else if (a32 && *p == 'p') {
            // PRR (X7): a 32-bit guest's pointer is 4 bytes. %x reads the same hex text
            // (an optional 0x included) into an unsigned int, 4 bytes on MSVC.
            out.push_back('x');
            ++p;
        } else if (*p) {
            out.push_back(*p++);
        }
        if (!suppress) ++nargs;
    }
    return {out, nargs};
}

// bionic's struct lconv: 10 char* fields, then 14 char fields
// (int_frac_digits .. int_n_sign_posn). 96 bytes on 64-bit, 56 on 32-bit.
constexpr std::size_t kLconvPtrFields = 10;
constexpr std::size_t kLconvCharFields = 14;
constexpr std::size_t LconvSize(std::size_t ptr_size) {
    return (kLconvPtrFields * ptr_size + kLconvCharFields + ptr_size - 1) / ptr_size * ptr_size;
}

// Fills `out` (LconvSize(ptr_size) bytes) with the "C" locale, as bionic's localeconv()
// returns it: decimal_point = ".", every other string "", every char field CHAR_MAX.
// `dot_addr` and `empty_addr` are guest addresses of "." and "".
inline void FillBionicLconv(std::uint8_t* out, std::size_t ptr_size,
                            std::uint64_t dot_addr, std::uint64_t empty_addr) {
    std::memset(out, 0, LconvSize(ptr_size));
    for (std::size_t i = 0; i < kLconvPtrFields; ++i) {
        const std::uint64_t v = (i == 0) ? dot_addr : empty_addr;
        if (ptr_size == 4) {
            const std::uint32_t v32 = static_cast<std::uint32_t>(v);
            std::memcpy(out + i * 4, &v32, 4);
        } else {
            std::memcpy(out + i * 8, &v, 8);
        }
    }
    std::memset(out + kLconvPtrFields * ptr_size, CHAR_MAX, kLconvCharFields);
}

}  // namespace prr_libc
