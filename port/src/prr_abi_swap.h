// PRR (Project Resurrection, 2026-12-03, issue #1223, X2): replace a version's lib folder,
// copy before delete.
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Upstream's Extract deleted versions\<id>\work_bins\lib\<abi> (and the other ABI's folder)
// before copying the new libs in, so a failed copy left the version with no libs. Here:
//   1. the current <abi> folder is moved aside to `backup` (a rename, same volume);
//   2. the new libs are copied from `staged` into a fresh <abi> folder;
//   3. only when every copy succeeded is `other_abi` deleted (the caller deletes `backup`
//      with its staging folder);
//   4. if a copy fails, the partial folder is removed and the old one renamed back.
// The caller has already checked both folders under the V4 rules (PrrCheckAbiDirRemovable).
// Docs: pc_port/docs/pc-extract-copy-first.md.
//
// Plain C++17 std::filesystem, no Windows headers: tested on any compiler by
// tests/test_abi_swap.cpp. `copy_one(from, to, ec)` is the file copy; tests inject failures.
#pragma once

#include <filesystem>
#include <string>
#include <system_error>

namespace prr_abi {

enum class SwapResult {
    Ok,             // new libs in place; old ones (backup) and other_abi deleted or to be deleted
    NothingChanged, // couldn't move the current folder aside; dst untouched
    RolledBack,     // a copy failed; the old folder is back in place
    OldLibsInBackup // a copy failed and the old folder couldn't be put back: it is in `backup`
};

inline void DefaultCopy(const std::filesystem::path& from, const std::filesystem::path& to,
                        std::error_code& ec) {
    std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, ec);
}

template <typename CopyOne>
SwapResult ReplaceAbiDir(const std::filesystem::path& staged,
                         const std::filesystem::path& dst_abi,
                         const std::filesystem::path& other_abi,
                         const std::filesystem::path& backup,
                         std::string& out_error,
                         CopyOne&& copy_one) {
    out_error.clear();
    std::error_code ec;

    // 1. Move the current libs aside (nothing deleted yet).
    bool moved = false;
    if (std::filesystem::exists(dst_abi, ec)) {
        std::filesystem::rename(dst_abi, backup, ec);
        if (ec) {
            out_error = ec.message();
            return SwapResult::NothingChanged;
        }
        moved = true;
    }

    // 2. Copy the new libs into a fresh folder.
    std::error_code copy_ec;
    std::filesystem::create_directories(dst_abi, copy_ec);
    if (!copy_ec) {
        for (const auto& entry : std::filesystem::directory_iterator(staged, copy_ec)) {
            std::error_code fec;
            if (!entry.is_regular_file(fec)) continue;
            copy_one(entry.path(), dst_abi / entry.path().filename(), copy_ec);
            if (copy_ec) break;
        }
    }

    // 4. Undo on failure.
    if (copy_ec) {
        out_error = copy_ec.message();
        std::error_code rec;
        std::filesystem::remove_all(dst_abi, rec);
        if (moved) {
            std::filesystem::rename(backup, dst_abi, rec);
            if (rec) {
                out_error += "; putting the old libraries back failed: " + rec.message();
                return SwapResult::OldLibsInBackup;
            }
        }
        return SwapResult::RolledBack;
    }

    // 3. The copy is complete: the other ABI's folder can go.
    std::filesystem::remove_all(other_abi, ec);
    return SwapResult::Ok;
}

inline SwapResult ReplaceAbiDir(const std::filesystem::path& staged,
                                const std::filesystem::path& dst_abi,
                                const std::filesystem::path& other_abi,
                                const std::filesystem::path& backup,
                                std::string& out_error) {
    return ReplaceAbiDir(staged, dst_abi, other_abi, backup, out_error, DefaultCopy);
}

}  // namespace prr_abi
