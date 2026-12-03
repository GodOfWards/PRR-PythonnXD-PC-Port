// PRR: tests for the launcher's "Clear data" target checks (V4 fix, pc_port/docs/pc-clear-data.md),
// and upstream 1.3.1's Delete version and profile.ini going through them (issue #1223).
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with, endorsed or
// supported by Electronic Arts.
//
// Every folder lives under a temp directory; the guard is built by hand so no real user
// folder is ever a target.

#include "dist_tools.h"
#include "port_folder_marker.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            std::exit(1);                                                                   \
        }                                                                                   \
    } while (0)

namespace fs = std::filesystem;

namespace {

void Touch(const fs::path& p, const char* text = "x") {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
}

bool Resolves(const fs::path& ud, const fs::path& wb, const ClearDataGuard& g, size_t expect_targets) {
    std::vector<ClearDataTarget> t;
    std::string st;
    const bool ok = ResolveClearTargets(ud, wb, g, t, st);
    if (!ok) std::fprintf(stdout, "  refused: %s\n", st.c_str());
    return ok && t.size() == expect_targets;
}

bool Refused(const fs::path& ud, const fs::path& wb, const ClearDataGuard& g) {
    std::vector<ClearDataTarget> t;
    std::string st;
    const bool ok = ResolveClearTargets(ud, wb, g, t, st);
    return !ok && t.empty() && st.find("Nothing was deleted") != std::string::npos;
}

size_t CountBackups(const fs::path& dir) {
    size_t n = 0;
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
        const auto name = e.path().filename().string();
        if (name.rfind("prr_clear_backup_", 0) == 0 && e.path().extension() == ".zip") ++n;
    }
    return n;
}

}  // namespace

int main() {
    std::error_code ec;
    const fs::path tmp = fs::temp_directory_path() / "prr_test_clear_data";
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // Stand-ins for the protected folders.
    const fs::path home = tmp / "home";
    const fs::path desktop = home / "Desktop";
    const fs::path exe = tmp / "port";           // exe folder = base folder
    const fs::path apk_dir = tmp / "apks";
    const fs::path data = tmp / "com.ea.games.r3_row" / "files";
    for (const auto& d : {home, desktop, exe, apk_dir, data}) fs::create_directories(d, ec);
    Touch(desktop / "photo.jpg");
    Touch(apk_dir / "rr3.apk");
    Touch(exe / "rr3_pc.exe");

    ClearDataGuard g;
    g.keep = {exe, apk_dir / "rr3.apk", apk_dir, data, home, desktop};
    g.data_dir = data;
    g.default_userdata = exe / "userdata";

    // --- PortWorkBinsRoot: one fixed form, no searching upwards ---
    CHECK(PortWorkBinsRoot(exe / "work_bins" / "lib" / "arm64-v8a") == (exe / "work_bins").lexically_normal());
    CHECK(PortWorkBinsRoot(exe / "WORK_BINS" / "LIB" / "ARM64-V8A") == (exe / "WORK_BINS").lexically_normal());
    CHECK(PortWorkBinsRoot(exe / "libs") == (exe / "libs").lexically_normal());
    CHECK(PortWorkBinsRoot(exe / "a" / "work_bins" / "x") == (exe / "a" / "work_bins" / "x").lexically_normal());
    CHECK(PortWorkBinsIsNested(exe / "work_bins" / "lib" / "arm64-v8a"));
    CHECK(!PortWorkBinsIsNested(exe / "libs"));
    CHECK(PortWorkBinsRoot({}).empty());

    // --- Nothing there: nothing to do ---
    CHECK(Resolves(exe / "userdata", exe / "work_bins" / "lib" / "arm64-v8a", g, 0));

    // --- Protected folders and folders containing them are refused ---
    CHECK(Refused(home, {}, g));                     // the user's home
    CHECK(Refused(desktop, {}, g));                  // a shell folder
    CHECK(Refused(tmp, {}, g));                      // contains home, exe, APK, data
    CHECK(Refused(exe, {}, g));                      // the exe folder itself
    CHECK(Refused(apk_dir, {}, g));                  // the APK folder
    CHECK(Refused(data.parent_path(), {}, g));       // contains the data folder
    CHECK(Refused(data, {}, g));                     // the data folder
    fs::create_directories(data / "doc", ec);
    CHECK(Refused(data / "doc", {}, g));             // inside the data folder
    CHECK(Refused({}, desktop, g));                  // work_bins_dir = Desktop (old: deleted it)
    {
        ClearDataGuard none;
        const fs::path root = tmp.root_path();
        CHECK(Refused(root, {}, none));              // a drive root, even with no guard
    }

    // --- A plain file is not a folder ---
    Touch(tmp / "notafolder");
    CHECK(Refused(tmp / "notafolder", {}, g));

    // --- Unmarked custom folders: only port files are accepted ---
    const fs::path ud_clean = tmp / "custom_ud_clean";
    fs::create_directories(ud_clean / "doc", ec);
    fs::create_directories(ud_clean / "cache", ec);
    fs::create_directories(ud_clean / ".depot", ec);
    fs::create_directories(ud_clean / "doc_backup_20261201_101010", ec);
    Touch(ud_clean / "device_uid.txt");
    CHECK(Resolves(ud_clean, {}, g, 1));

    const fs::path ud_stray = tmp / "custom_ud_stray";
    fs::create_directories(ud_stray / "doc", ec);
    Touch(ud_stray / "tax_return.pdf");
    CHECK(Refused(ud_stray, {}, g));

    // Marked folders are accepted even after the game wrote its own files there.
    WritePortFolderMarker(ud_stray, PortFolderKind::Userdata);
    CHECK(HasPortFolderMarker(ud_stray));
    CHECK(Resolves(ud_stray, {}, g, 1));

    // --- Migration: unmarked default userdata with game files ---
    const fs::path ud_def = exe / "userdata";
    fs::create_directories(ud_def / "doc", ec);
    Touch(ud_def / "some_game_file.bin");
    CHECK(Refused(ud_def, {}, g));                   // no _proc: no sign the port used it
    Touch(ud_def / "_proc" / "cpuinfo");
    CHECK(Resolves(ud_def, {}, g, 1));               // default path + port fingerprint
    const fs::path ud_def_like = tmp / "elsewhere" / "userdata";
    fs::create_directories(ud_def_like / "doc", ec);
    Touch(ud_def_like / "some_game_file.bin");
    Touch(ud_def_like / "_proc" / "cpuinfo");
    CHECK(Refused(ud_def_like, {}, g));              // same content, not the default path

    // --- work_bins forms ---
    const fs::path wb_dir = exe / "work_bins" / "lib" / "arm64-v8a";
    Touch(wb_dir / "libRealRacing3.so");
    Touch(wb_dir / "libc++_shared.so");
    CHECK(Resolves({}, wb_dir, g, 1));               // unmarked, only .so files
    Touch(exe / "work_bins" / "readme.txt");
    CHECK(Refused({}, wb_dir, g));                   // something else in the root
    fs::remove(exe / "work_bins" / "readme.txt", ec);

    const fs::path wb_flat = tmp / "flat_libs";
    Touch(wb_flat / "libRealRacing3.so");
    CHECK(Resolves({}, wb_flat, g, 1));
    Touch(wb_flat / "notes.txt");
    CHECK(Refused({}, wb_flat, g));

    // A lib\arm64-v8a inside a folder with other content: the parent is never searched past.
    const fs::path proj = tmp / "my_project";
    Touch(proj / "src" / "main.c");
    Touch(proj / "lib" / "arm64-v8a" / "libRealRacing3.so");
    CHECK(Refused({}, proj / "lib" / "arm64-v8a", g));

    // --- MarkPortFolderIfOurs ---
    const fs::path m1 = tmp / "mark_clean";
    fs::create_directories(m1 / "cache", ec);
    MarkPortFolderIfOurs(m1, PortFolderKind::Userdata);
    CHECK(HasPortFolderMarker(m1));
    const fs::path m2 = tmp / "mark_stray";
    Touch(m2 / "holiday.mp4");
    MarkPortFolderIfOurs(m2, PortFolderKind::Userdata);
    CHECK(!HasPortFolderMarker(m2));
    MarkPortFolderIfOurs(exe / "work_bins", PortFolderKind::WorkBins, wb_dir);
    CHECK(HasPortFolderMarker(exe / "work_bins"));
    CHECK(Resolves({}, wb_dir, g, 1));               // marker does not break the content check
    MarkPortFolderIfOurs(proj, PortFolderKind::WorkBins, proj / "lib" / "arm64-v8a");
    CHECK(!HasPortFolderMarker(proj));

    // --- One refused target: nothing at all is deleted ---
    {
        std::string st;
        CHECK(!ClearPortRuntimeFolders(ud_def_like, wb_dir, g, exe, st));
        CHECK(fs::exists(wb_dir / "libRealRacing3.so", ec));
        CHECK(fs::exists(ud_def_like / "doc", ec));
        CHECK(CountBackups(exe) == 0);
    }

    // --- Backup fails: nothing is deleted ---
    Touch(ud_def / "doc" / "character.2.dat", "SAVE");
    Touch(ud_def / "doc" / "sub" / "extra.dat", "MORE");
    {
        Touch(tmp / "a_file");
        std::string st;
        CHECK(!ClearPortRuntimeFolders(ud_def, wb_dir, g, tmp / "a_file" / "sub", st));
        CHECK(st.find("Nothing was deleted") != std::string::npos);
        CHECK(fs::exists(ud_def / "doc" / "character.2.dat", ec));
        CHECK(fs::exists(wb_dir / "libRealRacing3.so", ec));
    }
    {
        std::string st;                                // backup folder inside a target
        CHECK(!ClearPortRuntimeFolders(ud_def, wb_dir, g, ud_def / "backups", st));
        CHECK(fs::exists(ud_def / "doc" / "character.2.dat", ec));
    }

    // --- Normal clear: backup zip next to the exe, then both folders go ---
    {
        std::string st;
        CHECK(ClearPortRuntimeFolders(ud_def, wb_dir, g, exe, st));
        std::fprintf(stdout, "  %s\n", st.c_str());
        CHECK(!fs::exists(ud_def, ec));
        CHECK(!fs::exists(exe / "work_bins", ec));
        CHECK(CountBackups(exe) == 1);
        CHECK(fs::exists(exe / "rr3_pc.exe", ec));     // the exe folder itself is untouched
        CHECK(fs::exists(desktop / "photo.jpg", ec));
        CHECK(st.find("backed up") != std::string::npos);
    }

    // --- No saves: no backup needed ---
    {
        std::string st;
        CHECK(ClearPortRuntimeFolders(ud_clean, {}, g, exe, st));
        CHECK(!fs::exists(ud_clean, ec));
        CHECK(CountBackups(exe) == 1);
    }

    // --- PRR (issue #1223): upstream 1.3.1's Delete version takes the same checks ---
    {
        const fs::path base = tmp / "vbase";
        const fs::path vroot = base / "versions";
        fs::create_directories(vroot, ec);
        Touch(base / "rr3_pc.exe");
        ClearDataGuard vg = g;
        vg.keep.push_back(base);
        vg.keep.push_back(vroot);
        std::string st;

        // Ids the port never makes are refused before any file call.
        CHECK(!DeleteVersionProfile(base, "..", vg, tmp, st));
        CHECK(!DeleteVersionProfile(base, "../port", vg, tmp, st));
        CHECK(!DeleteVersionProfile(base, "CON", vg, tmp, st));
        CHECK(!DeleteVersionProfile(base, "My Version", vg, tmp, st));  // upstream deleted "My-Version"
        CHECK(fs::exists(exe / "rr3_pc.exe", ec));
        CHECK(DeleteVersionProfile(base, "RR3-v1.0", vg, tmp, st));       // absent: nothing to do

        // A version folder made by 1.3.1 (no markers), played once: accepted, saves backed up.
        auto make_version = [&](const std::string& id) {
            const fs::path r = vroot / id;
            Touch(r / "work_bins" / "lib" / "arm64-v8a" / "libRealRacing3.so");
            Touch(r / "userdata" / "doc" / "character.2.dat", "SAVE");
            Touch(r / "userdata" / "_proc" / "cpuinfo");
            Touch(r / "userdata" / "some_game_file.bin");
            Touch(r / "profile.ini", "online_mode=true\n");
            return r;
        };
        // One backup folder per case: two backups in the same second would share a name.
        const fs::path b1 = tmp / "bk1", b2 = tmp / "bk2", b3 = tmp / "bk3";
        for (const auto& d : {b1, b2, b3}) fs::create_directories(d, ec);
        const fs::path v1 = make_version("RR3-v14.0.1");
        CHECK(DeleteVersionProfile(base, "RR3-v14.0.1", vg, b1, st));
        std::fprintf(stdout, "  %s\n", st.c_str());
        CHECK(!fs::exists(v1, ec));
        CHECK(CountBackups(b1) == 1);
        CHECK(fs::exists(vroot, ec));                  // the versions folder stays

        // Player's file in the version folder: refused, nothing deleted.
        const fs::path v2 = make_version("Project-Resurrection");
        Touch(v2 / "notes.txt");
        CHECK(!DeleteVersionProfile(base, "Project-Resurrection", vg, b2, st));
        CHECK(fs::exists(v2 / "userdata" / "doc" / "character.2.dat", ec));
        fs::remove(v2 / "notes.txt", ec);

        // Marked version folder, but its userdata holds stray files and no port fingerprint.
        WritePortFolderMarker(v2, PortFolderKind::VersionRoot);
        fs::remove_all(v2 / "userdata" / "_proc", ec);
        CHECK(!DeleteVersionProfile(base, "Project-Resurrection", vg, b2, st));
        CHECK(fs::exists(v2 / "userdata" / "doc" / "character.2.dat", ec));

        // The APK (a protected path) inside the version folder: refused.
        Touch(v2 / "userdata" / "_proc" / "cpuinfo");
        vg.keep.push_back(v2 / "userdata" / "game.apk");
        Touch(v2 / "userdata" / "game.apk");
        CHECK(!DeleteVersionProfile(base, "Project-Resurrection", vg, b2, st));
        CHECK(fs::exists(v2, ec));
        vg.keep.pop_back();
        fs::remove(v2 / "userdata" / "game.apk", ec);
        CHECK(CountBackups(b2) == 0);                  // refusals wrote no backup
        CHECK(DeleteVersionProfile(base, "Project-Resurrection", vg, b2, st));
        CHECK(!fs::exists(v2, ec));
        CHECK(CountBackups(b2) == 1);

        // Legacy (empty id) goes through Clear data: stray files refused, port files accepted.
        Touch(base / "userdata" / "doc" / "character.2.dat", "SAVE");
        Touch(base / "userdata" / "tax_return.pdf");
        Touch(base / "work_bins" / "lib" / "arm64-v8a" / "libRealRacing3.so");
        CHECK(!DeleteVersionProfile(base, "", vg, b3, st));
        CHECK(fs::exists(base / "userdata" / "tax_return.pdf", ec));
        fs::remove(base / "userdata" / "tax_return.pdf", ec);
        CHECK(DeleteVersionProfile(base, "", vg, b3, st));
        CHECK(!fs::exists(base / "userdata", ec));
        CHECK(!fs::exists(base / "work_bins", ec));
        CHECK(fs::exists(base / "rr3_pc.exe", ec));
        CHECK(CountBackups(b3) == 1);

        // profile.ini never turns Online mode on (S1); "off" applies.
        Touch(vroot / "RR3-v7.6.0" / "profile.ini", "apk_path=x.apk\nonline_mode=true\n");
        PcConfig c;
        c.online_mode = false;
        bool wants = false;
        CHECK(LoadVersionProfileMeta(base, "RR3-v7.6.0", c, &wants));
        CHECK(!c.online_mode);
        CHECK(wants);
        CHECK(c.active_version == "RR3-v7.6.0");
        Touch(vroot / "RR3-v7.6.0" / "profile.ini", "online_mode=false\n");
        c.online_mode = true;
        CHECK(LoadVersionProfileMeta(base, "RR3-v7.6.0", c, &wants));
        CHECK(!c.online_mode);
        CHECK(!wants);
        PcConfig before = c;
        CHECK(!LoadVersionProfileMeta(base, "..", c, &wants));
        CHECK(c.active_version == before.active_version && c.userdata_dir == before.userdata_dir);
        CHECK(SanitizeVersionProfileId("con") == "RR3-Custom");
        CHECK(SanitizeVersionProfileId("RR3 v14.0.1") == "RR3-v14.0.1");

        // Upstream 274e8a4's New version (CreateVersionProfile), issue #1223.
        // Typed names: device names refused with a reason; anything else stays inside versions\.
        std::string id, why;
        for (const char* bad : {"", "   ", "---", "CON", "nul.txt", "com1", "LPT9", "  aux  "}) {
            CHECK(!VersionProfileIdFromName(bad, id, why));
            CHECK(!why.empty());
        }
        CHECK(VersionProfileIdFromName("..\\..\\Documents", id, why) && id == "Documents");
        CHECK(VersionProfileIdFromName("C:\\Users\\me", id, why) && id == "CUsersme");
        CHECK(VersionProfileIdFromName("/etc/x", id, why) && id == "etcx");
        CHECK(VersionProfileIdFromName("14.0.1. . ", id, why) && id == "14.0.1");
        CHECK(VersionProfileIdFromName("CONSOLE", id, why) && id == "CONSOLE");  // only exact device names
        CHECK(VersionProfileIdFromName("My PRR Snapshot", id, why) && id == "My-PRR-Snapshot");

        PcConfig nc;
        nc.online_mode = true;
        nc.readonly_files_dir = data.string();
        std::string nid, nst;
        CHECK(!CreateVersionProfile(base, "CON", nc, nid, nst));
        CHECK(!fs::exists(vroot / "RR3-Custom", ec));  // upstream made this folder for "CON"
        CHECK(!fs::exists(vroot / "CON", ec));
        CHECK(CreateVersionProfile(base, "..\\..\\port\\evil", nc, nid, nst));
        CHECK(nid == "portevil");
        CHECK(fs::is_directory(vroot / nid, ec));
        CHECK(fs::exists(exe / "rr3_pc.exe", ec));
        CHECK(!fs::exists(exe / "evil", ec));
        // A new version starts offline with no paths (S1), and every folder it made is marked (V4).
        CHECK(!nc.online_mode && nc.apk_path.empty() && nc.readonly_files_dir.empty());
        CHECK(nc.active_version == nid);
        CHECK(HasPortFolderMarker(vroot / nid));
        CHECK(HasPortFolderMarker(vroot / nid / "userdata"));
        CHECK(HasPortFolderMarker(vroot / nid / "work_bins"));
        CHECK(fs::is_regular_file(vroot / nid / "profile.ini", ec));
        CHECK(!CreateVersionProfile(base, "..\\..\\port\\evil", nc, nid, nst));  // already exists
        // ... so Delete version accepts it, and the game's saves in it are backed up first.
        Touch(vroot / nid / "userdata" / "doc" / "character.2.dat", "SAVE");
        const fs::path b4 = tmp / "bk4";
        fs::create_directories(b4, ec);
        CHECK(DeleteVersionProfile(base, nid, vg, b4, st));
        CHECK(!fs::exists(vroot / nid, ec));
        CHECK(CountBackups(b4) == 1);

        // Legacy profile.ini: kept in <base>, never in the game-writable userdata (S4), and it
        // can't turn Online mode on either (S1).
        PcConfig lc;
        lc.apk_path = (apk_dir / "rr3.apk").string();
        lc.online_mode = true;
        CHECK(SaveVersionProfileMeta(base, "", lc));
        CHECK(fs::is_regular_file(base / "profile.ini", ec));
        CHECK(!fs::exists(base / "userdata" / "profile.ini", ec));
        Touch(base / "userdata" / "profile.ini", "readonly_files_dir=C:\\Users\nonline_mode=true\n");
        lc.online_mode = false;
        CHECK(LoadVersionProfileMeta(base, "", lc, &wants));
        CHECK(lc.readonly_files_dir.empty());                       // the game's file is ignored
        CHECK(lc.apk_path == (apk_dir / "rr3.apk").string());
        CHECK(!lc.online_mode);
        CHECK(wants);
    }

    fs::remove_all(tmp, ec);
    std::fprintf(stdout, "test_clear_data: all checks passed\n");
    return 0;
}
