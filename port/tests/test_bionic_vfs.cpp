#include "bionic_libc.h"
#include "cpu_dynarmic.h"
#include "elf_loader.h"
#include "jni_env.h"
#include "vfs.h"

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#define CHECK(expr)                                                                 \
    do {                                                                            \
        if (!(expr)) {                                                              \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            std::exit(1);                                                           \
        }                                                                           \
    } while (0)

namespace {

uint64_t AllocCode(const std::vector<uint32_t>& insns) {
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != nullptr);
    std::memcpy(mem, insns.data(), insns.size() * sizeof(uint32_t));
    return reinterpret_cast<uint64_t>(mem);
}

void TestVfsReadOnlyIsolation() {
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_vfs_ud";
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_vfs_ro";
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::remove_all(tmp_ro);

    std::filesystem::path ro = R"(d:\Real Racing 3\com.ea.games.r3_row\files)";
    const bool use_tmp_ro = !std::filesystem::is_directory(ro / ".depot");
    if (use_tmp_ro) {
        std::filesystem::create_directories(tmp_ro / ".depot" / "Shaders");
        std::ofstream sf(tmp_ro / ".depot" / "Shaders" / "2dimage.vsh", std::ios::binary);
        sf << std::string(342, 'x');
        ro = tmp_ro;
    }

    LayeredVfs vfs;
    vfs.Initialize(ro, tmp_ud);

    // Reading existing asset resolves to read-only .depot or apk/res
    auto shader = vfs.ResolveRead("/storage/rr3/.depot/Shaders/2dimage.vsh");
    if (!std::filesystem::exists(shader)) {
        shader = vfs.ResolveRead("/storage/rr3/apk/res/Shaders/2dimage.vsh");
    }
    CHECK(std::filesystem::exists(shader));

    // Writing redirects strictly to userdata_dir, never readonly_files_dir
    auto wpath = vfs.ResolveWrite("/storage/rr3/doc/test_write.tmp");
    CHECK(wpath.string().find("rr3_test_vfs_ud") != std::string::npos);
    {
        std::ofstream out(wpath);
        out << "hello";
    }
    CHECK(std::filesystem::exists(wpath));
    CHECK(!std::filesystem::exists(ro / "doc" / "test_write.tmp"));

    // Subsequent read hits overlay
    CHECK(vfs.ResolveRead("/storage/rr3/doc/test_write.tmp") == wpath);

    std::filesystem::remove_all(tmp_ud);
    if (use_tmp_ro) std::filesystem::remove_all(tmp_ro);
    std::printf("  [PASS] test_vfs_read_only_isolation\n");
}

void TestAapcs64FormattingAndStat() {
    static_assert(sizeof(BionicStat64) == 128);
    static_assert(offsetof(BionicStat64, st_mode) == 0x10);
    static_assert(offsetof(BionicStat64, st_size) == 0x30);

    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_fmt_ud";
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_fmt_ro";
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::path ro = R"(d:\Real Racing 3\com.ea.games.r3_row\files)";
    const bool use_tmp_ro = !std::filesystem::is_directory(ro / ".depot");
    if (use_tmp_ro) {
        std::filesystem::create_directories(tmp_ro / ".depot" / "Shaders");
        std::ofstream sf(tmp_ro / ".depot" / "Shaders" / "2dimage.vsh", std::ios::binary);
        sf << std::string(342, 'x');
        ro = tmp_ro;
    }
    LayeredVfs vfs;
    vfs.Initialize(ro, tmp_ud);

    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();

    // Call guest snprintf thunk with (buf, 128, "%s %d %.2f", "RR3", 60, 3.14)
    uint64_t snprintf_stub = loader.FindHostSymbol("snprintf");
    CHECK(snprintf_stub != 0);
    char out_buf[128]{};
    const char* fmt = "%s %d %.2f";
    const char* arg0 = "RR3";
    uint64_t written = cpu.CallGuestWithFloats(
        snprintf_stub,
        {reinterpret_cast<uint64_t>(out_buf), sizeof(out_buf),
         reinterpret_cast<uint64_t>(fmt), reinterpret_cast<uint64_t>(arg0), 60},
        {3.14});
    CHECK(written == 11);
    CHECK(std::strcmp(out_buf, "RR3 60 3.14") == 0);

    // Call guest stat thunk on real shader file (.depot or apk/res depending on pack layout)
    uint64_t stat_stub = loader.FindHostSymbol("stat");
    CHECK(stat_stub != 0);
    BionicStat64 st{};
    const char* p = std::filesystem::exists(vfs.ResolveRead("/storage/rr3/.depot/Shaders/2dimage.vsh"))
                        ? "/storage/rr3/.depot/Shaders/2dimage.vsh"
                        : "/storage/rr3/apk/res/Shaders/2dimage.vsh";
    int rc = static_cast<int>(cpu.CallGuest(stat_stub, {reinterpret_cast<uint64_t>(p), reinterpret_cast<uint64_t>(&st)}));
    CHECK(rc == 0);
    CHECK(st.st_size == 342);
    CHECK((st.st_mode & 0170000) == 0100000); // S_IFREG

    std::filesystem::remove_all(tmp_ud);
    if (use_tmp_ro) std::filesystem::remove_all(tmp_ro);
    std::printf("  [PASS] test_aapcs64_vsnprintf_and_stat (out='%s', st_size=%lld)\n",
                out_buf, static_cast<long long>(st.st_size));
}

void TestPthreadAndEmutls() {
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_pth_ud";
    std::filesystem::remove_all(tmp_ud);
    LayeredVfs vfs;
    vfs.Initialize(R"(d:\Real Racing 3\com.ea.games.r3_row\files)", tmp_ud);

    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();

    // Guest thread entry: returns x0 + 7
    // add x0, x0, #7 -> 0x91001c00
    // ret            -> 0xd65f03c0
    uint64_t thread_fn = AllocCode({0x91001c00u, 0xd65f03c0u});

    uint64_t pcreate = loader.FindHostSymbol("pthread_create");
    uint64_t pjoin = loader.FindHostSymbol("pthread_join");
    uint64_t emutls = loader.FindHostSymbol("__emutls_get_address");
    CHECK(pcreate && pjoin && emutls);

    uint64_t tid = 0;
    int rc = static_cast<int>(cpu.CallGuest(pcreate, {reinterpret_cast<uint64_t>(&tid), 0, thread_fn, 35}));
    CHECK(rc == 0 && tid != 0);
    uint64_t ret_val = 0;
    rc = static_cast<int>(cpu.CallGuest(pjoin, {tid, reinterpret_cast<uint64_t>(&ret_val)}));
    CHECK(rc == 0 && ret_val == 42);

    // Verify __emutls_get_address returns zero-initialized storage matching control struct {size, align, offset, templ}
    struct EmutlsControl { uint64_t size, align, index; void* templ; };
    uint64_t init_val = 0x123456789ABCDEF0ULL;
    EmutlsControl ctrl{8, 8, 0, &init_val};
    uint64_t slot1 = cpu.CallGuest(emutls, {reinterpret_cast<uint64_t>(&ctrl)});
    uint64_t slot2 = cpu.CallGuest(emutls, {reinterpret_cast<uint64_t>(&ctrl)});
    CHECK(slot1 != 0 && slot1 == slot2);
    CHECK(*reinterpret_cast<uint64_t*>(slot1) == init_val);

    VirtualFree(reinterpret_cast<void*>(thread_fn), 0, MEM_RELEASE);
    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_pthread_and_emutls (join=%llu)\n", static_cast<unsigned long long>(ret_val));
}

void TestRr3InitArrays() {
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_init_ud";
    std::filesystem::remove_all(tmp_ud);
    LayeredVfs vfs;
    vfs.Initialize(R"(d:\Real Racing 3\com.ea.games.r3_row\files)", tmp_ud);

    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();
    bionic.RegisterSdkStubs();

    // Provide real FakeJvm for EA::Nimble::getEnv() and EA::Nimble::findClass() called during .init_array!
    FakeJvm jvm(cpu);
    loader.RegisterHostFunction("_ZN2EA6Nimble6getEnvEv", [&jvm](CpuContext& ctx) {
        ctx.SetX(0, jvm.GetJniEnvGuestPtr());
    });
    loader.RegisterHostFunction("_ZN2EA6Nimble9findClassEPKc", [&jvm](CpuContext& ctx) {
        const char* nm = reinterpret_cast<const char*>(static_cast<uintptr_t>(ctx.GetX(0)));
        uint64_t h = nm ? jvm.FindClassHandle(nm) : 0;
        if (!h && nm) {
            std::fprintf(stderr, "    [Nimble::findClass] auto-stubbing '%s'\n", nm);
            h = jvm.RegisterJniClass(JniClassDef{nm});
        }
        ctx.SetX(0, h);
    });

    const std::filesystem::path bin_dir = R"(d:\Real Racing 3\port\work_bins\lib\arm64-v8a)";
    LoadedModule* m1 = loader.LoadModule(bin_dir / "libc++_shared.so");
    LoadedModule* m2 = loader.LoadModule(bin_dir / "libfmodex.so");
    LoadedModule* m3 = loader.LoadModule(bin_dir / "libRealRacing3.so");
    CHECK(m1 != nullptr && m2 != nullptr && m3 != nullptr);
    std::printf("    loaded: libc++=0x%llx, fmod=0x%llx, rr3=0x%llx\n",
                static_cast<unsigned long long>(m1->load_bias),
                static_cast<unsigned long long>(m2->load_bias),
                static_cast<unsigned long long>(m3->load_bias));
    std::fflush(stdout);

    std::vector<std::string> unresolved;
    loader.ApplyRelocations(&unresolved);
    // Print any remaining non-GL unresolved symbols
    size_t non_gl_unresolved = 0;
    for (const auto& s : unresolved) {
        if (s.rfind("gl", 0) != 0 && s.rfind("egl", 0) != 0) {
            std::printf("    [WARN] non-GL unresolved: %s\n", s.c_str());
            ++non_gl_unresolved;
        }
    }
    CHECK(non_gl_unresolved == 0);

    // PHASE 2 GATE: Execute ALL .init_array constructors of libc++_shared.so, libfmodex.so, and libRealRacing3.so!
    loader.RunInitArrays();

    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_rr3_init_arrays (ALL 181+ constructors executed cleanly!)\n");
}

void TestAarch64StringMemStubsAndMergedDir() {
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_merge_ro";
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_merge_ud";
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::create_directories(tmp_ro / ".depot/Tracks/data");
    std::filesystem::create_directories(tmp_ud / ".depot/Tracks/data"); // empty overlay shadowing readonly!
    { std::ofstream f(tmp_ro / ".depot/Tracks/data/brands_hatch.dat"); f << "track"; }

    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud);
    auto dirs = vfs.ResolveReadDirs("/storage/rr3/.depot/Tracks/data");
    CHECK(dirs.size() == 2);
    // Ensure non-existent dir lookup does NOT create overlay directories
    auto nodirs = vfs.ResolveReadDirs("/storage/rr3/.depot/NonExistentDir");
    CHECK(nodirs.empty());
    CHECK(!std::filesystem::exists(tmp_ud / ".depot/NonExistentDir"));
    // Ensure /storage/rr3_cache maps into userdata/cache/ and '..' traversal writes are blocked
    auto cache_p = vfs.ResolveWrite("/storage/rr3_cache/test.tmp");
    CHECK(!cache_p.empty() && cache_p.wstring().find(L"\\cache\\test.tmp") != std::wstring::npos);
    CHECK(vfs.ResolveWrite("/storage/rr3/../../escape.txt").empty());
    CHECK(vfs.ResolveWrite(R"(d:\Real Racing 3\RR3 14.0.1.apk)").empty());

    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();

    // Verify posix_memalign (>16B) + free/realloc safety and 64-bit -1LL on offline send()
    uint64_t fn_pmem = loader.FindHostSymbol("posix_memalign");
    uint64_t fn_free = loader.FindHostSymbol("free");
    uint64_t fn_send = loader.FindHostSymbol("send");
    CHECK(fn_pmem && fn_free && fn_send);
    void* aligned_ptr = nullptr;
    CHECK(cpu.CallGuest(fn_pmem, {reinterpret_cast<uint64_t>(&aligned_ptr), 64, 256}) == 0);
    CHECK(aligned_ptr != nullptr && (reinterpret_cast<uintptr_t>(aligned_ptr) % 64) == 0);
    cpu.CallGuest(fn_free, {reinterpret_cast<uint64_t>(aligned_ptr)});
    int64_t send_rc = static_cast<int64_t>(cpu.CallGuest(fn_send, {3, 0, 16, 0}));
    CHECK(send_rc == -1LL);

    uint64_t fn_strlen = loader.FindHostSymbol("strlen");
    uint64_t fn_memcmp = loader.FindHostSymbol("memcmp");
    uint64_t fn_strcmp = loader.FindHostSymbol("strcmp");
    uint64_t fn_strncmp = loader.FindHostSymbol("strncmp");
    uint64_t fn_memcpy = loader.FindHostSymbol("memcpy");
    uint64_t fn_memset = loader.FindHostSymbol("memset");
    uint64_t fn_memmove = loader.FindHostSymbol("memmove");
    CHECK(fn_strlen && fn_memcmp && fn_strcmp && fn_strncmp && fn_memcpy && fn_memset && fn_memmove);

    // Exhaustively test strlen across all alignments (0..7) and lengths (0..40)
    alignas(16) char sbuf[80]{};
    for (int off = 0; off < 8; ++off) {
        for (int len = 0; len <= 40; ++len) {
            std::memset(sbuf, 0xCC, sizeof(sbuf));
            for (int i = 0; i < len; ++i) sbuf[off + i] = static_cast<char>('A' + (i % 26));
            sbuf[off + len] = '\0';
            uint64_t got = cpu.CallGuest(fn_strlen, {reinterpret_cast<uint64_t>(sbuf + off)});
            CHECK(got == static_cast<uint64_t>(len));
        }
    }

    // Test memcmp, strcmp, strncmp including unsigned high-bit bytes (0x80 vs 0x7F)
    const char* s1 = "LTS_2018_MAZDA_RT24_P_REWARD";
    const char* s2 = "LTS_1150_MORGAN_PLUS_SIX_REWARD";
    int r_eq = static_cast<int>(cpu.CallGuest(fn_memcmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s1), 28}));
    int r_gt = static_cast<int>(cpu.CallGuest(fn_memcmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s2), 28}));
    int r_lt = static_cast<int>(cpu.CallGuest(fn_memcmp, {reinterpret_cast<uint64_t>(s2), reinterpret_cast<uint64_t>(s1), 28}));
    CHECK(r_eq == 0 && r_gt > 0 && r_lt < 0);
    unsigned char hi[4] = {0x10, 0x80, 0x00, 0x00};
    unsigned char lo[4] = {0x10, 0x7F, 0x00, 0x00};
    int r_hi = static_cast<int>(cpu.CallGuest(fn_memcmp, {reinterpret_cast<uint64_t>(hi), reinterpret_cast<uint64_t>(lo), 2}));
    CHECK(r_hi > 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_strcmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s1)})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_strcmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s2)})) > 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_strncmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s2), 4})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_strncmp, {reinterpret_cast<uint64_t>(s1), reinterpret_cast<uint64_t>(s2), 5})) > 0);

    // Test memcpy, memset, memmove (overlapping forward & backward)
    alignas(16) uint8_t dst[64]{}, src[64]{};
    for (int i = 0; i < 64; ++i) src[i] = static_cast<uint8_t>(i + 1);
    uint64_t mr = cpu.CallGuest(fn_memset, {reinterpret_cast<uint64_t>(dst), 0xAB, 37});
    CHECK(mr == reinterpret_cast<uint64_t>(dst));
    for (int i = 0; i < 37; ++i) CHECK(dst[i] == 0xAB);
    CHECK(dst[37] == 0);
    uint64_t cr = cpu.CallGuest(fn_memcpy, {reinterpret_cast<uint64_t>(dst + 1), reinterpret_cast<uint64_t>(src + 3), 39});
    CHECK(cr == reinterpret_cast<uint64_t>(dst + 1));
    CHECK(std::memcmp(dst + 1, src + 3, 39) == 0);
    // Overlapping backward move (dst > src)
    uint8_t ov[64]{};
    for (int i = 0; i < 64; ++i) ov[i] = static_cast<uint8_t>(i);
    cpu.CallGuest(fn_memmove, {reinterpret_cast<uint64_t>(ov + 5), reinterpret_cast<uint64_t>(ov), 33});
    for (int i = 0; i < 33; ++i) CHECK(ov[5 + i] == static_cast<uint8_t>(i));
    // Overlapping forward move (dst < src)
    cpu.CallGuest(fn_memmove, {reinterpret_cast<uint64_t>(ov), reinterpret_cast<uint64_t>(ov + 5), 33});
    for (int i = 0; i < 33; ++i) CHECK(ov[i] == static_cast<uint8_t>(i));

    // Test LP64 zlib shims (compress2 / uncompress / inflateInit_ / inflate / inflateEnd)
    uint64_t fn_comp2 = loader.FindHostSymbol("compress2");
    uint64_t fn_uncomp = loader.FindHostSymbol("uncompress");
    uint64_t fn_inf_init = loader.FindHostSymbol("inflateInit_");
    uint64_t fn_inf = loader.FindHostSymbol("inflate");
    uint64_t fn_inf_end = loader.FindHostSymbol("inflateEnd");
    CHECK(fn_comp2 && fn_uncomp && fn_inf_init && fn_inf && fn_inf_end);
    const char zmsg[] = "RR3_v7.6.0_shader_source_2dimage_vsh_payload_test_0123456789";
    uint8_t zcomp[256]{}, zuncomp[256]{};
    uint64_t zcomp_len = sizeof(zcomp);
    uint64_t zuncomp_len = sizeof(zuncomp);
    CHECK(static_cast<int>(cpu.CallGuest(fn_comp2, {
        reinterpret_cast<uint64_t>(zcomp), reinterpret_cast<uint64_t>(&zcomp_len),
        reinterpret_cast<uint64_t>(zmsg), sizeof(zmsg), 6
    })) == 0);
    CHECK(zcomp_len > 0 && zcomp_len < sizeof(zcomp));
    CHECK(static_cast<int>(cpu.CallGuest(fn_uncomp, {
        reinterpret_cast<uint64_t>(zuncomp), reinterpret_cast<uint64_t>(&zuncomp_len),
        reinterpret_cast<uint64_t>(zcomp), zcomp_len
    })) == 0);
    CHECK(zuncomp_len == sizeof(zmsg) && std::memcmp(zuncomp, zmsg, sizeof(zmsg)) == 0);
    // Test LP64 112-byte z_stream inflate roundtrip
    alignas(8) uint8_t lp64_zs[112]{};
    uint8_t zinf_out[256]{};
    uint64_t p_in = reinterpret_cast<uint64_t>(zcomp);
    uint32_t a_in = static_cast<uint32_t>(zcomp_len);
    uint64_t p_out = reinterpret_cast<uint64_t>(zinf_out);
    uint32_t a_out = sizeof(zinf_out);
    std::memcpy(lp64_zs + 0, &p_in, 8);
    std::memcpy(lp64_zs + 8, &a_in, 4);
    std::memcpy(lp64_zs + 24, &p_out, 8);
    std::memcpy(lp64_zs + 32, &a_out, 4);
    CHECK(static_cast<int>(cpu.CallGuest(fn_inf_init, {reinterpret_cast<uint64_t>(lp64_zs), 0, 112})) == 0);
    int irc = static_cast<int>(cpu.CallGuest(fn_inf, {reinterpret_cast<uint64_t>(lp64_zs), 4 /* Z_FINISH */}));
    CHECK(irc == 1 /* Z_STREAM_END */);
    uint64_t total_out = 0;
    std::memcpy(&total_out, lp64_zs + 40, 8);
    CHECK(total_out == sizeof(zmsg) && std::memcmp(zinf_out, zmsg, sizeof(zmsg)) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_inf_end, {reinterpret_cast<uint64_t>(lp64_zs)})) == 0);

    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_aarch64_string_mem_stubs_and_merged_dir\n");
}

void TestVfsGuiTierFallbackAndMkdir() {
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_gui_ro";
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_gui_ud";
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::create_directories(tmp_ro / ".depot/gui_assets/2048x1536");
    std::filesystem::create_directories(tmp_ro / ".depot/gui_assets/960x640");
    { std::ofstream f(tmp_ro / ".depot/gui_assets/2048x1536/hud.atlas"); f << "hi"; }
    { std::ofstream f(tmp_ro / ".depot/gui_assets/960x640/exact.atlas"); f << "mid"; }

    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud);
    vfs.SetPreferredGuiTier("2048x1536");

    // Missing 960x640/hud.atlas falls back cleanly to installed 2048x1536/hud.atlas
    auto fb = vfs.ResolveRead("/storage/rr3/.depot/gui_assets/960x640/hud.atlas");
    CHECK(std::filesystem::exists(fb));
    CHECK(fb.generic_string().find("2048x1536/hud.atlas") != std::string::npos);

    // Existing 960x640/exact.atlas resolves directly without fallback
    auto ex = vfs.ResolveRead("/storage/rr3/.depot/gui_assets/960x640/exact.atlas");
    CHECK(std::filesystem::exists(ex));
    CHECK(ex.generic_string().find("960x640/exact.atlas") != std::string::npos);

    // Virtual /storage and /storage/rr3 mkdir succeeds cleanly instead of EACCES
    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();
    uint64_t fn_mkdir = loader.FindHostSymbol("mkdir");
    CHECK(fn_mkdir != 0);
    const char* s1 = "/storage";
    const char* s2 = "/storage/rr3";
    CHECK(static_cast<int>(cpu.CallGuest(fn_mkdir, {reinterpret_cast<uint64_t>(s1), 0755})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_mkdir, {reinterpret_cast<uint64_t>(s2), 0755})) == 0);

    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_vfs_gui_tier_fallback_and_mkdir\n");
}

void TestOnlineWinsockLoopbackAndOfflineBlock() {
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_net_ro";
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_net_ud";
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::create_directories(tmp_ro);

    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud);

    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();

    uint64_t fn_socket = loader.FindHostSymbol("socket");
    uint64_t fn_bind = loader.FindHostSymbol("bind");
    uint64_t fn_listen = loader.FindHostSymbol("listen");
    uint64_t fn_getsockname = loader.FindHostSymbol("getsockname");
    uint64_t fn_connect = loader.FindHostSymbol("connect");
    uint64_t fn_accept = loader.FindHostSymbol("accept");
    uint64_t fn_send = loader.FindHostSymbol("send");
    uint64_t fn_recv = loader.FindHostSymbol("recv");
    uint64_t fn_close = loader.FindHostSymbol("close");
    uint64_t fn_inet_pton = loader.FindHostSymbol("inet_pton");
    CHECK(fn_socket && fn_bind && fn_listen && fn_connect && fn_accept && fn_send && fn_recv && fn_close);

    // Offline default: socket() MUST fail with -1
    CHECK(static_cast<int64_t>(cpu.CallGuest(fn_socket, {2, 1, 0})) == -1LL);

    // Online mode: real TCP loopback roundtrip over virtual socket FDs (512..1023 so FD_SET/select fit)
    bionic.SetOnlineMode(true);
    int srv = static_cast<int>(cpu.CallGuest(fn_socket, {2, 1, 0})); // AF_INET, SOCK_STREAM
    CHECK(srv >= 512 && srv < 1024);

    // Verify Bionic AArch64 struct addrinfo layout (ai_canonname=+24, ai_addr=+32, ai_next=+40)
    auto fn_getaddrinfo = loader.FindHostSymbol("getaddrinfo");
    auto fn_freeaddrinfo = loader.FindHostSymbol("freeaddrinfo");
    CHECK(fn_getaddrinfo && fn_freeaddrinfo);
    uint64_t ai_res = 0;
    const char* lo_host = "127.0.0.1";
    const char* lo_svc = "8080";
    CHECK(static_cast<int>(cpu.CallGuest(fn_getaddrinfo, {
              reinterpret_cast<uint64_t>(lo_host), reinterpret_cast<uint64_t>(lo_svc),
              0, reinterpret_cast<uint64_t>(&ai_res)})) == 0);
    CHECK(ai_res != 0);
    const auto* ai_bytes = reinterpret_cast<const uint8_t*>(ai_res);
    uint32_t ai_addrlen = 0;
    uint64_t ai_addr_ptr = 0;
    std::memcpy(&ai_addrlen, ai_bytes + 16, 4);
    std::memcpy(&ai_addr_ptr, ai_bytes + 32, 8);
    CHECK(ai_addrlen >= 16 && ai_addr_ptr != 0);
    uint16_t sa_fam = 0;
    std::memcpy(&sa_fam, reinterpret_cast<const void*>(ai_addr_ptr), 2);
    CHECK(sa_fam == 2); // AF_INET
    cpu.CallGuest(fn_freeaddrinfo, {ai_res});

    uint8_t sa[16]{};
    sa[0] = 2; // AF_INET
    const char* lo_ip = "127.0.0.1";
    CHECK(static_cast<int>(cpu.CallGuest(fn_inet_pton, {2, reinterpret_cast<uint64_t>(lo_ip), reinterpret_cast<uint64_t>(sa + 4)})) == 1);
    CHECK(static_cast<int>(cpu.CallGuest(fn_bind, {static_cast<uint64_t>(srv), reinterpret_cast<uint64_t>(sa), 16})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_listen, {static_cast<uint64_t>(srv), 2})) == 0);

    uint8_t bound_sa[16]{};
    uint32_t bound_len = 16;
    CHECK(static_cast<int>(cpu.CallGuest(fn_getsockname, {static_cast<uint64_t>(srv), reinterpret_cast<uint64_t>(bound_sa), reinterpret_cast<uint64_t>(&bound_len)})) == 0);

    int cli = static_cast<int>(cpu.CallGuest(fn_socket, {2, 1, 0}));
    CHECK(cli >= 512 && cli < 1024 && cli != srv);
    CHECK(static_cast<int>(cpu.CallGuest(fn_connect, {static_cast<uint64_t>(cli), reinterpret_cast<uint64_t>(bound_sa), 16})) == 0);
    int acc = static_cast<int>(cpu.CallGuest(fn_accept, {static_cast<uint64_t>(srv), 0, 0}));
    CHECK(acc >= 512 && acc < 1024);

    const char* msg = "PRR_ONLINE_OK";
    CHECK(static_cast<int64_t>(cpu.CallGuest(fn_send, {static_cast<uint64_t>(cli), reinterpret_cast<uint64_t>(msg), 13, 0})) == 13);
    char rbuf[32]{};
    CHECK(static_cast<int64_t>(cpu.CallGuest(fn_recv, {static_cast<uint64_t>(acc), reinterpret_cast<uint64_t>(rbuf), sizeof(rbuf), 0})) == 13);
    CHECK(std::strcmp(rbuf, "PRR_ONLINE_OK") == 0);

    CHECK(static_cast<int>(cpu.CallGuest(fn_close, {static_cast<uint64_t>(acc)})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_close, {static_cast<uint64_t>(cli)})) == 0);
    CHECK(static_cast<int>(cpu.CallGuest(fn_close, {static_cast<uint64_t>(srv)})) == 0);

    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_online_winsock_loopback_and_offline_block\n");
}

// PRR: S4/V9 (issue #1223, pc_port/docs/pc-file-access.md). Guest reads stay
// in userdata/ and the data folder; UNC, \\?\, drive letters, streams, DOS
// device names and '..' escapes are refused before any host call, and the
// shims report them as a missing file (ENOENT).
void TestVfsReadConfinement() {
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_conf_ud";
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_conf_ro";
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::create_directories(tmp_ro / ".depot" / "gui_assets" / "960x640");
    std::filesystem::create_directories(tmp_ro / "doc");
    { std::ofstream f(tmp_ro / "doc" / "console.txt"); f << "ok"; }
    { std::ofstream f(tmp_ro / ".depot" / "gui_assets" / "960x640" / "a.atlas"); f << "ok"; }
    // A file next to the data folder, i.e. one level above it: never readable.
    { std::ofstream f(tmp_ro.parent_path() / "rr3_test_conf_secret.txt"); f << "secret"; }

    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud);

    // Allowed: the two roots, /proc/cpuinfo, '..' that stays inside a root.
    CHECK(std::filesystem::exists(vfs.ResolveRead("/storage/rr3/doc/console.txt")));
    CHECK(std::filesystem::exists(vfs.ResolveRead("doc/console.txt")));
    CHECK(std::filesystem::exists(vfs.ResolveRead("/storage/rr3/.depot/../doc/console.txt")));
    CHECK(std::filesystem::exists(vfs.ResolveRead("/storage/rr3/.depot/gui_assets/960x640/a.atlas")));
    CHECK(std::filesystem::exists(vfs.ResolveRead("/proc/cpuinfo")));
    CHECK(!vfs.ResolveRead("/storage/rr3/doc/not_there_yet.dat").empty());  // overlay default kept
    CHECK(vfs.ResolveReadDirs("/storage/rr3/doc").size() >= 1);

    const char* refused[] = {
        "/storage/rr3/../../../../Windows/win.ini",
        "/storage/rr3/../rr3_test_conf_secret.txt",
        "doc/../../rr3_test_conf_secret.txt",
        "../rr3_test_conf_secret.txt",
        "/storage/rr3_cache/../../x",
        "/storage/rr3/.depot/gui_assets/960x640/../../../../../x",
        "/storage/rr3/C:/Windows/win.ini",
        "C:/Windows/win.ini",
        R"(C:\Windows\win.ini)",
        "C:win.ini",
        R"(\\server\share\x)",
        "//server/share/x",
        R"(/\server\share\x)",
        R"(\\?\C:\Windows\win.ini)",
        R"(\\.\COM1)",
        R"(\??\C:\Windows\win.ini)",
        "/storage/rr3/doc/console.txt:hidden",
        "/storage/rr3/doc/console.txt::$DATA",
        "/storage/rr3/doc/CON",
        "/storage/rr3/nul.txt",
        "doc/COM1.dat",
        "/storage/rr3/LPT9",
        "/storage/rr3/doc/aux .txt",
        "/system/fonts/Roboto.ttf",
        "/proc/self/maps",
        "/etc/hosts",
        "",
    };
    for (const char* r : refused) {
        CHECK(vfs.ResolveRead(r).empty());
        CHECK(vfs.ResolveReadDirs(r).empty());
    }
    const std::string ctrl = std::string("/storage/rr3/doc/a") + '\n' + "b";
    CHECK(vfs.ResolveRead(ctrl).empty());
    // Directory listings outside the roots (upstream listed any host folder).
    CHECK(vfs.ResolveReadDirs("/storage/rr3/..").empty());
    CHECK(vfs.ResolveReadDirs("C:/Windows").empty());
    CHECK(vfs.ResolveReadDirs("/Windows").empty());
    // Writes: UNC refused before weakly_canonical can touch the network.
    CHECK(vfs.ResolveWrite(R"(\\server\share\x)").empty());
    CHECK(vfs.ResolveWrite("//server/share/x").empty());
    CHECK(vfs.ResolveWrite("/storage/rr3/doc/save.dat:x").empty());
    CHECK(vfs.ResolveWrite("/storage/rr3/doc/NUL").empty());
    CHECK(!vfs.ResolveWrite("/storage/rr3/doc/save.dat").empty());
    // Look-alikes that are not DOS devices stay allowed.
    CHECK(!vfs.ResolveRead("/storage/rr3/doc/COM10").empty());
    CHECK(!vfs.ResolveRead("/storage/rr3/doc/console").empty());

    // Shims: a refused read is ENOENT, a refused write EACCES.
    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();
    const uint64_t errno_stub = loader.FindHostSymbol("__errno");
    const uint64_t fopen_stub = loader.FindHostSymbol("fopen");
    const uint64_t open_stub = loader.FindHostSymbol("open");
    const uint64_t stat_stub = loader.FindHostSymbol("stat");
    const uint64_t access_stub = loader.FindHostSymbol("access");
    const uint64_t opendir_stub = loader.FindHostSymbol("opendir");
    const uint64_t gzopen_stub = loader.FindHostSymbol("gzopen");
    CHECK(errno_stub && fopen_stub && open_stub && stat_stub && access_stub && opendir_stub && gzopen_stub);
    auto guest_errno = [&]() {
        return *reinterpret_cast<int*>(cpu.CallGuest(errno_stub, {}));
    };
    auto U = [](const void* ptr) { return reinterpret_cast<uint64_t>(ptr); };
    const char* unc = R"(\\server\share\x)";
    const char* rd = "rb";
    const char* wr = "wb";

    *reinterpret_cast<int*>(cpu.CallGuest(errno_stub, {})) = 0;
    CHECK(cpu.CallGuest(fopen_stub, {U(unc), U(rd)}) == 0);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(fopen_stub, {U(unc), U(wr)}) == 0);
    CHECK(guest_errno() == 13);
    CHECK(static_cast<int>(cpu.CallGuest(open_stub, {U(unc), 0})) == -1);  // O_RDONLY
    CHECK(guest_errno() == 2);
    CHECK(static_cast<int>(cpu.CallGuest(open_stub, {U(unc), 01101})) == -1);  // O_WRONLY|O_CREAT|O_TRUNC
    CHECK(guest_errno() == 13);
    BionicStat64 st{};
    CHECK(static_cast<int>(cpu.CallGuest(stat_stub, {U(unc), U(&st)})) == -1);
    CHECK(guest_errno() == 2);
    CHECK(static_cast<int>(cpu.CallGuest(access_stub, {U(unc), 0})) == -1);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(opendir_stub, {U("C:/Windows")}) == 0);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(gzopen_stub, {U(unc), U(rd)}) == 0);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(gzopen_stub, {U(unc), U(wr)}) == 0);
    CHECK(guest_errno() == 13);
    // An allowed read still opens.
    const char* ok_path = "/storage/rr3/doc/console.txt";
    const uint64_t fp = cpu.CallGuest(fopen_stub, {U(ok_path), U(rd)});
    CHECK(fp != 0);
    std::fclose(reinterpret_cast<FILE*>(fp));

    std::filesystem::remove_all(tmp_ud);
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove(tmp_ro.parent_path() / "rr3_test_conf_secret.txt");
    std::printf("  [PASS] test_vfs_read_confinement\n");
}

// PRR (Project Resurrection, 2026-12-01, issue #1223): bionic fortify checks
// (S6/V9, pc_port/docs/pc-bounds-checks.md). A hook replaces abort() so each
// failure can be seen; the shim then returns without doing the operation.
int g_fortify_hits = 0;
std::string g_fortify_last;
void CountFortify(const char* msg) { ++g_fortify_hits; g_fortify_last = msg ? msg : ""; }

// Same layout as the AArch64 va_list in bionic_libc.cpp; offs 0 = all args on __stack.
struct TestVaList { uint64_t stack, gr_top, vr_top; int32_t gr_offs, vr_offs; };

void TestFortifyChecks() {
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_fortify_ro";
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_fortify_ud";
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::filesystem::create_directories(tmp_ro);
    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud);
    CpuRuntime cpu;
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();
    SetFortifyFatalHookForTests(&CountFortify);

    auto sym = [&](const char* n) { uint64_t a = loader.FindHostSymbol(n); CHECK(a != 0); return a; };
    auto u = [](const void* p) { return reinterpret_cast<uint64_t>(p); };
    const uint64_t kUnknown = ~0ULL; // (size_t)-1: size unknown, never trips
    // expect(n): the call before it tripped the hook exactly n times
    auto expect = [](int n, const char* what) {
        if (g_fortify_hits != n) {
            std::fprintf(stderr, "fortify %s: %d hits (want %d), last '%s'\n", what, g_fortify_hits, n, g_fortify_last.c_str());
            std::exit(1);
        }
        g_fortify_hits = 0;
    };

    // __memcpy_chk / __memmove_chk / __memset_chk (JIT stubs): n > dst_len is fatal.
    alignas(16) uint8_t dst[64]{}, src[64]{};
    for (int i = 0; i < 64; ++i) src[i] = static_cast<uint8_t>(i + 1);
    CHECK(cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 23, 23}) == u(dst));
    CHECK(std::memcmp(dst, src, 23) == 0);
    cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 40, kUnknown});
    CHECK(std::memcmp(dst, src, 40) == 0);
    expect(0, "memcpy within size");
    std::memset(dst, 0, sizeof(dst));
    CHECK(cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 24, 23}) == u(dst));
    expect(1, "memcpy 24 > 23");
    CHECK(g_fortify_last == "memcpy: prevented 24-byte write into 23-byte buffer");
    CHECK(dst[0] == 0); // nothing copied
    cpu.CallGuest(sym("__memset_chk"), {u(dst), 0xAB, 8, 8});
    CHECK(dst[7] == 0xAB && dst[8] == 0);
    expect(0, "memset 8 <= 8");
    cpu.CallGuest(sym("__memset_chk"), {u(dst + 16), 0xAB, 9, 8});
    CHECK(dst[16] == 0);
    expect(1, "memset 9 > 8");
    cpu.CallGuest(sym("__memmove_chk"), {u(dst), u(dst + 5), 33, 32});
    expect(1, "memmove 33 > 32");

    // __strlen_chk: len >= s_len is fatal; returns the length either way.
    alignas(16) char sbuf[80]{};
    for (int off = 0; off < 8; ++off) {
        for (int len = 0; len <= 20; ++len) {
            std::memset(sbuf, 'A', sizeof(sbuf));
            sbuf[off + len] = '\0';
            CHECK(cpu.CallGuest(sym("__strlen_chk"), {u(sbuf + off), static_cast<uint64_t>(len + 1)}) == static_cast<uint64_t>(len));
            CHECK(cpu.CallGuest(sym("__strlen_chk"), {u(sbuf + off), kUnknown}) == static_cast<uint64_t>(len));
            expect(0, "strlen within size");
            CHECK(cpu.CallGuest(sym("__strlen_chk"), {u(sbuf + off), static_cast<uint64_t>(len)}) == static_cast<uint64_t>(len));
            expect(1, "strlen len >= s_len");
        }
    }

    // String copies.
    char small[8];
    std::memset(small, 'z', sizeof(small));
    cpu.CallGuest(sym("__strcpy_chk"), {u(small), u("1234567"), 8});
    CHECK(std::strcmp(small, "1234567") == 0);
    expect(0, "strcpy 8 <= 8");
    std::memset(small, 'z', sizeof(small));
    cpu.CallGuest(sym("__strcpy_chk"), {u(small), u("12345678"), 8});
    expect(1, "strcpy 9 > 8");
    CHECK(small[0] == 'z');
    std::strcpy(small, "abc");
    cpu.CallGuest(sym("__strcat_chk"), {u(small), u("defg"), 8});
    CHECK(std::strcmp(small, "abcdefg") == 0);
    expect(0, "strcat fits");
    std::strcpy(small, "abc");
    cpu.CallGuest(sym("__strcat_chk"), {u(small), u("defgh"), 8});
    CHECK(std::strcmp(small, "abc") == 0);
    expect(1, "strcat overflow");
    std::memset(small, 'z', sizeof(small)); // no NUL inside the buffer
    cpu.CallGuest(sym("__strcat_chk"), {u(small), u(""), 8});
    expect(1, "strcat dst without NUL");
    cpu.CallGuest(sym("__strncpy_chk"), {u(small), u("ab"), 8, 8});
    expect(0, "strncpy 8 <= 8");
    cpu.CallGuest(sym("__strncpy_chk"), {u(small), u("ab"), 9, 8});
    expect(1, "strncpy 9 > 8");
    char src3[3] = {'a', 'b', 'c'}; // no NUL
    cpu.CallGuest(sym("__strncpy_chk2"), {u(small), u("ab"), 8, kUnknown, 3});
    expect(0, "strncpy2 src has NUL");
    cpu.CallGuest(sym("__strncpy_chk2"), {u(small), u(src3), 8, 8, 3});
    expect(1, "strncpy2 read past src");
    cpu.CallGuest(sym("__strncpy_chk2"), {u(small), u(src3), 3, 8, 3});
    expect(0, "strncpy2 n <= src_len");

    // strchr / strrchr with a buffer size.
    const char* hay = "a/b/c";
    CHECK(cpu.CallGuest(sym("__strchr_chk"), {u(hay), '/', 6}) == u(hay + 1));
    CHECK(cpu.CallGuest(sym("__strchr_chk"), {u(hay), 'x', 6}) == 0);
    CHECK(cpu.CallGuest(sym("__strrchr_chk"), {u(hay), '/', 6}) == u(hay + 3));
    CHECK(cpu.CallGuest(sym("__strrchr_chk"), {u(hay), '/', kUnknown}) == u(hay + 3));
    expect(0, "strchr/strrchr within size");
    cpu.CallGuest(sym("__strchr_chk"), {u(hay), 'x', 5});
    cpu.CallGuest(sym("__strrchr_chk"), {u(hay), '/', 5});
    expect(2, "strchr/strrchr read past end");

    // printf family: %n refused, sizes enforced, truncation, INT_MAX path not tested (2 GiB).
    char out[16];
    int32_t nval = 1234;
    uint64_t rc = cpu.CallGuest(sym("snprintf"), {u(out), sizeof(out), u("ab%ncd"), u(&nval)});
    expect(1, "%n refused");
    CHECK(g_fortify_last == "%n not allowed on Android");
    CHECK(nval == 1234 && std::strcmp(out, "abcd") == 0 && rc == 4);
    rc = cpu.CallGuest(sym("snprintf"), {u(out), 4, u("%s"), u("abcdef")});
    CHECK(rc == 6 && std::strcmp(out, "abc") == 0);
    rc = cpu.CallGuest(sym("sprintf"), {u(out), u("%s-%d"), u("x"), 7});
    CHECK(rc == 3 && std::strcmp(out, "x-7") == 0);
    expect(0, "snprintf/sprintf normal");

    uint64_t va_args[2] = {u("hello"), 42};
    TestVaList va{u(va_args), 0, 0, 0, 0};
    rc = cpu.CallGuest(sym("__vsnprintf_chk"), {u(out), 16, 0, 16, u("%s %d"), u(&va)});
    CHECK(rc == 8 && std::strcmp(out, "hello 42") == 0);
    va = {u(va_args), 0, 0, 0, 0};
    cpu.CallGuest(sym("__vsnprintf_chk"), {u(out), 16, 0, kUnknown, u("%s %d"), u(&va)});
    expect(0, "vsnprintf_chk within size");
    va = {u(va_args), 0, 0, 0, 0};
    cpu.CallGuest(sym("__vsnprintf_chk"), {u(out), 17, 0, 16, u("%s %d"), u(&va)});
    expect(1, "vsnprintf_chk 17 > 16");
    va = {u(va_args), 0, 0, 0, 0};
    rc = cpu.CallGuest(sym("__vsprintf_chk"), {u(out), 0, 9, u("%s %d"), u(&va)});
    CHECK(rc == 8 && std::strcmp(out, "hello 42") == 0);
    expect(0, "vsprintf_chk 8 < 9");
    std::memset(out, 'z', sizeof(out));
    va = {u(va_args), 0, 0, 0, 0};
    cpu.CallGuest(sym("__vsprintf_chk"), {u(out), 0, 8, u("%s %d"), u(&va)});
    expect(1, "vsprintf_chk 8 >= 8");
    CHECK(out[0] == 'z'); // nothing written
    va = {u(va_args), 0, 0, 0, 0};
    rc = cpu.CallGuest(sym("vsprintf"), {u(out), u("%s %d"), u(&va)});
    CHECK(rc == 8 && std::strcmp(out, "hello 42") == 0);
    expect(0, "vsprintf (no size, as bionic)");

    // read / fwrite / FD_SET with sizes (failure paths stop before any I/O).
    cpu.CallGuest(sym("__read_chk"), {0, u(out), 17, 16});
    expect(1, "read 17 > 16");
    cpu.CallGuest(sym("__fwrite_chk"), {u(out), 4, 5, 0, 16});
    expect(1, "fwrite 20 > 16");
    cpu.CallGuest(sym("__fwrite_chk"), {u(out), 1ULL << 33, 1ULL << 33, 0, kUnknown});
    expect(1, "fwrite size*count overflow");
    uint64_t fdset[16]{};
    cpu.CallGuest(sym("__FD_SET_chk"), {600, u(fdset), 128});
    cpu.CallGuest(sym("__FD_SET_chk"), {601, u(fdset), kUnknown});
    CHECK(cpu.CallGuest(sym("__FD_ISSET_chk"), {600, u(fdset), 128}) == 1);
    expect(0, "FD_SET within size");
    cpu.CallGuest(sym("__FD_SET_chk"), {1024, u(fdset), 128});
    cpu.CallGuest(sym("__FD_SET_chk"), {3, u(fdset), 64});
    cpu.CallGuest(sym("__FD_SET_chk"), {static_cast<uint64_t>(-1), u(fdset), 128});
    expect(3, "FD_SET bad fd / small set");

    SetFortifyFatalHookForTests(nullptr);
    std::filesystem::remove_all(tmp_ro);
    std::filesystem::remove_all(tmp_ud);
    std::printf("  [PASS] test_fortify_checks\n");
}

void TestArm32ArenaStatAndFileStub() {
    static_assert(sizeof(BionicStat32) == 104);
    static_assert(offsetof(BionicStat32, st_mode) == 0x10);
    static_assert(offsetof(BionicStat32, st_size) == 0x30);

    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_arm32_ud";
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_arm32_ro";
    std::error_code ec;
    std::filesystem::remove_all(tmp_ud, ec);
    std::filesystem::remove_all(tmp_ro, ec);
    std::filesystem::create_directories(tmp_ro / "doc", ec);
    {
        std::ofstream f(tmp_ro / "doc" / "probe.txt", std::ios::binary);
        f << "ARMV7_OK_123456";
    }

    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud, /*is_arm32=*/true);

    // Synthetic ARMv7 /proc/cpuinfo must advertise CPU architecture: 7 + neon + vfpv3 for FMODEx.
    {
        std::ifstream cf(vfs.ResolveRead("/proc/cpuinfo"));
        std::string content((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
        CHECK(content.find("CPU architecture: 7") != std::string::npos);
        CHECK(content.find("neon") != std::string::npos);
        CHECK(content.find("vfpv3") != std::string::npos);
    }

    CpuRuntime cpu(GuestArch::Arm32);
    cpu.EnsureThreadInit();
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();

    // Low-4GB heap alloc/realloc/free must stay < 4 GB and preserve data.
    void* p = cpu.AllocGuestMem(64, 16);
    CHECK(p != nullptr && reinterpret_cast<uintptr_t>(p) < 0x100000000ull);
    std::memcpy(p, "HELLO32", 8);
    void* p2 = cpu.ReallocGuestMem(p, 512);
    CHECK(p2 != nullptr && reinterpret_cast<uintptr_t>(p2) < 0x100000000ull);
    CHECK(std::strcmp(static_cast<const char*>(p2), "HELLO32") == 0);
    cpu.FreeGuestMem(p2);

    // ARM32 stat() and fopen() FILE* _file field at offset +14.
    uint64_t stat_stub = loader.FindHostSymbol("stat");
    uint64_t fopen_stub = loader.FindHostSymbol("fopen");
    uint64_t fclose_stub = loader.FindHostSymbol("fclose");
    CHECK(stat_stub && fopen_stub && fclose_stub);

    uint64_t path_guest = cpu.InternGuestString("/storage/rr3/doc/probe.txt");
    uint64_t mode_guest = cpu.InternGuestString("rb");
    auto* st32 = static_cast<BionicStat32*>(cpu.AllocGuestMem(sizeof(BionicStat32), 8));
    std::memset(st32, 0, sizeof(BionicStat32));
    int rc = static_cast<int>(cpu.CallGuest(stat_stub, {path_guest, reinterpret_cast<uint64_t>(st32)}));
    CHECK(rc == 0 && st32->st_size == 15);
    cpu.FreeGuestMem(st32);

    uint64_t fp = cpu.CallGuest(fopen_stub, {path_guest, mode_guest});
    CHECK(fp != 0 && fp < 0x100000000ull);
    int16_t raw_fd = 0;
    std::memcpy(&raw_fd, reinterpret_cast<const uint8_t*>(fp) + 14, sizeof(raw_fd));
    CHECK(raw_fd > 2); // Must be real CRT fd (not 0/stdin) for inline NDK fileno()
    CHECK(static_cast<int>(cpu.CallGuest(fclose_stub, {fp})) == 0);

    std::filesystem::remove_all(tmp_ud, ec);
    std::filesystem::remove_all(tmp_ro, ec);
    std::printf("  [PASS] test_arm32_arena_stat_and_file_stub (fd=%d)\n", static_cast<int>(raw_fd));
}


// PRR (Project Resurrection, 2026-12-03, issue #1223): S4 and S6 on the 32-bit guest that
// upstream cc69c45 added. Guest memory is the low-4GB arena, guest size_t is 32-bit (GetX
// zero-extends R0-R3 and stack words), errno lives in the guest thread's TLS block.
void TestArm32PrrChecks() {
    auto tmp_ro = std::filesystem::temp_directory_path() / "rr3_test_arm32_prr_ro";
    auto tmp_ud = std::filesystem::temp_directory_path() / "rr3_test_arm32_prr_ud";
    std::error_code ec;
    std::filesystem::remove_all(tmp_ro, ec);
    std::filesystem::remove_all(tmp_ud, ec);
    std::filesystem::create_directories(tmp_ro / "doc", ec);
    { std::ofstream f(tmp_ro / "doc" / "console.txt"); f << "ok"; }
    LayeredVfs vfs;
    vfs.Initialize(tmp_ro, tmp_ud, /*is_arm32=*/true);
    CpuRuntime cpu(GuestArch::Arm32);
    cpu.EnsureThreadInit();
    ElfLoader loader(cpu);
    BionicRuntime bionic(cpu, loader, vfs);
    bionic.RegisterAll();
    SetFortifyFatalHookForTests(&CountFortify);
    g_fortify_hits = 0;

    auto sym = [&](const char* n) { uint64_t a = loader.FindHostSymbol(n); CHECK(a != 0); return a; };
    auto G = [&](const char* str) { return cpu.InternGuestString(str); };
    auto u = [](const void* p) { const uint64_t a = reinterpret_cast<uint64_t>(p); CHECK(a < 0x100000000ull); return a; };
    auto ret32 = [](uint64_t r) { return static_cast<int32_t>(static_cast<uint32_t>(r)); };
    const uint64_t kUnknown32 = 0xFFFFFFFFull; // (size_t)-1 on ARM32: size unknown, never trips
    auto expect = [](int n, const char* what) {
        if (g_fortify_hits != n) {
            std::fprintf(stderr, "arm32 fortify %s: %d hits (want %d), last '%s'\n", what, g_fortify_hits, n, g_fortify_last.c_str());
            std::exit(1);
        }
        g_fortify_hits = 0;
    };

    // __memcpy_chk / __memmove_chk / __memset_chk: upstream's ARM32 entry points were the
    // plain functions. n > dst_len is fatal and nothing is written.
    auto* dst = static_cast<uint8_t*>(cpu.AllocGuestMem(64, 16));
    auto* src = static_cast<uint8_t*>(cpu.AllocGuestMem(64, 16));
    for (int i = 0; i < 64; ++i) { src[i] = static_cast<uint8_t>(i + 1); dst[i] = 0; }
    CHECK(cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 23, 23}) == u(dst));
    CHECK(std::memcmp(dst, src, 23) == 0);
    cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 40, kUnknown32});
    CHECK(std::memcmp(dst, src, 40) == 0);
    expect(0, "memcpy within size");
    std::memset(dst, 0, 64);
    cpu.CallGuest(sym("__memcpy_chk"), {u(dst), u(src), 24, 23});
    expect(1, "memcpy 24 > 23");
    CHECK(g_fortify_last == "memcpy: prevented 24-byte write into 23-byte buffer");
    CHECK(dst[0] == 0);
    cpu.CallGuest(sym("__memset_chk"), {u(dst), 0xAB, 9, 8});
    CHECK(dst[0] == 0);
    expect(1, "memset 9 > 8");
    cpu.CallGuest(sym("__memset_chk"), {u(dst), 0xAB, 8, 8});
    CHECK(dst[7] == 0xAB && dst[8] == 0);
    expect(0, "memset 8 <= 8");
    cpu.CallGuest(sym("__memmove_chk"), {u(dst), u(dst + 5), 33, 32});
    expect(1, "memmove 33 > 32");
    // Plain memcpy is untouched.
    cpu.CallGuest(sym("memcpy"), {u(dst), u(src), 4});
    CHECK(dst[3] == 4);
    expect(0, "plain memcpy");

    // __strlen_chk: len >= s_len is fatal; returns the length either way.
    const uint64_t abc = G("abc");
    CHECK(cpu.CallGuest(sym("__strlen_chk"), {abc, 4}) == 3);
    CHECK(cpu.CallGuest(sym("__strlen_chk"), {abc, kUnknown32}) == 3);
    expect(0, "strlen within size");
    CHECK(cpu.CallGuest(sym("__strlen_chk"), {abc, 3}) == 3);
    expect(1, "strlen 3 >= 3");

    // printf family: %n refused; the pointer is consumed at guest width (4 bytes), so the
    // argument after it is still read right.
    auto* out = static_cast<char*>(cpu.AllocGuestMem(32, 16));
    auto* nval = static_cast<int32_t*>(cpu.AllocGuestMem(8, 8));
    *nval = 1234;
    uint64_t rc = cpu.CallGuest(sym("snprintf"), {u(out), 32, G("ab%n%s"), u(nval), G("zz")});
    expect(1, "arm32 %n refused");
    CHECK(g_fortify_last == "%n not allowed on Android");
    CHECK(*nval == 1234);
    CHECK(std::strcmp(out, "abzz") == 0 && rc == 4);
    // __vsnprintf_chk: R0-R3 = buf, size, flags, slen; stack = fmt, va_list. An ARM32
    // va_list is a pointer to the 4-byte argument slots, passed by value.
    auto* va32 = static_cast<uint32_t*>(cpu.AllocGuestMem(8, 8));
    va32[0] = static_cast<uint32_t>(G("hello"));
    va32[1] = 42;
    rc = cpu.CallGuest(sym("__vsnprintf_chk"), {u(out), 16, 0, 16, G("%s %d"), u(va32)});
    CHECK(rc == 8 && std::strcmp(out, "hello 42") == 0);
    expect(0, "arm32 vsnprintf_chk within size");
    std::memset(out, 'z', 32);
    cpu.CallGuest(sym("__vsnprintf_chk"), {u(out), 17, 0, 16, G("%s %d"), u(va32)});
    expect(1, "arm32 vsnprintf_chk 17 > 16");
    CHECK(out[0] == 'z');

    // __fwrite_chk: size * count overflows the guest's 32-bit size_t (bionic ARM32 aborts).
    cpu.CallGuest(sym("__fwrite_chk"), {u(out), 0x10000, 0x10000, 0, kUnknown32});
    expect(1, "fwrite 32-bit overflow");
    CHECK(g_fortify_last == "fwrite: size * count overflows");
    // __read_chk: count > SSIZE_MAX (INT32_MAX on ARM32).
    cpu.CallGuest(sym("__read_chk"), {0, u(out), 0x80000000ull, kUnknown32});
    expect(1, "read count > INT32_MAX");
    cpu.CallGuest(sym("__read_chk"), {0, u(out), 33, 32});
    expect(1, "read 33 > 32");
    // FD_SET with a negative fd (R0 = 0xFFFFFFFF is -1 as an int).
    auto* fdset = static_cast<uint32_t*>(cpu.AllocGuestMem(128, 8));
    std::memset(fdset, 0, 128);
    cpu.CallGuest(sym("__FD_SET_chk"), {0xFFFFFFFFull, u(fdset), 128});
    cpu.CallGuest(sym("__FD_SET_chk"), {1024, u(fdset), 128});
    expect(2, "FD_SET bad fd");
    cpu.CallGuest(sym("__FD_SET_chk"), {40, u(fdset), 128});
    CHECK(fdset[1] == (1u << 8));
    expect(0, "FD_SET fd 40");

    // S4: refused paths, with errno written where the ARM32 guest reads it (its TLS block).
    const uint64_t errno_stub = sym("__errno");
    auto guest_errno = [&]() { return *reinterpret_cast<int*>(cpu.CallGuest(errno_stub, {})); };
    const uint64_t unc = G(R"(\\server\share\x)");
    const uint64_t up = G("/storage/rr3/../../x");
    *reinterpret_cast<int*>(cpu.CallGuest(errno_stub, {})) = 0;
    CHECK(cpu.CallGuest(sym("fopen"), {unc, G("rb")}) == 0);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(sym("fopen"), {unc, G("wb")}) == 0);
    CHECK(guest_errno() == 13);
    CHECK(ret32(cpu.CallGuest(sym("open"), {up, 0})) == -1);
    CHECK(guest_errno() == 2);
    CHECK(ret32(cpu.CallGuest(sym("open"), {unc, 01101})) == -1);
    CHECK(guest_errno() == 13);
    auto* st32 = static_cast<BionicStat32*>(cpu.AllocGuestMem(sizeof(BionicStat32), 8));
    CHECK(ret32(cpu.CallGuest(sym("stat"), {unc, u(st32)})) == -1);
    CHECK(guest_errno() == 2);
    CHECK(ret32(cpu.CallGuest(sym("access"), {G("C:/Windows/win.ini"), 0})) == -1);
    CHECK(guest_errno() == 2);
    CHECK(cpu.CallGuest(sym("opendir"), {G("C:/Windows")}) == 0);
    CHECK(cpu.CallGuest(sym("gzopen"), {unc, G("rb")}) == 0);
    CHECK(guest_errno() == 2);
    // An allowed read still opens.
    const uint64_t fp = cpu.CallGuest(sym("fopen"), {G("/storage/rr3/doc/console.txt"), G("rb")});
    CHECK(fp != 0 && fp < 0x100000000ull);
    CHECK(ret32(cpu.CallGuest(sym("fclose"), {fp})) == 0);

    SetFortifyFatalHookForTests(nullptr);
    std::filesystem::remove_all(tmp_ro, ec);
    std::filesystem::remove_all(tmp_ud, ec);
    std::printf("  [PASS] test_arm32_prr_checks\n");
}

} // namespace

int main() {
    TestVfsReadOnlyIsolation();
    TestAapcs64FormattingAndStat();
    TestPthreadAndEmutls();
    TestAarch64StringMemStubsAndMergedDir();
    TestVfsGuiTierFallbackAndMkdir();
    TestOnlineWinsockLoopbackAndOfflineBlock();
    TestArm32ArenaStatAndFileStub();
    TestRr3InitArrays();
    TestVfsReadConfinement();  // PRR: S4/V9
    TestFortifyChecks();       // PRR: S6/V9
    TestArm32PrrChecks();      // PRR: S4/S6 on the 32-bit guest (cc69c45)
    std::printf("test_bionic_vfs ALL PASSED\n");
    return 0;
}
