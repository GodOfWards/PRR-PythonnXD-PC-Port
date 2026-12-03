// PRR: tests for the depot-cache stamp (Project Resurrection, issue #1223, V5).
//
// Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
// endorsed or supported by Electronic Arts.
//
// Plain C++17, no Windows or game headers: runs on any compiler, e.g.
//   g++ -std=c++17 -Isrc tests/test_depot_stamp.cpp -o test_depot_stamp && ./test_depot_stamp
// The file-system side (clearing userdata/.depot, keeping doc/) is checked in
// tests/test_input_resize.cpp on Windows.
#include "prr_depot_stamp.h"

#include <cstdio>
#include <cstdlib>
#include <string>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "CHECK failed: %s (line %d)\n", #cond, __LINE__); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

using namespace prr_depot;

static Stamp Data(const char* build, std::uint64_t size, const char* dir = "C:/rr3/data") {
    Stamp s;
    s.valid = true;
    s.build_id = build;
    s.cache_size = size;
    s.data_dir = dir;
    return s;
}

static void TestFormatParseRoundTrip() {
    const Stamp a = Data("7469", 12280588u, "D:/Games/com.ea.games.r3_row/files");
    const Stamp b = ParseStamp(FormatStamp(a));
    CHECK(b.valid);
    CHECK(b.build_id == "7469");
    CHECK(b.cache_size == 12280588u);
    CHECK(b.data_dir == "D:/Games/com.ea.games.r3_row/files");

    // CRLF (a stamp edited in Notepad) still parses.
    const Stamp c = ParseStamp("prr-depot-stamp 1\r\nbuild=7469\r\nsize=10\r\ndir=x\r\n");
    CHECK(c.valid && c.build_id == "7469" && c.cache_size == 10u && c.data_dir == "x");

    // Empty build id (data folder without a cache list) is a valid value.
    const Stamp d = ParseStamp(FormatStamp(Data("", 0)));
    CHECK(d.valid && d.build_id.empty() && d.cache_size == 0u);
}

static void TestParseRejects() {
    CHECK(!ParseStamp("").valid);
    // Upstream v1.3.0's .depot_source.txt holds only a path.
    CHECK(!ParseStamp("C:\\rr3\\data\n").valid);
    CHECK(!ParseStamp("prr-depot-stamp 2\nbuild=1\nsize=1\n").valid);
    CHECK(!ParseStamp("prr-depot-stamp 1\nbuild=1\n").valid);            // no size
    CHECK(!ParseStamp("prr-depot-stamp 1\nsize=1\n").valid);             // no build
    CHECK(!ParseStamp("prr-depot-stamp 1\nbuild=1\nsize=-1\n").valid);   // not a number
    CHECK(!ParseStamp("prr-depot-stamp 1\nbuild=1\nsize=\n").valid);
    CHECK(!ParseStamp("prr-depot-stamp 1\nbuild=1\nsize=99999999999999999999\n").valid);  // too long
}

static void TestDecide() {
    const Stamp none;  // no stamp on disk
    const Stamp v7469 = Data("7469", 12280588u);

    // No .depot in the data folder: userdata/.depot is the only copy, never cleared.
    CHECK(DecideAction(false, none, v7469) == Action::Keep);
    CHECK(DecideAction(false, Data("5452", 1u), v7469) == Action::Keep);

    // First run with this code: record, never clear on a guess.
    CHECK(DecideAction(true, none, v7469) == Action::Adopt);

    // Same data: keep, however often the game rewrote userdata/.depot (the V5 bug).
    CHECK(DecideAction(true, v7469, v7469) == Action::Keep);

    // Same data moved to another path: keep.
    CHECK(DecideAction(true, v7469, Data("7469", 12280588u, "E:/moved")) == Action::Keep);

    // Other RR3 version's data (build id differs): clear. Upstream's intent kept.
    CHECK(DecideAction(true, v7469, Data("5452", 9000000u)) == Action::Clear);
    CHECK(DecideAction(true, v7469, Data("5452", 12280588u)) == Action::Clear);

    // Same build id but another cache list (other data set): clear.
    CHECK(DecideAction(true, v7469, Data("7469", 12280000u)) == Action::Clear);

    // Data folder lost its cache list, or gained one: clear.
    CHECK(DecideAction(true, v7469, Data("", 0)) == Action::Clear);
    CHECK(DecideAction(true, Data("", 0), v7469) == Action::Clear);
}

int main() {
    TestFormatParseRoundTrip();
    TestParseRejects();
    TestDecide();
    std::printf("test_depot_stamp ALL PASSED\n");
    return 0;
}
