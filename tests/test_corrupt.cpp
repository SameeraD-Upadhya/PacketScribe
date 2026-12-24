#include "test_harness.hpp"
#include "fixtures/pcapng_writer.hpp"
#include "packetscribe/config.hpp"
#include "packetscribe/pipeline.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int run_corrupt_case(const std::string& name, const std::vector<uint8_t>& bytes,
                     std::size_t max_block_bytes = 16u * 1024u * 1024u) {
    namespace fs = std::filesystem;
    const fs::path p = "tmp_corrupt_" + name + ".pcapng";
    const fs::path out = "tmp_corrupt_out_" + name;
    {
        std::ofstream f(p, std::ios::binary);
        if (!bytes.empty()) {
            f.write(reinterpret_cast<const char*>(bytes.data()),
                    static_cast<std::streamsize>(bytes.size()));
        }
    }
    packetscribe::Config cfg;
    cfg.max_block_size_bytes = max_block_bytes;
    const auto res = packetscribe::run_analyze(p.string(), out.string(), cfg);
    fs::remove(p);
    fs::remove_all(out);
    return res.exit_code;
}

}  // namespace

PS_TEST(corrupt_empty_file_is_valid_zero_packet_capture) {
    // 0-byte file yields EOF cleanly (0 packets)
    PS_ASSERT_EQ(run_corrupt_case("empty", {}), 0);
}

PS_TEST(corrupt_garbage_and_bad_headers_return_error_2) {
    PS_ASSERT_EQ(run_corrupt_case("garbage", {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8}), 2);
    PS_ASSERT_EQ(run_corrupt_case("short_hdr", {0x0A, 0x0D, 0x0D}), 2);
    PS_ASSERT_EQ(run_corrupt_case("bad_magic", {
        0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0,
        0x11, 0x22, 0x33, 0x44, 1, 0, 0, 0,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        28, 0, 0, 0
    }), 2);
    PS_ASSERT_EQ(run_corrupt_case("mismatch_trailer", {
        0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0,
        0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        32, 0, 0, 0
    }), 2);
    PS_ASSERT_EQ(run_corrupt_case("oversized", {
        0x0A, 0x0D, 0x0D, 0x0A, 0x00, 0x00, 0x10, 0x00,
        0x4D, 0x3C, 0x2B, 0x1A
    }, 1024u), 2);
}

int main() {
    return ps_test::run_all();
}
