#include "test_harness.hpp"
#include "fixtures/packet_builder.hpp"
#include "fixtures/pcapng_writer.hpp"
#include "packetscribe/pcapng_reader.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::string write_temp_pcapng(const std::string& name, const std::vector<uint8_t>& bytes) {
    std::ofstream out(name, std::ios::binary);
    if (!out) {
        return "";
    }
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    return out ? name : "";
}

}  // namespace

PS_TEST(reader_parses_le_and_be_sections_and_timestamps) {
    ps_fixture::PcapngWriter w(false);
    w.write_shb();
    w.write_idb(1u, 65535u, true, 9u, true, 10);  // ns + 10s offset
    const std::vector<uint8_t> pkt1(20u, 0xAAu);
    w.write_epb(0u, 1000000000ULL, pkt1);  // 1s + 10s = 11s

    // Unknown block skipped cleanly
    w.write_raw_block(0x00000BADu, {1, 2, 3, 4});

    // Second section in big-endian with microsecond default
    w.set_big_endian(true);
    w.write_shb();
    w.write_idb(1u, 65535u, false, 6u, false, 0);
    const std::vector<uint8_t> pkt2(24u, 0xBBu);
    w.write_epb(0u, 5000000ULL, pkt2);  // 5s in us -> 5e9 ns

    const std::string path = write_temp_pcapng("tmp_test_reader_multi.pcapng", w.data());
    PS_ASSERT_FALSE(path.empty());

    ps_pcapng_reader reader;
    PS_ASSERT_EQ(ps_pcapng_open(&reader, path.c_str(), 0u), PS_OK);

    ps_pcapng_packet p{};
    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &p), PS_OK);
    PS_ASSERT_EQ(p.timestamp_ns, INT64_C(11000000000));
    PS_ASSERT_EQ(p.captured_len, 20u);

    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &p), PS_OK);
    PS_ASSERT_EQ(p.timestamp_ns, INT64_C(5000000000));
    PS_ASSERT_EQ(p.captured_len, 24u);

    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &p), PS_EOF);
    PS_ASSERT_EQ(reader.section_count, 2u);
    PS_ASSERT_EQ(reader.skip_counts[PS_SKIP_UNKNOWN_BLOCK], 1ULL);

    ps_pcapng_close(&reader);
    std::remove(path.c_str());
}

PS_TEST(reader_rejects_truncated_and_oversized_blocks) {
    // Truncated SHB
    std::vector<uint8_t> trunc = {0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0, 0x4D, 0x3C};
    const std::string p1 = write_temp_pcapng("tmp_test_reader_trunc.pcapng", trunc);
    ps_pcapng_reader reader;
    PS_ASSERT_EQ(ps_pcapng_open(&reader, p1.c_str(), 0u), PS_OK);
    ps_pcapng_packet pkt{};
    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &pkt), PS_ERR_TRUNCATED);
    ps_pcapng_close(&reader);
    std::remove(p1.c_str());

    // Oversized block against low cap
    ps_fixture::PcapngWriter w(false);
    w.write_shb();
    w.write_idb(1u, 65535u);
    w.write_epb(0u, 1000ULL, std::vector<uint8_t>(256u, 0xCCu));
    const std::string p2 = write_temp_pcapng("tmp_test_reader_big.pcapng", w.data());
    PS_ASSERT_EQ(ps_pcapng_open(&reader, p2.c_str(), 128u), PS_OK);
    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &pkt), PS_ERR_OVERSIZED_BLOCK);
    ps_pcapng_close(&reader);
    std::remove(p2.c_str());
}

PS_TEST(reader_handles_binary_tsresol) {
    ps_fixture::PcapngWriter w(false);
    w.write_shb();
    w.write_idb(1u, 65535u, true, 0x80u | 10u, false, 0);  // 2^-10 s
    w.write_epb(0u, 1024ULL + 512ULL, std::vector<uint8_t>(16u, 0x11u));  // 1.5 s

    const std::string path = write_temp_pcapng("tmp_test_reader_binres.pcapng", w.data());
    ps_pcapng_reader reader;
    PS_ASSERT_EQ(ps_pcapng_open(&reader, path.c_str(), 0u), PS_OK);
    ps_pcapng_packet pkt{};
    PS_ASSERT_EQ(ps_pcapng_next_packet(&reader, &pkt), PS_OK);
    PS_ASSERT_EQ(pkt.timestamp_ns, INT64_C(1500000000));
    ps_pcapng_close(&reader);
    std::remove(path.c_str());
}

int main() {
    return ps_test::run_all();
}
