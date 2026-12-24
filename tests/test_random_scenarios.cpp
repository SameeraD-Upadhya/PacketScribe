#include "test_harness.hpp"
#include "fixtures/scenario_generator.hpp"
#include "packetscribe/config.hpp"
#include "packetscribe/pipeline.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> split_simple_csv(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : line) {
        if (c == ',') {
            out.push_back(cur);
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

}  // namespace

PS_TEST(randomised_scenarios_match_expected_metrics) {
    namespace fs = std::filesystem;
    const uint64_t base_seed = 0xCAFE0000ULL;
    packetscribe::Config cfg;

    for (uint64_t i = 0; i < 20; ++i) {
        const uint64_t seed = base_seed + i * 7919ULL;
        const bool with_rtx = (i % 2u) == 0u;
        const bool with_ooo = (i % 3u) != 0u;
        const bool big_endian = (i % 4u) == 3u;
        std::cout << "  seed=" << seed << " rtx=" << with_rtx
                  << " ooo=" << with_ooo << " be=" << big_endian << "\n";

        const auto sc = ps_fixture::generate_basic_scenario(seed, with_rtx, with_ooo, big_endian);
        const fs::path pcap = "tmp_rand_sc.pcapng";
        const fs::path out = "tmp_rand_out";
        fs::remove_all(out);
        {
            std::ofstream f(pcap, std::ios::binary);
            f.write(reinterpret_cast<const char*>(sc.pcapng_bytes.data()),
                    static_cast<std::streamsize>(sc.pcapng_bytes.size()));
        }

        const auto res = packetscribe::run_analyze(pcap.string(), out.string(), cfg);
        PS_ASSERT_EQ(res.exit_code, 0);
        PS_ASSERT_EQ(res.total_packets, sc.expected.total_packets);
        PS_ASSERT_EQ(res.total_flows, 1ULL);
        PS_ASSERT_EQ(res.total_dns, 1ULL);

        std::ifstream fcsv(out / "flows.csv", std::ios::binary);
        std::string header;
        std::string row_line;
        std::getline(fcsv, header);
        std::getline(fcsv, row_line);
        fcsv.close();
        const auto row = split_simple_csv(row_line);
        PS_ASSERT_EQ(std::stoll(row[6]), sc.expected.expected_handshake_rtt_ns);
        PS_ASSERT_EQ(std::stoll(row[8]), sc.expected.expected_dns_delay_ns);
        PS_ASSERT_EQ(std::stoull(row[10]), sc.expected.expected_rtt_samples);
        PS_ASSERT_EQ(std::stoull(row[14]), sc.expected.expected_data_retransmits);
        PS_ASSERT_EQ(std::stoull(row[15]), sc.expected.expected_ooo);

        fs::remove(pcap);
        fs::remove_all(out);
    }
}

int main() {
    return ps_test::run_all();
}
