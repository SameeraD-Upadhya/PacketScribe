#include "test_harness.hpp"
#include "fixtures/scenario_generator.hpp"
#include "packetscribe/config.hpp"
#include "packetscribe/pipeline.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> split_csv_line(const std::string& line) {
    std::vector<std::string> cols;
    std::string cur;
    bool in_quotes = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_quotes) {
            if (c == '"' && i + 1 < line.size() && line[i + 1] == '"') {
                cur.push_back('"');
                ++i;
            } else if (c == '"') {
                in_quotes = false;
            } else {
                cur.push_back(c);
            }
        } else if (c == '"') {
            in_quotes = true;
        } else if (c == ',') {
            cols.push_back(cur);
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    cols.push_back(cur);
    return cols;
}

std::vector<std::vector<std::string>> read_csv(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::vector<std::vector<std::string>> rows;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) {
            rows.push_back(split_csv_line(line));
        }
    }
    return rows;
}

}  // namespace

PS_TEST(e2e_pipeline_matches_scenario_expected_values) {
    const uint64_t seed = 20261224ULL;
    std::cout << "  e2e seed: " << seed << "\n";
    const auto sc = ps_fixture::generate_basic_scenario(seed, true, true, false);

    namespace fs = std::filesystem;
    const fs::path pcap = "tmp_e2e_scenario.pcapng";
    const fs::path outdir = "tmp_e2e_out";
    fs::remove_all(outdir);

    {
        std::ofstream out(pcap, std::ios::binary);
        out.write(reinterpret_cast<const char*>(sc.pcapng_bytes.data()),
                  static_cast<std::streamsize>(sc.pcapng_bytes.size()));
    }

    packetscribe::Config cfg;
    const auto res = packetscribe::run_analyze(pcap.string(), outdir.string(), cfg);
    PS_ASSERT_EQ(res.exit_code, 0);
    PS_ASSERT_EQ(res.total_packets, sc.expected.total_packets);
    PS_ASSERT_EQ(res.total_flows, sc.expected.expected_flows);
    PS_ASSERT_EQ(res.total_dns, sc.expected.expected_dns_queries);

    const auto flows = read_csv((outdir / "flows.csv").string());
    PS_ASSERT_EQ(flows.size(), 2u);  // header + 1 flow
    const auto& row = flows[1];
    PS_ASSERT_EQ(std::stoll(row[6]), sc.expected.expected_handshake_rtt_ns);
    PS_ASSERT_EQ(std::stoll(row[8]), sc.expected.expected_dns_delay_ns);
    PS_ASSERT_EQ(std::stoull(row[10]), sc.expected.expected_rtt_samples);
    PS_ASSERT_EQ(std::stoull(row[14]), sc.expected.expected_data_retransmits);
    PS_ASSERT_EQ(std::stoull(row[15]), sc.expected.expected_ooo);

    const auto dns = read_csv((outdir / "dns.csv").string());
    PS_ASSERT_EQ(dns.size(), 2u);
    PS_ASSERT_EQ(dns[1][9], std::string("answered"));

    PS_ASSERT_TRUE(fs::exists(outdir / "events.csv"));
    PS_ASSERT_TRUE(fs::exists(outdir / "summary.csv"));

    fs::remove(pcap);
    fs::remove_all(outdir);
}

PS_TEST(e2e_missing_file_returns_exit_code_2) {
    packetscribe::Config cfg;
    const auto res = packetscribe::run_analyze("nonexistent_file_xyz.pcapng", "tmp_e2e_missing", cfg);
    PS_ASSERT_EQ(res.exit_code, 2);
}

int main() {
    return ps_test::run_all();
}
