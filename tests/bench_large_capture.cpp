#include "fixtures/packet_builder.hpp"
#include "fixtures/pcapng_writer.hpp"
#include "packetscribe/config.hpp"
#include "packetscribe/pipeline.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    int num_flows = 2000;
    if (argc >= 2) {
        num_flows = std::atoi(argv[1]);
        if (num_flows < 1) {
            num_flows = 1;
        }
    }

    namespace fs = std::filesystem;
    const fs::path pcap = "tmp_bench_large.pcapng";
    const fs::path outdir = "tmp_bench_out";
    fs::remove_all(outdir);

    const ps_fixture::MacAddr cmac = {0x02, 0, 0, 0, 0, 1};
    const ps_fixture::MacAddr smac = {0x02, 0, 0, 0, 0, 2};
    const ps_fixture::Ipv4Addr cip = {10, 0, 0, 1};
    const ps_fixture::Ipv4Addr sip = {198, 51, 100, 10};
    const std::vector<uint8_t> payload(64u, 'x');

    ps_fixture::PcapngWriter w(false);
    w.write_shb();
    w.write_idb(1u, 65535u, true, 9u);

    uint64_t t_ns = 1700000000ULL * 1000000000ULL;
    for (int i = 0; i < num_flows; ++i) {
        const uint16_t cport = static_cast<uint16_t>(10000u + (i % 50000));
        const uint16_t sport = static_cast<uint16_t>(443u + ((i / 50000) % 100));
        w.write_epb(0u, t_ns, ps_fixture::build_eth(cmac, smac, ps_fixture::kEtherIpv4,
                    ps_fixture::build_ipv4(cip, sip, ps_fixture::kProtoTcp,
                    ps_fixture::build_tcp(cport, sport, 1000u, 0u, ps_fixture::kTcpSyn))));
        t_ns += 1000000ULL;
        w.write_epb(0u, t_ns, ps_fixture::build_eth(smac, cmac, ps_fixture::kEtherIpv4,
                    ps_fixture::build_ipv4(sip, cip, ps_fixture::kProtoTcp,
                    ps_fixture::build_tcp(sport, cport, 2000u, 1001u,
                    static_cast<uint8_t>(ps_fixture::kTcpSyn | ps_fixture::kTcpAck)))));
        t_ns += 1000000ULL;
        w.write_epb(0u, t_ns, ps_fixture::build_eth(cmac, smac, ps_fixture::kEtherIpv4,
                    ps_fixture::build_ipv4(cip, sip, ps_fixture::kProtoTcp,
                    ps_fixture::build_tcp(cport, sport, 1001u, 2001u,
                    static_cast<uint8_t>(ps_fixture::kTcpPsh | ps_fixture::kTcpAck), payload))));
        t_ns += 1000000ULL;
        w.write_epb(0u, t_ns, ps_fixture::build_eth(smac, cmac, ps_fixture::kEtherIpv4,
                    ps_fixture::build_ipv4(sip, cip, ps_fixture::kProtoTcp,
                    ps_fixture::build_tcp(sport, cport, 2001u, 1065u,
                    static_cast<uint8_t>(ps_fixture::kTcpFin | ps_fixture::kTcpAck)))));
        t_ns += 1000000ULL;
    }

    w.save(pcap.string());
    const uint64_t file_bytes = static_cast<uint64_t>(w.data().size());

    packetscribe::Config cfg;
    const auto t0 = std::chrono::steady_clock::now();
    const auto res = packetscribe::run_analyze(pcap.string(), outdir.string(), cfg);
    const auto t1 = std::chrono::steady_clock::now();
    const double secs = std::chrono::duration<double>(t1 - t0).count();
    const double pps = secs > 0.0 ? static_cast<double>(res.total_packets) / secs : 0.0;
    const double mbps = secs > 0.0 ? (static_cast<double>(file_bytes) / (1024.0 * 1024.0)) / secs : 0.0;

    std::cout << "Benchmark: flows=" << res.total_flows
              << " packets=" << res.total_packets
              << " bytes=" << file_bytes
              << " time=" << secs << "s"
              << " rate=" << pps << " pkt/s"
              << " throughput=" << mbps << " MiB/s\n";

    fs::remove(pcap);
    fs::remove_all(outdir);
    return res.exit_code;
}
