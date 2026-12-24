#ifndef PACKETSCRIBE_TEST_SCENARIO_GENERATOR_HPP
#define PACKETSCRIBE_TEST_SCENARIO_GENERATOR_HPP

#include "dns_builder.hpp"
#include "packet_builder.hpp"
#include "pcapng_writer.hpp"

#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace ps_fixture {

struct ScenarioExpected {
    uint64_t seed = 0;
    uint64_t total_packets = 0;
    uint64_t expected_flows = 1;
    uint64_t expected_dns_queries = 1;
    int64_t expected_dns_delay_ns = 0;
    int64_t expected_handshake_rtt_ns = 0;
    uint64_t expected_data_retransmits = 0;
    uint64_t expected_ooo = 0;
    uint64_t expected_rtt_samples = 0;
    std::string domain;
    Ipv4Addr client_ip{};
    Ipv4Addr server_ip{};
    Ipv4Addr resolver_ip{};
    uint16_t client_port = 0;
    uint16_t server_port = 0;
    uint16_t dns_src_port = 0;
    uint16_t dns_id = 0;
};

struct GeneratedScenario {
    std::vector<uint8_t> pcapng_bytes;
    ScenarioExpected expected;
};

inline GeneratedScenario generate_basic_scenario(uint64_t seed, bool with_retransmit = true,
                                                 bool with_ooo = true,
                                                 bool big_endian = false) {
    std::mt19937_64 rng(seed);
    std::uniform_int_distribution<int> octet(10, 240);
    std::uniform_int_distribution<uint16_t> eph_port(40000, 60000);
    std::uniform_int_distribution<uint16_t> dns_id_dist(1, 65000);
    std::uniform_int_distribution<int64_t> dns_delay_ms(15, 250);
    std::uniform_int_distribution<int64_t> hs_rtt_ms(5, 120);
    std::uniform_int_distribution<int64_t> data_rtt_ms(10, 80);

    ScenarioExpected exp;
    exp.seed = seed;
    exp.client_ip = {10, static_cast<uint8_t>(octet(rng)), 1, static_cast<uint8_t>(octet(rng))};
    exp.server_ip = {198, 51, 100, static_cast<uint8_t>(octet(rng))};
    exp.resolver_ip = {192, 0, 2, static_cast<uint8_t>(octet(rng))};
    exp.client_port = eph_port(rng);
    exp.server_port = 443u;
    exp.dns_src_port = eph_port(rng);
    exp.dns_id = dns_id_dist(rng);
    exp.domain = "svc" + std::to_string(rng() % 10000u) + ".example.test";
    exp.expected_dns_delay_ns = dns_delay_ms(rng) * 1000000LL;
    exp.expected_handshake_rtt_ns = hs_rtt_ms(rng) * 1000000LL;

    const MacAddr client_mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const MacAddr server_mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

    PcapngWriter w(big_endian);
    w.write_shb();
    w.write_idb(1u, 65535u, true, 9u);  // nanosecond resolution

    uint64_t t_ns = 1700000000ULL * 1000000000ULL;
    auto emit = [&](uint64_t ts, const std::vector<uint8_t>& frame) {
        w.write_epb(0u, ts, frame);
        exp.total_packets++;
    };

    // DNS query & response
    const auto q = build_dns_query(exp.dns_id, exp.domain, kDnsTypeA);
    emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                         build_ipv4(exp.client_ip, exp.resolver_ip, kProtoUdp,
                                    build_udp(exp.dns_src_port, 53u, q))));

    DnsAnswerSpec ans;
    ans.type = kDnsTypeA;
    ans.ttl = 60u;
    ans.a_addr = exp.server_ip;
    const auto r = build_dns_response(exp.dns_id, exp.domain, kDnsTypeA, 0u, {ans});
    t_ns += static_cast<uint64_t>(exp.expected_dns_delay_ns);
    emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                         build_ipv4(exp.resolver_ip, exp.client_ip, kProtoUdp,
                                    build_udp(53u, exp.dns_src_port, r))));

    // TCP 3-way handshake
    t_ns += 5000000ULL;  // 5 ms gap
    uint32_t c_seq = static_cast<uint32_t>(rng());
    uint32_t s_seq = static_cast<uint32_t>(rng());

    emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                         build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                    build_tcp(exp.client_port, exp.server_port,
                                              c_seq, 0u, kTcpSyn))));

    t_ns += static_cast<uint64_t>(exp.expected_handshake_rtt_ns);
    emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                         build_ipv4(exp.server_ip, exp.client_ip, kProtoTcp,
                                    build_tcp(exp.server_port, exp.client_port,
                                              s_seq, c_seq + 1u,
                                              static_cast<uint8_t>(kTcpSyn | kTcpAck)))));

    t_ns += 1000000ULL;
    c_seq += 1u;
    s_seq += 1u;
    emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                         build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                    build_tcp(exp.client_port, exp.server_port,
                                              c_seq, s_seq, kTcpAck))));

    // Normal client data segments with ACKs (clean RTT samples)
    const int clean_samples = 4;
    for (int i = 0; i < clean_samples; ++i) {
        const std::vector<uint8_t> payload(100u, static_cast<uint8_t>('a' + i));
        t_ns += 2000000ULL;
        emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                             build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                        build_tcp(exp.client_port, exp.server_port,
                                                  c_seq, s_seq,
                                                  static_cast<uint8_t>(kTcpPsh | kTcpAck),
                                                  payload))));
        c_seq += static_cast<uint32_t>(payload.size());
        t_ns += static_cast<uint64_t>(data_rtt_ms(rng)) * 1000000ULL;
        emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                             build_ipv4(exp.server_ip, exp.client_ip, kProtoTcp,
                                        build_tcp(exp.server_port, exp.client_port,
                                                  s_seq, c_seq, kTcpAck))));
        exp.expected_rtt_samples++;
    }

    // Optional retransmission (excluded from data RTT by Karn's rule)
    if (with_retransmit) {
        const std::vector<uint8_t> payload(50u, 0x42u);
        t_ns += 2000000ULL;
        const uint32_t rtx_seq = c_seq;
        emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                             build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                        build_tcp(exp.client_port, exp.server_port,
                                                  rtx_seq, s_seq,
                                                  static_cast<uint8_t>(kTcpPsh | kTcpAck),
                                                  payload))));
        t_ns += 5000000ULL;
        emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                             build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                        build_tcp(exp.client_port, exp.server_port,
                                                  rtx_seq, s_seq,
                                                  static_cast<uint8_t>(kTcpPsh | kTcpAck),
                                                  payload))));
        exp.expected_data_retransmits++;
        c_seq += static_cast<uint32_t>(payload.size());
        t_ns += 10000000ULL;
        emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                             build_ipv4(exp.server_ip, exp.client_ip, kProtoTcp,
                                        build_tcp(exp.server_port, exp.client_port,
                                                  s_seq, c_seq, kTcpAck))));
    }

    // Optional out-of-order segments from server
    if (with_ooo) {
        const std::vector<uint8_t> seg1(40u, 0x51u);
        const std::vector<uint8_t> seg2(40u, 0x52u);
        t_ns += 2000000ULL;
        emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                             build_ipv4(exp.server_ip, exp.client_ip, kProtoTcp,
                                        build_tcp(exp.server_port, exp.client_port,
                                                  s_seq + 40u, c_seq,
                                                  static_cast<uint8_t>(kTcpPsh | kTcpAck),
                                                  seg2))));
        t_ns += 500000ULL;
        emit(t_ns, build_eth(server_mac, client_mac, kEtherIpv4,
                             build_ipv4(exp.server_ip, exp.client_ip, kProtoTcp,
                                        build_tcp(exp.server_port, exp.client_port,
                                                  s_seq, c_seq,
                                                  static_cast<uint8_t>(kTcpPsh | kTcpAck),
                                                  seg1))));
        exp.expected_ooo++;
        s_seq += 80u;
    }

    // FIN close
    t_ns += 2000000ULL;
    emit(t_ns, build_eth(client_mac, server_mac, kEtherIpv4,
                         build_ipv4(exp.client_ip, exp.server_ip, kProtoTcp,
                                    build_tcp(exp.client_port, exp.server_port,
                                              c_seq, s_seq,
                                              static_cast<uint8_t>(kTcpFin | kTcpAck)))));

    return GeneratedScenario{w.data(), exp};
}

}  // namespace ps_fixture

#endif /* PACKETSCRIBE_TEST_SCENARIO_GENERATOR_HPP */
