#include "test_harness.hpp"
#include "fixtures/packet_builder.hpp"
#include "packetscribe/decoder.h"

#include <iostream>
#include <random>
#include <string>
#include <vector>

PS_TEST(decoder_ethernet_vlan_ipv4_tcp_options) {
    const ps_fixture::MacAddr smac = {1, 2, 3, 4, 5, 6};
    const ps_fixture::MacAddr dmac = {6, 5, 4, 3, 2, 1};
    const ps_fixture::Ipv4Addr sip = {10, 0, 0, 1};
    const ps_fixture::Ipv4Addr dip = {198, 51, 100, 10};

    // MSS=1460, NOP, WScale=7, SACK Permitted, NOP, NOP
    const std::vector<uint8_t> opts = {2, 4, 0x05, 0xB4, 1, 3, 3, 7, 4, 2, 1, 1};
    const std::vector<uint8_t> payload = {'h', 'e', 'l', 'l', 'o'};
    const auto tcp = ps_fixture::build_tcp(50000u, 443u, 1000u, 2000u,
                                           static_cast<uint8_t>(ps_fixture::kTcpSyn | ps_fixture::kTcpAck),
                                           payload, opts);
    // Test offload zero total_len
    const auto ip = ps_fixture::build_ipv4(sip, dip, ps_fixture::kProtoTcp, tcp, true);
    const auto eth = ps_fixture::build_vlan_eth(smac, dmac, 100u, ps_fixture::kEtherIpv4, ip);

    ps_decoded_packet out{};
    PS_ASSERT_EQ(ps_decode_packet(PS_LINKTYPE_ETHERNET, eth.data(), eth.size(), &out), PS_SKIP_NONE);
    PS_ASSERT_EQ(out.vlan_count, 1u);
    PS_ASSERT_EQ(out.vlan_id, 100u);
    PS_ASSERT_EQ(out.ip_version, 4u);
    PS_ASSERT_EQ(out.l4_proto, PS_IP_PROTO_TCP);
    PS_ASSERT_EQ(out.src_port, 50000u);
    PS_ASSERT_EQ(out.dst_port, 443u);
    PS_ASSERT_EQ(out.payload_len, 5u);
    PS_ASSERT_EQ(out.has_tcp_mss, 1);
    PS_ASSERT_EQ(out.tcp_mss, 1460u);
    PS_ASSERT_EQ(out.has_tcp_wscale, 1);
    PS_ASSERT_EQ(out.tcp_wscale, 7u);
    PS_ASSERT_EQ(out.has_tcp_sack_perm, 1);

    char ip_buf[64];
    ps_format_ip(out.ip_version, out.dst_ip, ip_buf, sizeof(ip_buf));
    PS_ASSERT_EQ(std::string(ip_buf), std::string("198.51.100.10"));
}

PS_TEST(decoder_ipv6_ext_headers_and_fragments) {
    const ps_fixture::MacAddr smac = {1, 2, 3, 4, 5, 6};
    const ps_fixture::MacAddr dmac = {6, 5, 4, 3, 2, 1};
    const ps_fixture::Ipv6Addr sip = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const ps_fixture::Ipv6Addr dip = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

    auto ext = ps_fixture::build_ipv6_ext_generic(ps_fixture::kProtoUdp, 0u);
    const auto udp = ps_fixture::build_udp(55555u, 53u, {0, 1, 2, 3});
    ext.insert(ext.end(), udp.begin(), udp.end());
    const auto ip6 = ps_fixture::build_ipv6(sip, dip, ps_fixture::kProtoIpv6HopByHop, ext);
    const auto eth = ps_fixture::build_eth(smac, dmac, ps_fixture::kEtherIpv6, ip6);

    ps_decoded_packet out{};
    PS_ASSERT_EQ(ps_decode_packet(PS_LINKTYPE_ETHERNET, eth.data(), eth.size(), &out), PS_SKIP_NONE);
    PS_ASSERT_EQ(out.ip_version, 6u);
    PS_ASSERT_EQ(out.is_dns_udp, 1);

    char ip_buf[64];
    ps_format_ip(out.ip_version, out.src_ip, ip_buf, sizeof(ip_buf));
    PS_ASSERT_EQ(std::string(ip_buf), std::string("2001:db8::1"));

    // Fragmented IPv6
    auto frag = ps_fixture::build_ipv6_frag_ext(ps_fixture::kProtoUdp, 1u);
    const auto ip6f = ps_fixture::build_ipv6(sip, dip, ps_fixture::kProtoIpv6Frag, frag);
    const auto ethf = ps_fixture::build_eth(smac, dmac, ps_fixture::kEtherIpv6, ip6f);
    PS_ASSERT_EQ(ps_decode_packet(PS_LINKTYPE_ETHERNET, ethf.data(), ethf.size(), &out),
                 PS_SKIP_IPV6_FRAGMENT);
}

PS_TEST(decoder_seeded_mutation_fuzz) {
    const uint64_t seed = 0x5EED1234ULL;
    std::cout << "  mutation seed: " << seed << "\n";
    std::mt19937_64 rng(seed);
    std::uniform_int_distribution<int> byte_dist(0, 255);

    const ps_fixture::MacAddr smac = {1, 2, 3, 4, 5, 6};
    const ps_fixture::MacAddr dmac = {6, 5, 4, 3, 2, 1};
    const ps_fixture::Ipv4Addr sip = {10, 0, 0, 1};
    const ps_fixture::Ipv4Addr dip = {198, 51, 100, 2};
    const auto base = ps_fixture::build_eth(
        smac, dmac, ps_fixture::kEtherIpv4,
        ps_fixture::build_ipv4(sip, dip, ps_fixture::kProtoTcp,
                               ps_fixture::build_tcp(12345u, 80u, 1u, 1u, ps_fixture::kTcpAck, {1, 2, 3, 4})));

    for (int iter = 0; iter < 2000; ++iter) {
        std::vector<uint8_t> mut = base;
        if ((iter % 3) == 0 && !mut.empty()) {
            const std::size_t cut = static_cast<std::size_t>(rng() % mut.size());
            mut.resize(cut);
        } else {
            const int flips = static_cast<int>(1 + (rng() % 4));
            for (int f = 0; f < flips; ++f) {
                const std::size_t idx = static_cast<std::size_t>(rng() % mut.size());
                mut[idx] = static_cast<uint8_t>(byte_dist(rng));
            }
        }
        ps_decoded_packet out{};
        const ps_skip_reason reason =
            ps_decode_packet(PS_LINKTYPE_ETHERNET, mut.data(), mut.size(), &out);
        PS_ASSERT_TRUE(static_cast<int>(reason) >= 0 && static_cast<int>(reason) < PS_SKIP_COUNT);
    }
}

int main() {
    return ps_test::run_all();
}
