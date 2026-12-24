#include "test_harness.hpp"
#include "fixtures/dns_builder.hpp"
#include "packetscribe/dns.hpp"

#include <cstring>
#include <vector>

namespace {

ps_decoded_packet make_udp_dns(int64_t ts_ns, const uint8_t src[4], uint16_t sport,
                               const uint8_t dst[4], uint16_t dport,
                               const std::vector<uint8_t>& payload) {
    ps_decoded_packet p{};
    p.timestamp_ns = ts_ns;
    p.ip_version = 4u;
    p.l4_proto = PS_IP_PROTO_UDP;
    std::memcpy(p.src_ip, src, 4u);
    std::memcpy(p.dst_ip, dst, 4u);
    p.src_port = sport;
    p.dst_port = dport;
    p.is_dns_udp = 1;
    p.payload = payload.data();
    p.payload_len = payload.size();
    return p;
}

}  // namespace

PS_TEST(dns_decompression_rejects_pointer_loop) {
    // Self-referential pointer at offset 12 -> 0xC00C
    const std::vector<uint8_t> bad = {
        0, 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 0x0C, 0, 1, 0, 1
    };
    packetscribe::DnsMessage msg;
    PS_ASSERT_FALSE(packetscribe::dns_parse_message(bad.data(), bad.size(), msg));
}

PS_TEST(dns_match_retries_timeout_and_flow_link) {
    const uint8_t c[4] = {10, 0, 0, 5};
    const uint8_t resolver[4] = {192, 0, 2, 53};
    const uint8_t server[4] = {198, 51, 100, 77};

    packetscribe::DnsTracker tracker(INT64_C(5) * INT64_C(1000000000),
                                     INT64_C(5) * INT64_C(1000000000));

    // Query + retry + response (30 ms from first query)
    const auto q = ps_fixture::build_dns_query(0x1234u, "Example.Test", ps_fixture::kDnsTypeA);
    ps_fixture::DnsAnswerSpec a;
    a.type = ps_fixture::kDnsTypeA;
    a.a_addr = {198, 51, 100, 77};
    const auto r = ps_fixture::build_dns_response(0x1234u, "Example.Test", ps_fixture::kDnsTypeA, 0u, {a});

    PS_ASSERT_TRUE(tracker.on_packet(make_udp_dns(1000000000LL, c, 51000u, resolver, 53u, q)));
    PS_ASSERT_TRUE(tracker.on_packet(make_udp_dns(1010000000LL, c, 51000u, resolver, 53u, q)));
    PS_ASSERT_TRUE(tracker.on_packet(make_udp_dns(1030000000LL, resolver, 53u, c, 51000u, r)));

    // Unanswered query that times out
    const auto q2 = ps_fixture::build_dns_query(0x9999u, "timeout.test", ps_fixture::kDnsTypeA);
    PS_ASSERT_TRUE(tracker.on_packet(make_udp_dns(1040000000LL, c, 51001u, resolver, 53u, q2)));
    tracker.expire_timeouts(7000000000LL);

    PS_ASSERT_EQ(tracker.records().size(), 2u);
    PS_ASSERT_TRUE(tracker.records()[0].answered);
    PS_ASSERT_EQ(tracker.records()[0].retries, 1u);
    PS_ASSERT_EQ(tracker.records()[0].delay_ns, INT64_C(30000000));
    PS_ASSERT_FALSE(tracker.records()[1].answered);
    PS_ASSERT_EQ(tracker.records()[1].status, std::string("unanswered"));

    // Link to flow within 5 s window
    packetscribe::FlowSummary fs;
    fs.client_dir = packetscribe::ClientDir::AtoB;
    fs.start_ns = 1500000000LL;
    fs.key.ep_a.ip_version = 4u;
    std::memcpy(fs.key.ep_a.ip.data(), c, 4u);
    fs.key.ep_b.ip_version = 4u;
    std::memcpy(fs.key.ep_b.ip.data(), server, 4u);

    PS_ASSERT_TRUE(tracker.try_link_flow(fs));
    PS_ASSERT_TRUE(fs.has_linked_dns);
    PS_ASSERT_EQ(fs.linked_dns_delay_ns, INT64_C(30000000));
}

int main() {
    return ps_test::run_all();
}
