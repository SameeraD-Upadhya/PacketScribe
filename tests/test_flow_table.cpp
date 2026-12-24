#include "test_harness.hpp"
#include "packetscribe/flow_table.hpp"

#include <cstring>
#include <vector>

namespace {

ps_decoded_packet make_tcp_pkt(int64_t ts_ns, const uint8_t src[4], uint16_t sport,
                               const uint8_t dst[4], uint16_t dport,
                               uint32_t seq, uint32_t ack, uint8_t flags,
                               size_t payload_len = 0u) {
    ps_decoded_packet p{};
    p.timestamp_ns = ts_ns;
    p.interface_id = 0u;
    p.vlan_id = 0u;
    p.ip_version = 4u;
    p.l4_proto = PS_IP_PROTO_TCP;
    std::memcpy(p.src_ip, src, 4u);
    std::memcpy(p.dst_ip, dst, 4u);
    p.src_port = sport;
    p.dst_port = dport;
    p.tcp_seq = seq;
    p.tcp_ack = ack;
    p.tcp_flags = flags;
    p.payload_len = payload_len;
    p.captured_len = static_cast<uint32_t>(54u + payload_len);
    return p;
}

}  // namespace

PS_TEST(flow_table_direction_state_and_port_reuse) {
    const uint8_t c[4] = {10, 0, 0, 1};
    const uint8_t s[4] = {198, 51, 100, 10};

    std::vector<packetscribe::FlowSummary> finalized;
    packetscribe::FlowTable table(INT64_C(10) * INT64_C(1000000000));
    table.set_finalize_callback([&](const packetscribe::FlowSummary& fs) {
        finalized.push_back(fs);
    });

    bool a2b = false;
    auto& f1 = table.process_tcp(make_tcp_pkt(1000, c, 50000, s, 443, 100, 0, PS_TCP_FLAG_SYN), a2b);
    PS_ASSERT_EQ(f1.summary.flow_id, 1ULL);
    PS_ASSERT_TRUE(f1.summary.client_dir == packetscribe::ClientDir::AtoB);
    PS_ASSERT_TRUE(f1.summary.state == packetscribe::TcpConnState::SynSent);

    table.process_tcp(make_tcp_pkt(2000, s, 443, c, 50000, 500, 101,
                                   static_cast<uint8_t>(PS_TCP_FLAG_SYN | PS_TCP_FLAG_ACK)), a2b);
    PS_ASSERT_TRUE(f1.summary.state == packetscribe::TcpConnState::SynReceived);

    table.process_tcp(make_tcp_pkt(3000, c, 50000, s, 443, 101, 501, PS_TCP_FLAG_ACK), a2b);
    PS_ASSERT_TRUE(f1.summary.state == packetscribe::TcpConnState::Established);

    table.process_tcp(make_tcp_pkt(4000, c, 50000, s, 443, 101, 501,
                                   static_cast<uint8_t>(PS_TCP_FLAG_FIN | PS_TCP_FLAG_ACK)), a2b);
    table.process_tcp(make_tcp_pkt(5000, s, 443, c, 50000, 501, 102,
                                   static_cast<uint8_t>(PS_TCP_FLAG_FIN | PS_TCP_FLAG_ACK)), a2b);
    PS_ASSERT_TRUE(f1.summary.state == packetscribe::TcpConnState::Closed);

    // New SYN reuses 5-tuple -> finalizes old flow, creates flow 2
    auto& f2 = table.process_tcp(make_tcp_pkt(6000, s, 443, c, 50000, 900, 0, PS_TCP_FLAG_SYN), a2b);
    PS_ASSERT_EQ(finalized.size(), 1u);
    PS_ASSERT_EQ(finalized[0].flow_id, 1ULL);
    PS_ASSERT_EQ(f2.summary.flow_id, 2ULL);
    PS_ASSERT_TRUE(f2.summary.client_dir == packetscribe::ClientDir::BtoA);

    // Expire idle flow
    table.expire_idle(INT64_C(20) * INT64_C(1000000000));
    PS_ASSERT_EQ(table.active_count(), 0u);
    PS_ASSERT_EQ(finalized.size(), 2u);
}

int main() {
    return ps_test::run_all();
}
