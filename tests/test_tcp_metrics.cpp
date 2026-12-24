#include "test_harness.hpp"
#include "packetscribe/tcp_metrics.hpp"
#include "packetscribe/tcp_seq.hpp"

#include <cstring>
#include <vector>

namespace {

ps_decoded_packet make_pkt(int64_t ts_ns, uint32_t seq, uint32_t ack, uint8_t flags,
                           size_t payload_len) {
    ps_decoded_packet p{};
    p.timestamp_ns = ts_ns;
    p.ip_version = 4u;
    p.l4_proto = PS_IP_PROTO_TCP;
    p.tcp_seq = seq;
    p.tcp_ack = ack;
    p.tcp_flags = flags;
    p.payload_len = payload_len;
    return p;
}

}  // namespace

PS_TEST(tcp_seq_wraparound) {
    PS_ASSERT_TRUE(packetscribe::seq_lt(0xFFFFFFF0u, 0x00000010u));
    PS_ASSERT_TRUE(packetscribe::seq_gt(0x00000010u, 0xFFFFFFF0u));
    PS_ASSERT_EQ(packetscribe::seq_diff(0x00000010u, 0xFFFFFFF0u), 32);
}

PS_TEST(tcp_interval_set_cap_and_wraparound) {
    packetscribe::SeqIntervalSet set(4u);
    set.insert(0xFFFFFFF0u, 0x00000010u);
    PS_ASSERT_TRUE(set.overlaps(0xFFFFFFF8u, 0x00000004u));
    PS_ASSERT_FALSE(set.overlaps(0x00000010u, 0x00000020u));
    for (uint32_t i = 0; i < 20; ++i) {
        set.insert(1000u + i * 20u, 1005u + i * 20u);
    }
    PS_ASSERT_TRUE(set.size() <= 4u);
}

PS_TEST(tcp_metrics_handshake_karn_rtx_ooo_and_percentiles) {
    packetscribe::ActiveFlow flow;
    flow.summary.client_dir = packetscribe::ClientDir::AtoB;
    packetscribe::TcpFlowMetrics m;

    // SYN -> SYN-ACK (10 ms)
    m.on_packet(flow, make_pkt(0, 100, 0, PS_TCP_FLAG_SYN, 0), true);
    m.on_packet(flow, make_pkt(10000000, 500, 101,
                               static_cast<uint8_t>(PS_TCP_FLAG_SYN | PS_TCP_FLAG_ACK), 0), false);
    m.on_packet(flow, make_pkt(11000000, 101, 501, PS_TCP_FLAG_ACK, 0), true);
    PS_ASSERT_TRUE(flow.summary.has_handshake_rtt);
    PS_ASSERT_EQ(flow.summary.handshake_rtt_ns, INT64_C(10000000));

    // Clean segment 1: 20 ms RTT
    m.on_packet(flow, make_pkt(20000000, 101, 501, PS_TCP_FLAG_ACK, 100), true);
    m.on_packet(flow, make_pkt(40000000, 501, 201, PS_TCP_FLAG_ACK, 0), false);

    // Retransmitted segment 2: excluded from RTT by Karn's rule
    m.on_packet(flow, make_pkt(50000000, 201, 501, PS_TCP_FLAG_ACK, 50), true);
    m.on_packet(flow, make_pkt(55000000, 201, 501, PS_TCP_FLAG_ACK, 50), true);
    m.on_packet(flow, make_pkt(70000000, 501, 251, PS_TCP_FLAG_ACK, 0), false);

    // Out-of-order from server
    m.on_packet(flow, make_pkt(80000000, 551, 251, PS_TCP_FLAG_ACK, 40), false);
    m.on_packet(flow, make_pkt(81000000, 501, 251, PS_TCP_FLAG_ACK, 50), false);

    m.finalize(flow.summary);
    PS_ASSERT_EQ(flow.summary.retransmissions, 1ULL);
    PS_ASSERT_EQ(flow.summary.out_of_order, 1ULL);
    PS_ASSERT_EQ(flow.summary.rtt_sample_count, 1ULL);
    PS_ASSERT_TRUE(flow.summary.has_percentiles);
    PS_ASSERT_EQ(flow.summary.rtt_p50_ns, INT64_C(20000000));
}

PS_TEST(nearest_rank_percentile_exact) {
    const std::vector<int64_t> data = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};
    PS_ASSERT_EQ(packetscribe::compute_nearest_rank_percentile(data, 50.0), INT64_C(50));
    PS_ASSERT_EQ(packetscribe::compute_nearest_rank_percentile(data, 95.0), INT64_C(100));
    PS_ASSERT_EQ(packetscribe::compute_nearest_rank_percentile(data, 99.0), INT64_C(100));
}

int main() {
    return ps_test::run_all();
}
