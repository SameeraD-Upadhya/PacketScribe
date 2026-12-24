#include "test_harness.hpp"
#include "packetscribe/flow_table.hpp"

#include <cstring>

PS_TEST(many_short_flows_keep_active_table_bounded) {
    const int64_t idle_timeout_ns = INT64_C(1) * INT64_C(1000000000);
    packetscribe::FlowTable table(idle_timeout_ns);

    uint64_t finalized_count = 0u;
    table.set_finalize_callback([&](const packetscribe::FlowSummary&) {
        finalized_count++;
    });

    const uint8_t cip[4] = {10, 1, 0, 1};
    const uint8_t sip[4] = {198, 51, 100, 9};
    int64_t now_ns = INT64_C(1000000000);
    std::size_t max_active = 0u;

    for (uint32_t i = 0; i < 5000u; ++i) {
        ps_decoded_packet p{};
        p.timestamp_ns = now_ns;
        p.ip_version = 4u;
        p.l4_proto = PS_IP_PROTO_TCP;
        std::memcpy(p.src_ip, cip, 4u);
        std::memcpy(p.dst_ip, sip, 4u);
        p.src_port = static_cast<uint16_t>(10000u + (i % 50000u));
        p.dst_port = 443u;
        p.tcp_seq = 100u + i;
        p.tcp_flags = PS_TCP_FLAG_SYN;
        p.captured_len = 54u;

        bool a2b = false;
        table.process_tcp(p, a2b);
        if (table.active_count() > max_active) {
            max_active = table.active_count();
        }
        now_ns += INT64_C(2) * INT64_C(1000000000);  // exceed 1s idle timeout
    }

    table.finalize_all();
    PS_ASSERT_EQ(finalized_count, 5000ULL);
    PS_ASSERT_TRUE(max_active <= 2u);
    PS_ASSERT_EQ(table.active_count(), 0u);
}

int main() {
    return ps_test::run_all();
}
