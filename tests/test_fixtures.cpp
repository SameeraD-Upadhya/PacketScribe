#include "test_harness.hpp"
#include "fixtures/scenario_generator.hpp"

PS_TEST(scenario_generator_produces_valid_shb_and_expected_counts) {
    const auto sc = ps_fixture::generate_basic_scenario(42ULL, true, true, false);
    PS_ASSERT_TRUE(sc.pcapng_bytes.size() > 64u);
    // SHB block type 0x0A0D0D0A
    PS_ASSERT_EQ(sc.pcapng_bytes[0], 0x0Au);
    PS_ASSERT_EQ(sc.pcapng_bytes[1], 0x0Du);
    PS_ASSERT_EQ(sc.pcapng_bytes[2], 0x0Du);
    PS_ASSERT_EQ(sc.pcapng_bytes[3], 0x0Au);
    PS_ASSERT_EQ(sc.expected.expected_flows, 1ULL);
    PS_ASSERT_EQ(sc.expected.expected_data_retransmits, 1ULL);
    PS_ASSERT_EQ(sc.expected.expected_ooo, 1ULL);
    PS_ASSERT_EQ(sc.expected.expected_rtt_samples, 4ULL);
    PS_ASSERT_TRUE(sc.expected.total_packets >= 14ULL);
}

PS_TEST(scenario_generator_supports_big_endian) {
    const auto sc = ps_fixture::generate_basic_scenario(99ULL, false, false, true);
    PS_ASSERT_EQ(sc.pcapng_bytes[8], 0x1Au);
    PS_ASSERT_EQ(sc.pcapng_bytes[9], 0x2Bu);
    PS_ASSERT_EQ(sc.pcapng_bytes[10], 0x3Cu);
    PS_ASSERT_EQ(sc.pcapng_bytes[11], 0x4Du);
}

int main() {
    return ps_test::run_all();
}
