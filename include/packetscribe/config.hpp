#ifndef PACKETSCRIBE_CONFIG_HPP
#define PACKETSCRIBE_CONFIG_HPP

#include <cstddef>
#include <cstdint>
#include <string>

namespace packetscribe {

struct Config {
    std::size_t max_block_size_bytes = 16u * 1024u * 1024u;
    int64_t flow_idle_timeout_ms = 120000;
    int64_t dns_timeout_ms = 5000;
    int64_t dns_link_window_ms = 5000;
    std::size_t max_seq_intervals = 256u;
    std::size_t max_rtt_samples_per_flow = 100000u;
    double finding_dns_slow_ms = 200.0;
    double finding_retransmit_pct = 2.0;
    double finding_p95_p50_ratio = 3.0;
    uint64_t finding_min_rtt_samples = 20u;

    int64_t flow_idle_timeout_ns() const { return flow_idle_timeout_ms * INT64_C(1000000); }
    int64_t dns_timeout_ns() const { return dns_timeout_ms * INT64_C(1000000); }
    int64_t dns_link_window_ns() const { return dns_link_window_ms * INT64_C(1000000); }
};

bool load_config_file(const std::string& path, Config& cfg, std::string& out_error);
bool validate_config(const Config& cfg, std::string& out_error);

}  // namespace packetscribe

#endif /* PACKETSCRIBE_CONFIG_HPP */
