#ifndef PACKETSCRIBE_PIPELINE_HPP
#define PACKETSCRIBE_PIPELINE_HPP

#include "packetscribe/config.hpp"

#include <cstdint>
#include <string>

namespace packetscribe {

struct AnalyzeResult {
    int exit_code = 0;  // 0 ok, 2 unreadable/invalid, 3 output failure
    std::string error;
    uint64_t total_packets = 0;
    uint64_t total_flows = 0;
    uint64_t total_dns = 0;
    uint64_t skipped_total = 0;
    double duration_ms = 0.0;
    double packets_per_sec = 0.0;
};

AnalyzeResult run_analyze(const std::string& input_path,
                          const std::string& output_dir,
                          const Config& cfg,
                          uint64_t flow_filter_id = 0u);

}  // namespace packetscribe

#endif /* PACKETSCRIBE_PIPELINE_HPP */
