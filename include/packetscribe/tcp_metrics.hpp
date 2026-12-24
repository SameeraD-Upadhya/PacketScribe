#ifndef PACKETSCRIBE_TCP_METRICS_HPP
#define PACKETSCRIBE_TCP_METRICS_HPP

#include "packetscribe/decoder.h"
#include "packetscribe/flow_table.hpp"
#include "packetscribe/seq_interval_set.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace packetscribe {

struct OutstandingSegment {
    uint32_t seq_start = 0;
    uint32_t seq_end = 0;
    int64_t sent_ns = 0;
    bool retransmitted = false;
};

struct DirectionMetrics {
    SeqIntervalSet seen_data;
    uint32_t last_ack = 0;
    bool has_last_ack = false;
    bool syn_seen = false;
    uint32_t syn_seq = 0;
    bool syn_retransmitted = false;
    int64_t syn_ts_ns = 0;
};

/*
 * Per-flow TCP metrics state.
 * Memory note: RTT samples (`rtt_samples_ns_`) are retained per flow until the
 * flow is finalised, so memory grows O(number of RTT samples) for long-lived
 * flows unless capped by `max_rtt_samples_`.
 */
class TcpFlowMetrics {
public:
    explicit TcpFlowMetrics(std::size_t max_intervals = 256u,
                            std::size_t max_rtt_samples = 100000u);

    void on_packet(ActiveFlow& flow, const ps_decoded_packet& pkt, bool is_a_to_b);
    void finalize(FlowSummary& summary);

    const std::vector<int64_t>& rtt_samples() const { return rtt_samples_ns_; }

private:
    bool is_keep_alive(const DirectionMetrics& dir, const DirectionMetrics& peer,
                       const ps_decoded_packet& pkt) const;
    void track_data_segment(ActiveFlow& flow, DirectionMetrics& dir,
                            const ps_decoded_packet& pkt, bool is_client_to_server);
    void process_ack_for_rtt(ActiveFlow& flow, const ps_decoded_packet& pkt,
                             bool is_server_to_client);
    void compute_percentiles(FlowSummary& summary) const;

    DirectionMetrics dir_a_;
    DirectionMetrics dir_b_;
    std::vector<OutstandingSegment> outstanding_;
    std::vector<int64_t> rtt_samples_ns_;
    std::size_t max_rtt_samples_;
    bool handshake_measured_ = false;
};

int64_t compute_nearest_rank_percentile(const std::vector<int64_t>& sorted, double p);

}  // namespace packetscribe

#endif /* PACKETSCRIBE_TCP_METRICS_HPP */
