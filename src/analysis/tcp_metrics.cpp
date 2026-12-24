#include "packetscribe/tcp_metrics.hpp"

#include <algorithm>
#include <cmath>

namespace packetscribe {

TcpFlowMetrics::TcpFlowMetrics(std::size_t max_intervals, std::size_t max_rtt_samples)
    : dir_a_{SeqIntervalSet(max_intervals), 0u, false, false, 0u, false, 0},
      dir_b_{SeqIntervalSet(max_intervals), 0u, false, false, 0u, false, 0},
      max_rtt_samples_(max_rtt_samples) {}

void TcpFlowMetrics::on_packet(ActiveFlow& flow, const ps_decoded_packet& pkt, bool is_a_to_b) {
    DirectionMetrics& dir = is_a_to_b ? dir_a_ : dir_b_;
    const bool syn = (pkt.tcp_flags & PS_TCP_FLAG_SYN) != 0u;

    if (syn) {
        if (!dir.syn_seen) {
            dir.syn_seen = true;
            dir.syn_seq = pkt.tcp_seq;
            dir.syn_ts_ns = pkt.timestamp_ns;
        } else if (pkt.tcp_seq == dir.syn_seq) {
            dir.syn_retransmitted = true;
            flow.summary.retransmissions++;
        }
    }

    const bool is_client = (flow.summary.client_dir == ClientDir::AtoB && is_a_to_b) ||
                           (flow.summary.client_dir == ClientDir::BtoA && !is_a_to_b);
    if (pkt.payload_len > 0u) {
        track_data_segment(flow, dir, pkt, is_client);
    }
    if ((pkt.tcp_flags & PS_TCP_FLAG_ACK) != 0u) {
        dir.last_ack = pkt.tcp_ack;
        dir.has_last_ack = true;
    }
}

void TcpFlowMetrics::track_data_segment(ActiveFlow& flow, DirectionMetrics& dir,
                                        const ps_decoded_packet& pkt,
                                        bool is_client_to_server) {
    (void)is_client_to_server;
    const uint32_t seg_start = pkt.tcp_seq;
    const uint32_t seg_end = pkt.tcp_seq + static_cast<uint32_t>(pkt.payload_len);

    if (dir.seen_data.overlaps(seg_start, seg_end)) {
        flow.summary.retransmissions++;
    }
    dir.seen_data.insert(seg_start, seg_end);
}

void TcpFlowMetrics::finalize(FlowSummary& summary) {
    summary.rtt_sample_count = static_cast<uint64_t>(rtt_samples_ns_.size());
}

}  // namespace packetscribe
