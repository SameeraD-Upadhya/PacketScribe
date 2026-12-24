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
    DirectionMetrics& peer = is_a_to_b ? dir_b_ : dir_a_;
    const bool syn = (pkt.tcp_flags & PS_TCP_FLAG_SYN) != 0u;
    const bool ack = (pkt.tcp_flags & PS_TCP_FLAG_ACK) != 0u;

    if (syn) {
        if (!dir.syn_seen) {
            dir.syn_seen = true;
            dir.syn_seq = pkt.tcp_seq;
            dir.syn_ts_ns = pkt.timestamp_ns;
        } else if (pkt.tcp_seq == dir.syn_seq) {
            dir.syn_retransmitted = true;
            flow.summary.retransmissions++;
            if (ack && handshake_measured_) {
                flow.summary.has_handshake_rtt = false;
                flow.summary.handshake_rtt_ns = 0;
            }
        }
    }

    if (syn && ack && !handshake_measured_ && peer.syn_seen && !peer.syn_retransmitted &&
        !dir.syn_retransmitted && pkt.tcp_ack == (peer.syn_seq + 1u) &&
        pkt.timestamp_ns >= peer.syn_ts_ns) {
        flow.summary.has_handshake_rtt = true;
        flow.summary.handshake_rtt_ns = pkt.timestamp_ns - peer.syn_ts_ns;
        handshake_measured_ = true;
    }

    if (is_keep_alive(dir, peer, pkt)) {
        flow.summary.keep_alives++;
        return;
    }

    const bool is_client = (flow.summary.client_dir == ClientDir::AtoB && is_a_to_b) ||
                           (flow.summary.client_dir == ClientDir::BtoA && !is_a_to_b);
    if (pkt.payload_len > 0u) {
        track_data_segment(flow, dir, pkt, is_client);
    }
    if ((pkt.tcp_flags & PS_TCP_FLAG_ACK) != 0u) {
        process_ack_for_rtt(flow, pkt, !is_client);
        dir.last_ack = pkt.tcp_ack;
        dir.has_last_ack = true;
    }
}

void TcpFlowMetrics::process_ack_for_rtt(ActiveFlow& flow, const ps_decoded_packet& pkt,
                                         bool is_server_to_client) {
    if (!is_server_to_client || flow.summary.client_dir == ClientDir::Unknown ||
        outstanding_.empty()) {
        return;
    }

    const uint32_t ack_num = pkt.tcp_ack;
    std::size_t write = 0u;
    for (std::size_t i = 0u; i < outstanding_.size(); ++i) {
        const auto& seg = outstanding_[i];
        if (seq_ge(ack_num, seg.seq_end)) {
            if (!seg.retransmitted && pkt.timestamp_ns >= seg.sent_ns &&
                rtt_samples_ns_.size() < max_rtt_samples_) {
                rtt_samples_ns_.push_back(pkt.timestamp_ns - seg.sent_ns);
            }
        } else {
            outstanding_[write++] = seg;
        }
    }
    outstanding_.resize(write);
}

bool TcpFlowMetrics::is_keep_alive(const DirectionMetrics& dir, const DirectionMetrics& peer,
                                   const ps_decoded_packet& pkt) const {
    (void)dir;
    if ((pkt.tcp_flags & (PS_TCP_FLAG_SYN | PS_TCP_FLAG_FIN | PS_TCP_FLAG_RST)) != 0u) {
        return false;
    }
    if (pkt.payload_len > 1u || !peer.has_last_ack) {
        return false;
    }
    return pkt.tcp_seq == (peer.last_ack - 1u);
}

void TcpFlowMetrics::track_data_segment(ActiveFlow& flow, DirectionMetrics& dir,
                                        const ps_decoded_packet& pkt,
                                        bool is_client_to_server) {
    const uint32_t seg_start = pkt.tcp_seq;
    const uint32_t seg_end = pkt.tcp_seq + static_cast<uint32_t>(pkt.payload_len);

    bool is_rtx = false;
    if (dir.seen_data.overlaps(seg_start, seg_end)) {
        flow.summary.retransmissions++;
        is_rtx = true;
    } else if (dir.seen_data.has_max_seq() && seq_lt(seg_start, dir.seen_data.max_seq_seen())) {
        flow.summary.out_of_order++;
    }
    dir.seen_data.insert(seg_start, seg_end);

    if (is_client_to_server) {
        if (is_rtx) {
            for (auto& seg : outstanding_) {
                if (seq_lt(seg_start, seg.seq_end) && seq_gt(seg_end, seg.seq_start)) {
                    seg.retransmitted = true;
                }
            }
        } else if (outstanding_.size() < 4096u) {
            outstanding_.push_back(OutstandingSegment{seg_start, seg_end, pkt.timestamp_ns, false});
        }
    }
}

int64_t compute_nearest_rank_percentile(const std::vector<int64_t>& sorted, double p) {
    if (sorted.empty()) {
        return 0;
    }
    if (p <= 0.0) {
        return sorted.front();
    }
    if (p >= 100.0) {
        return sorted.back();
    }
    const double rank = std::ceil((p / 100.0) * static_cast<double>(sorted.size()));
    std::size_t idx = (rank >= 1.0) ? static_cast<std::size_t>(rank) - 1u : 0u;
    if (idx >= sorted.size()) {
        idx = sorted.size() - 1u;
    }
    return sorted[idx];
}

void TcpFlowMetrics::compute_percentiles(FlowSummary& summary) const {
    summary.rtt_sample_count = static_cast<uint64_t>(rtt_samples_ns_.size());
    if (rtt_samples_ns_.empty()) {
        summary.has_percentiles = false;
        return;
    }
    std::vector<int64_t> sorted = rtt_samples_ns_;
    std::sort(sorted.begin(), sorted.end());
    summary.has_percentiles = true;
    summary.rtt_p50_ns = compute_nearest_rank_percentile(sorted, 50.0);
    summary.rtt_p95_ns = compute_nearest_rank_percentile(sorted, 95.0);
    summary.rtt_p99_ns = compute_nearest_rank_percentile(sorted, 99.0);
}

void TcpFlowMetrics::finalize(FlowSummary& summary) {
    compute_percentiles(summary);
}

}  // namespace packetscribe
