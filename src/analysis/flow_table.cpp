#include "packetscribe/flow_table.hpp"

#include <vector>

namespace packetscribe {

FlowTable::FlowTable(int64_t idle_timeout_ns)
    : idle_timeout_ns_(idle_timeout_ns) {}

void FlowTable::set_finalize_callback(FinalizeCallback cb) {
    on_finalize_ = std::move(cb);
}

void FlowTable::set_event_callback(EventCallback cb) {
    on_event_ = std::move(cb);
}

void FlowTable::emit_event(int64_t ts_ns, uint64_t flow_id, const std::string& type) {
    if (on_event_) {
        on_event_(FlowEvent{ts_ns, flow_id, type});
    }
}

void FlowTable::finalize_flow(const FlowKey& key) {
    auto it = active_.find(key);
    if (it == active_.end()) {
        return;
    }
    if (on_finalize_) {
        on_finalize_(it->second.summary);
    }
    active_.erase(it);
}

ActiveFlow& FlowTable::process_tcp(const ps_decoded_packet& pkt, bool& out_is_a_to_b) {
    expire_idle(pkt.timestamp_ns);
    const FlowKey key = FlowKey::make(pkt, out_is_a_to_b);
    auto it = active_.find(key);

    const bool is_bare_syn = ((pkt.tcp_flags & PS_TCP_FLAG_SYN) != 0u) &&
                             ((pkt.tcp_flags & PS_TCP_FLAG_ACK) == 0u);
    if (it != active_.end() && is_bare_syn &&
        (it->second.summary.state == TcpConnState::Closed ||
         it->second.summary.state == TcpConnState::Closing)) {
        finalize_flow(key);
        it = active_.end();
    }

    if (it == active_.end()) {
        ActiveFlow flow;
        flow.summary.flow_id = next_id_++;
        flow.summary.key = key;
        flow.summary.start_ns = pkt.timestamp_ns;
        flow.summary.last_seen_ns = pkt.timestamp_ns;
        it = active_.emplace(key, std::move(flow)).first;
        if (!is_bare_syn) {
            emit_event(pkt.timestamp_ns, it->second.summary.flow_id, "MID_CONNECTION");
        }
    }

    ActiveFlow& flow = it->second;
    flow.summary.last_seen_ns = pkt.timestamp_ns;
    flow.summary.packets++;
    flow.summary.bytes += pkt.captured_len;
    if (!flow.summary.has_first_data && pkt.payload_len > 0u) {
        flow.summary.has_first_data = true;
        flow.summary.first_data_ns = pkt.timestamp_ns;
    }
    update_state_and_direction(flow, pkt, out_is_a_to_b);
    return flow;
}

void FlowTable::update_state_and_direction(ActiveFlow& flow, const ps_decoded_packet& pkt,
                                           bool is_a_to_b) {
    const bool syn = (pkt.tcp_flags & PS_TCP_FLAG_SYN) != 0u;
    const bool ack = (pkt.tcp_flags & PS_TCP_FLAG_ACK) != 0u;
    const bool fin = (pkt.tcp_flags & PS_TCP_FLAG_FIN) != 0u;
    const bool rst = (pkt.tcp_flags & PS_TCP_FLAG_RST) != 0u;

    if (rst) {
        flow.summary.state = TcpConnState::Closed;
        emit_event(pkt.timestamp_ns, flow.summary.flow_id, "RST");
        return;
    }

    if (syn && !ack) {
        if (!flow.syn_seen) {
            flow.syn_seen = true;
            flow.syn_from_a = is_a_to_b;
            flow.summary.client_dir = is_a_to_b ? ClientDir::AtoB : ClientDir::BtoA;
            flow.syn_seq = pkt.tcp_seq;
            flow.syn_ts_ns = pkt.timestamp_ns;
            flow.summary.state = TcpConnState::SynSent;
            emit_event(pkt.timestamp_ns, flow.summary.flow_id, "SYN");
        }
        return;
    }

    if (syn && ack) {
        if (!flow.syn_ack_seen) {
            flow.syn_ack_seen = true;
            flow.syn_ack_seq = pkt.tcp_seq;
            flow.summary.state = TcpConnState::SynReceived;
            emit_event(pkt.timestamp_ns, flow.summary.flow_id, "SYN_ACK");
        }
        return;
    }

    if (fin) {
        if (is_a_to_b) {
            flow.fin_from_a = true;
        } else {
            flow.fin_from_b = true;
        }
        flow.summary.state = (flow.fin_from_a && flow.fin_from_b)
                                 ? TcpConnState::Closed
                                 : TcpConnState::Closing;
        emit_event(pkt.timestamp_ns, flow.summary.flow_id, "FIN");
        return;
    }

    if (ack && flow.summary.state == TcpConnState::SynReceived) {
        flow.summary.state = TcpConnState::Established;
        emit_event(pkt.timestamp_ns, flow.summary.flow_id, "ESTABLISHED");
    }
}

void FlowTable::expire_idle(int64_t now_ns) {
    std::vector<FlowKey> to_close;
    for (const auto& kv : active_) {
        if (idle_timeout_ns_ > 0 && (now_ns - kv.second.summary.last_seen_ns) > idle_timeout_ns_) {
            to_close.push_back(kv.first);
        }
    }
    for (const auto& k : to_close) {
        finalize_flow(k);
    }
}

void FlowTable::finalize_all() {
    std::vector<FlowKey> all;
    all.reserve(active_.size());
    for (const auto& kv : active_) {
        all.push_back(kv.first);
    }
    for (const auto& k : all) {
        finalize_flow(k);
    }
}

}  // namespace packetscribe
