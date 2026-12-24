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
    const FlowKey key = FlowKey::make(pkt, out_is_a_to_b);
    auto it = active_.find(key);
    if (it == active_.end()) {
        ActiveFlow flow;
        flow.summary.flow_id = next_id_++;
        flow.summary.key = key;
        flow.summary.start_ns = pkt.timestamp_ns;
        flow.summary.last_seen_ns = pkt.timestamp_ns;
        it = active_.emplace(key, std::move(flow)).first;
    }

    ActiveFlow& flow = it->second;
    flow.summary.last_seen_ns = pkt.timestamp_ns;
    flow.summary.packets++;
    flow.summary.bytes += pkt.captured_len;
    if (!flow.summary.has_first_data && pkt.payload_len > 0u) {
        flow.summary.has_first_data = true;
        flow.summary.first_data_ns = pkt.timestamp_ns;
    }
    return flow;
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
