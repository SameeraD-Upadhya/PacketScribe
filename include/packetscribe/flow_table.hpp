#ifndef PACKETSCRIBE_FLOW_TABLE_HPP
#define PACKETSCRIBE_FLOW_TABLE_HPP

#include "packetscribe/decoder.h"
#include "packetscribe/flow_key.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace packetscribe {

enum class TcpConnState {
    Unknown,
    SynSent,
    SynReceived,
    Established,
    Closing,
    Closed
};

enum class ClientDir {
    Unknown,
    AtoB,
    BtoA
};

struct FlowSummary {
    uint64_t flow_id = 0;
    FlowKey key{};
    ClientDir client_dir = ClientDir::Unknown;
    TcpConnState state = TcpConnState::Unknown;
    int64_t start_ns = 0;
    int64_t last_seen_ns = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    bool has_first_data = false;
    int64_t first_data_ns = 0;

    bool has_handshake_rtt = false;
    int64_t handshake_rtt_ns = 0;
    uint64_t rtt_sample_count = 0;
    bool has_percentiles = false;
    int64_t rtt_p50_ns = 0;
    int64_t rtt_p95_ns = 0;
    int64_t rtt_p99_ns = 0;
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;
    uint64_t keep_alives = 0;

    bool has_linked_dns = false;
    uint64_t linked_dns_id = 0;
    bool has_linked_dns_delay = false;
    int64_t linked_dns_delay_ns = 0;

    Endpoint client_endpoint() const {
        return client_dir == ClientDir::BtoA ? key.ep_b : key.ep_a;
    }
    Endpoint server_endpoint() const {
        return client_dir == ClientDir::BtoA ? key.ep_a : key.ep_b;
    }
};

struct FlowEvent {
    int64_t timestamp_ns = 0;
    uint64_t flow_id = 0;
    std::string type;
};

struct ActiveFlow {
    FlowSummary summary{};
    bool syn_seen = false;
    bool syn_retransmitted = false;
    bool syn_ack_seen = false;
    bool syn_ack_retransmitted = false;
    bool syn_from_a = false;
    uint32_t syn_seq = 0;
    uint32_t syn_ack_seq = 0;
    int64_t syn_ts_ns = 0;
    bool fin_from_a = false;
    bool fin_from_b = false;
};

class FlowTable {
public:
    using FinalizeCallback = std::function<void(const FlowSummary&)>;
    using EventCallback = std::function<void(const FlowEvent&)>;

    explicit FlowTable(int64_t idle_timeout_ns = INT64_C(120) * INT64_C(1000000000));

    void set_finalize_callback(FinalizeCallback cb);
    void set_event_callback(EventCallback cb);

    ActiveFlow& process_tcp(const ps_decoded_packet& pkt, bool& out_is_a_to_b);
    void expire_idle(int64_t now_ns);
    void finalize_all();

    std::size_t active_count() const { return active_.size(); }
    uint64_t total_flows_created() const { return next_id_ - 1u; }

private:
    void finalize_flow(const FlowKey& key);
    void update_state_and_direction(ActiveFlow& flow, const ps_decoded_packet& pkt, bool is_a_to_b);
    void emit_event(int64_t ts_ns, uint64_t flow_id, const std::string& type);

    int64_t idle_timeout_ns_;
    uint64_t next_id_ = 1u;
    std::unordered_map<FlowKey, ActiveFlow, FlowKeyHash> active_;
    FinalizeCallback on_finalize_;
    EventCallback on_event_;
};

}  // namespace packetscribe

#endif /* PACKETSCRIBE_FLOW_TABLE_HPP */
