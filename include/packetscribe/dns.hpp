#ifndef PACKETSCRIBE_DNS_HPP
#define PACKETSCRIBE_DNS_HPP

#include "packetscribe/decoder.h"
#include "packetscribe/flow_key.hpp"
#include "packetscribe/flow_table.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace packetscribe {

inline constexpr uint16_t kDnsTypeA = 1u;
inline constexpr uint16_t kDnsTypeCname = 5u;
inline constexpr uint16_t kDnsTypeAaaa = 28u;
inline constexpr std::size_t kDnsHeaderLen = 12u;
inline constexpr int kDnsMaxPointerJumps = 16;

struct DnsIpAnswer {
    uint8_t ip_version = 0;
    std::array<uint8_t, 16> ip{};
};

struct DnsMessage {
    uint16_t tx_id = 0;
    bool is_response = false;
    uint8_t rcode = 0;
    uint16_t qd_count = 0;
    uint16_t an_count = 0;
    std::string qname;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    std::vector<DnsIpAnswer> ip_answers;
    std::vector<std::string> cname_answers;
};

struct DnsRecord {
    uint64_t record_id = 0;
    int64_t query_time_ns = 0;
    int64_t last_query_time_ns = 0;
    Endpoint client{};
    Endpoint server{};
    uint16_t tx_id = 0;
    std::string qname;
    uint16_t qtype = 0;
    bool answered = false;
    uint8_t rcode = 0;
    bool has_delay = false;
    int64_t delay_ns = 0;
    uint32_t retries = 0;
    std::string status;  // "answered" or "unanswered"
    std::vector<DnsIpAnswer> ip_answers;
};

bool dns_decompress_name(const uint8_t* msg, std::size_t msg_len,
                         std::size_t offset, std::string& out_name,
                         std::size_t& out_next_offset);

bool dns_parse_message(const uint8_t* msg, std::size_t msg_len, DnsMessage& out);

class DnsTracker {
public:
    explicit DnsTracker(int64_t timeout_ns = INT64_C(5) * INT64_C(1000000000),
                        int64_t link_window_ns = INT64_C(5) * INT64_C(1000000000));

    bool on_packet(const ps_decoded_packet& pkt);
    void expire_timeouts(int64_t now_ns);
    void finalize_all();
    bool try_link_flow(FlowSummary& flow) const;

    const std::vector<DnsRecord>& records() const { return completed_; }

private:
    struct PendingKey {
        Endpoint client;
        Endpoint server;
        uint16_t tx_id = 0;
        std::string qname;
        uint16_t qtype = 0;

        bool operator==(const PendingKey& o) const {
            return tx_id == o.tx_id && qtype == o.qtype &&
                   client == o.client && server == o.server && qname == o.qname;
        }
    };

    struct PendingKeyHash {
        std::size_t operator()(const PendingKey& k) const {
            std::size_t h = std::hash<std::string>{}(k.qname);
            FlowKeyHash::hash_combine(h, k.tx_id);
            FlowKeyHash::hash_combine(h, k.qtype);
            FlowKeyHash::hash_combine(h, k.client.port);
            FlowKeyHash::hash_combine(h, k.server.port);
            return h;
        }
    };

    int64_t timeout_ns_;
    int64_t link_window_ns_;
    uint64_t next_id_ = 1u;
    std::unordered_map<PendingKey, DnsRecord, PendingKeyHash> pending_;
    std::vector<DnsRecord> completed_;
};

}  // namespace packetscribe

#endif /* PACKETSCRIBE_DNS_HPP */
