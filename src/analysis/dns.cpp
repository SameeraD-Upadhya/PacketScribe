#include "packetscribe/dns.hpp"
#include "packetscribe/byte_reader.h"

#include <cstring>

namespace packetscribe {

bool dns_decompress_name(const uint8_t* msg, std::size_t msg_len,
                         std::size_t offset, std::string& out_name,
                         std::size_t& out_next_offset) {
    out_name.clear();
    if (!msg || offset >= msg_len) {
        return false;
    }

    std::size_t pos = offset;
    std::size_t after_first_jump = 0u;
    bool jumped = false;
    int jumps = 0;

    while (pos < msg_len) {
        const uint8_t len = msg[pos];
        if (len == 0u) {
            out_next_offset = jumped ? after_first_jump : (pos + 1u);
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pos + 1u >= msg_len) {
                return false;
            }
            if (++jumps > kDnsMaxPointerJumps) {
                return false;
            }
            const std::size_t target =
                ((static_cast<std::size_t>(len & 0x3Fu)) << 8) | static_cast<std::size_t>(msg[pos + 1u]);
            if (target >= msg_len || target == pos) {
                return false;
            }
            if (!jumped) {
                after_first_jump = pos + 2u;
                jumped = true;
            }
            pos = target;
            continue;
        }
        if ((len & 0xC0u) != 0u) {
            return false;
        }
        if (pos + 1u + len > msg_len) {
            return false;
        }
        if (!out_name.empty()) {
            out_name.push_back('.');
        }
        if (out_name.size() + len > 255u) {
            return false;
        }
        for (std::size_t i = 0; i < len; ++i) {
            const char ch = static_cast<char>(msg[pos + 1u + i]);
            out_name.push_back((ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + 32) : ch);
        }
        pos += 1u + len;
    }
    return false;
}

bool dns_parse_message(const uint8_t* msg, std::size_t msg_len, DnsMessage& out) {
    if (!msg || msg_len < kDnsHeaderLen) {
        return false;
    }
    out = DnsMessage{};

    ps_byte_reader r;
    ps_reader_init(&r, msg, msg_len);
    uint16_t flags = 0;
    uint16_t ns_count = 0;
    uint16_t ar_count = 0;
    if (!ps_read_u16_be(&r, &out.tx_id) ||
        !ps_read_u16_be(&r, &flags) ||
        !ps_read_u16_be(&r, &out.qd_count) ||
        !ps_read_u16_be(&r, &out.an_count) ||
        !ps_read_u16_be(&r, &ns_count) ||
        !ps_read_u16_be(&r, &ar_count)) {
        return false;
    }

    out.is_response = (flags & 0x8000u) != 0u;
    out.rcode = static_cast<uint8_t>(flags & 0x000Fu);

    std::size_t pos = kDnsHeaderLen;
    if (out.qd_count > 0u) {
        std::size_t next_pos = 0;
        if (!dns_decompress_name(msg, msg_len, pos, out.qname, next_pos)) {
            return false;
        }
        pos = next_pos;
        if (pos + 4u > msg_len) {
            return false;
        }
        ps_peek_u16_endian(msg, msg_len, pos, 1, &out.qtype);
        ps_peek_u16_endian(msg, msg_len, pos + 2u, 1, &out.qclass);
        pos += 4u;
    }

    // Skip any extra questions beyond the first
    for (uint16_t q = 1u; q < out.qd_count; ++q) {
        std::string ignored;
        std::size_t next_pos = 0;
        if (!dns_decompress_name(msg, msg_len, pos, ignored, next_pos)) {
            return false;
        }
        pos = next_pos;
        if (pos + 4u > msg_len) {
            return false;
        }
        pos += 4u;
    }

    for (uint16_t i = 0u; i < out.an_count; ++i) {
        std::string aname;
        std::size_t next_pos = 0;
        if (!dns_decompress_name(msg, msg_len, pos, aname, next_pos)) {
            return false;
        }
        pos = next_pos;
        if (pos + 10u > msg_len) {
            return false;
        }
        uint16_t rtype = 0;
        uint16_t rdlen = 0;
        ps_peek_u16_endian(msg, msg_len, pos, 1, &rtype);
        ps_peek_u16_endian(msg, msg_len, pos + 8u, 1, &rdlen);
        pos += 10u;
        if (pos + rdlen > msg_len) {
            return false;
        }

        if (rtype == kDnsTypeA && rdlen == 4u) {
            DnsIpAnswer ans;
            ans.ip_version = 4u;
            std::memcpy(ans.ip.data(), msg + pos, 4u);
            out.ip_answers.push_back(ans);
        } else if (rtype == kDnsTypeAaaa && rdlen == 16u) {
            DnsIpAnswer ans;
            ans.ip_version = 6u;
            std::memcpy(ans.ip.data(), msg + pos, 16u);
            out.ip_answers.push_back(ans);
        } else if (rtype == kDnsTypeCname) {
            std::string target;
            std::size_t ignored = 0;
            if (dns_decompress_name(msg, msg_len, pos, target, ignored)) {
                out.cname_answers.push_back(std::move(target));
            }
        }
        pos += rdlen;
    }
    return true;
}

DnsTracker::DnsTracker(int64_t timeout_ns, int64_t link_window_ns)
    : timeout_ns_(timeout_ns), link_window_ns_(link_window_ns) {}

bool DnsTracker::on_packet(const ps_decoded_packet& pkt) {
    expire_timeouts(pkt.timestamp_ns);
    if (!pkt.is_dns_udp || !pkt.payload || pkt.payload_len == 0u) {
        return false;
    }

    DnsMessage msg;
    if (!dns_parse_message(pkt.payload, pkt.payload_len, msg)) {
        return false;
    }

    Endpoint src;
    src.ip_version = pkt.ip_version;
    std::memcpy(src.ip.data(), pkt.src_ip, 16u);
    src.port = pkt.src_port;

    Endpoint dst;
    dst.ip_version = pkt.ip_version;
    std::memcpy(dst.ip.data(), pkt.dst_ip, 16u);
    dst.port = pkt.dst_port;

    if (!msg.is_response) {
        PendingKey key{src, dst, msg.tx_id, msg.qname, msg.qtype};
        auto it = pending_.find(key);
        if (it == pending_.end()) {
            DnsRecord rec;
            rec.record_id = next_id_++;
            rec.query_time_ns = pkt.timestamp_ns;
            rec.last_query_time_ns = pkt.timestamp_ns;
            rec.client = src;
            rec.server = dst;
            rec.tx_id = msg.tx_id;
            rec.qname = msg.qname;
            rec.qtype = msg.qtype;
            rec.status = "unanswered";
            pending_.emplace(std::move(key), std::move(rec));
        } else {
            it->second.retries++;
            it->second.last_query_time_ns = pkt.timestamp_ns;
        }
        return true;
    }

    // Response: source is server, destination is client
    PendingKey key{dst, src, msg.tx_id, msg.qname, msg.qtype};
    auto it = pending_.find(key);
    if (it != pending_.end()) {
        DnsRecord rec = std::move(it->second);
        pending_.erase(it);
        rec.answered = true;
        rec.rcode = msg.rcode;
        if (pkt.timestamp_ns >= rec.query_time_ns) {
            rec.has_delay = true;
            rec.delay_ns = pkt.timestamp_ns - rec.query_time_ns;
        }
        rec.status = "answered";
        rec.ip_answers = std::move(msg.ip_answers);
        completed_.push_back(std::move(rec));
    }
    return true;
}

void DnsTracker::expire_timeouts(int64_t now_ns) {
    std::vector<PendingKey> expired;
    for (const auto& kv : pending_) {
        if (timeout_ns_ > 0 && (now_ns - kv.second.query_time_ns) >= timeout_ns_) {
            expired.push_back(kv.first);
        }
    }
    for (const auto& k : expired) {
        auto it = pending_.find(k);
        if (it != pending_.end()) {
            it->second.status = "unanswered";
            completed_.push_back(std::move(it->second));
            pending_.erase(it);
        }
    }
}

void DnsTracker::finalize_all() {
    for (auto& kv : pending_) {
        kv.second.status = "unanswered";
        completed_.push_back(std::move(kv.second));
    }
    pending_.clear();
}

bool DnsTracker::try_link_flow(FlowSummary& flow) const {
    if (flow.client_dir == ClientDir::Unknown) {
        return false;
    }
    const Endpoint client = flow.client_endpoint();
    const Endpoint server = flow.server_endpoint();

    const DnsRecord* best = nullptr;
    for (const auto& rec : completed_) {
        if (!rec.answered) {
            continue;
        }
        if (rec.client.ip_version != client.ip_version || rec.client.ip != client.ip) {
            continue;
        }
        if (flow.start_ns < rec.query_time_ns ||
            (flow.start_ns - rec.query_time_ns) > link_window_ns_) {
            continue;
        }
        bool ip_match = false;
        for (const auto& ans : rec.ip_answers) {
            if (ans.ip_version == server.ip_version && ans.ip == server.ip) {
                ip_match = true;
                break;
            }
        }
        if (!ip_match) {
            continue;
        }
        if (!best || rec.query_time_ns > best->query_time_ns) {
            best = &rec;
        }
    }

    if (!best) {
        return false;
    }
    flow.has_linked_dns = true;
    flow.linked_dns_id = best->record_id;
    flow.has_linked_dns_delay = best->has_delay;
    flow.linked_dns_delay_ns = best->delay_ns;
    return true;
}

}  // namespace packetscribe
