#ifndef PACKETSCRIBE_TEST_DNS_BUILDER_HPP
#define PACKETSCRIBE_TEST_DNS_BUILDER_HPP

#include "packet_builder.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ps_fixture {

inline constexpr uint16_t kDnsTypeA = 1u;
inline constexpr uint16_t kDnsTypeCname = 5u;
inline constexpr uint16_t kDnsTypeAaaa = 28u;
inline constexpr uint16_t kDnsClassIn = 1u;

inline void append_dns_name(std::vector<uint8_t>& out, const std::string& name) {
    std::size_t start = 0;
    while (start < name.size()) {
        std::size_t dot = name.find('.', start);
        if (dot == std::string::npos) {
            dot = name.size();
        }
        const std::size_t len = dot - start;
        if (len == 0) {
            break;
        }
        out.push_back(static_cast<uint8_t>(len));
        for (std::size_t i = start; i < dot; ++i) {
            out.push_back(static_cast<uint8_t>(name[i]));
        }
        start = dot + 1;
    }
    out.push_back(0u);
}

inline void append_dns_pointer(std::vector<uint8_t>& out, uint16_t offset) {
    put_be16(out, static_cast<uint16_t>(0xC000u | (offset & 0x3FFFu)));
}

inline std::vector<uint8_t> build_dns_query(uint16_t id, const std::string& qname,
                                            uint16_t qtype = kDnsTypeA) {
    std::vector<uint8_t> msg;
    put_be16(msg, id);
    put_be16(msg, 0x0100u);  // standard query, RD=1
    put_be16(msg, 1u);       // QDCOUNT
    put_be16(msg, 0u);       // ANCOUNT
    put_be16(msg, 0u);       // NSCOUNT
    put_be16(msg, 0u);       // ARCOUNT
    append_dns_name(msg, qname);
    put_be16(msg, qtype);
    put_be16(msg, kDnsClassIn);
    return msg;
}

struct DnsAnswerSpec {
    uint16_t type = kDnsTypeA;
    uint32_t ttl = 60u;
    Ipv4Addr a_addr{};
    Ipv6Addr aaaa_addr{};
    std::string cname_target;
    bool use_qname_pointer = true;
};

inline std::vector<uint8_t> build_dns_response(uint16_t id, const std::string& qname,
                                               uint16_t qtype, uint8_t rcode,
                                               const std::vector<DnsAnswerSpec>& answers) {
    std::vector<uint8_t> msg;
    put_be16(msg, id);
    const uint16_t flags = static_cast<uint16_t>(0x8180u | (rcode & 0x0Fu));
    put_be16(msg, flags);
    put_be16(msg, 1u);
    put_be16(msg, static_cast<uint16_t>(answers.size()));
    put_be16(msg, 0u);
    put_be16(msg, 0u);

    const uint16_t qname_offset = static_cast<uint16_t>(msg.size());
    append_dns_name(msg, qname);
    put_be16(msg, qtype);
    put_be16(msg, kDnsClassIn);

    for (const auto& ans : answers) {
        if (ans.use_qname_pointer) {
            append_dns_pointer(msg, qname_offset);
        } else {
            append_dns_name(msg, qname);
        }
        put_be16(msg, ans.type);
        put_be16(msg, kDnsClassIn);
        put_be32(msg, ans.ttl);

        if (ans.type == kDnsTypeA) {
            put_be16(msg, 4u);
            msg.insert(msg.end(), ans.a_addr.begin(), ans.a_addr.end());
        } else if (ans.type == kDnsTypeAaaa) {
            put_be16(msg, 16u);
            msg.insert(msg.end(), ans.aaaa_addr.begin(), ans.aaaa_addr.end());
        } else if (ans.type == kDnsTypeCname) {
            std::vector<uint8_t> target;
            append_dns_name(target, ans.cname_target);
            put_be16(msg, static_cast<uint16_t>(target.size()));
            msg.insert(msg.end(), target.begin(), target.end());
        } else {
            put_be16(msg, 0u);
        }
    }

    return msg;
}

}  // namespace ps_fixture

#endif /* PACKETSCRIBE_TEST_DNS_BUILDER_HPP */
