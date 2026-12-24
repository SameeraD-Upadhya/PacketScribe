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

}  // namespace packetscribe
