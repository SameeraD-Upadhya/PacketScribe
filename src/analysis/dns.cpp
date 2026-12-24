#include "packetscribe/dns.hpp"
#include "packetscribe/byte_reader.h"

#include <cstring>

namespace packetscribe {

static bool read_simple_name(const uint8_t* msg, std::size_t msg_len,
                             std::size_t offset, std::string& out_name,
                             std::size_t& out_next_offset) {
    out_name.clear();
    std::size_t pos = offset;
    while (pos < msg_len) {
        const uint8_t len = msg[pos];
        if (len == 0u) {
            out_next_offset = pos + 1u;
            return true;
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
        if (!read_simple_name(msg, msg_len, pos, out.qname, next_pos)) {
            return false;
        }
        pos = next_pos;
        if (pos + 4u > msg_len) {
            return false;
        }
        ps_peek_u16_endian(msg, msg_len, pos, 1, &out.qtype);
        ps_peek_u16_endian(msg, msg_len, pos + 2u, 1, &out.qclass);
    }
    return true;
}

}  // namespace packetscribe
