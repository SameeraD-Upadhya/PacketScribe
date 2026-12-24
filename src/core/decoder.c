#include "packetscribe/decoder.h"
#include "packetscribe/byte_reader.h"

#include <stdio.h>
#include <string.h>

ps_skip_reason ps_decode_ethernet(const uint8_t* data, size_t len,
                                  uint16_t* out_ethertype,
                                  const uint8_t** out_payload,
                                  size_t* out_payload_len) {
    if (!data || !out_ethertype || !out_payload || !out_payload_len) {
        return PS_SKIP_TRUNCATED_ETH;
    }
    if (len < PS_ETH_HEADER_LEN) {
        return PS_SKIP_TRUNCATED_ETH;
    }
    ps_byte_reader r;
    ps_reader_init(&r, data, len);
    if (!ps_reader_skip(&r, 12u) || !ps_read_u16_be(&r, out_ethertype)) {
        return PS_SKIP_TRUNCATED_ETH;
    }
    *out_payload = data + r.pos;
    *out_payload_len = ps_reader_remaining(&r);
    return PS_SKIP_NONE;
}

ps_skip_reason ps_decode_vlan(uint16_t initial_ethertype,
                              const uint8_t* data, size_t len,
                              uint16_t* out_ethertype,
                              uint16_t* out_vlan_id,
                              uint8_t* out_vlan_count,
                              const uint8_t** out_payload,
                              size_t* out_payload_len) {
    if (!data || !out_ethertype || !out_vlan_id || !out_vlan_count ||
        !out_payload || !out_payload_len) {
        return PS_SKIP_TRUNCATED_VLAN;
    }

    uint16_t etype = initial_ethertype;
    uint16_t vlan_id = 0u;
    uint8_t count = 0u;
    ps_byte_reader r;
    ps_reader_init(&r, data, len);

    while ((etype == PS_ETHERTYPE_VLAN || etype == PS_ETHERTYPE_QINQ) &&
           count < PS_MAX_VLAN_TAGS) {
        uint16_t tci = 0u;
        uint16_t next_etype = 0u;
        if (!ps_read_u16_be(&r, &tci) || !ps_read_u16_be(&r, &next_etype)) {
            return PS_SKIP_TRUNCATED_VLAN;
        }
        vlan_id = (uint16_t)(tci & 0x0FFFu);
        etype = next_etype;
        count++;
    }

    *out_ethertype = etype;
    *out_vlan_id = vlan_id;
    *out_vlan_count = count;
    *out_payload = data + r.pos;
    *out_payload_len = ps_reader_remaining(&r);
    return PS_SKIP_NONE;
}

ps_skip_reason ps_decode_ipv4(const uint8_t* data, size_t len,
                              ps_decoded_packet* out,
                              const uint8_t** out_l4,
                              size_t* out_l4_len) {
    if (!data || !out || !out_l4 || !out_l4_len) {
        return PS_SKIP_TRUNCATED_IPV4;
    }
    if (len < 20u) {
        return PS_SKIP_TRUNCATED_IPV4;
    }

    uint8_t ver_ihl = data[0];
    uint8_t version = (uint8_t)(ver_ihl >> 4);
    uint8_t ihl = (uint8_t)(ver_ihl & 0x0Fu);
    size_t ihl_bytes = (size_t)ihl * 4u;
    if (version != 4u || ihl < 5u || ihl_bytes > len) {
        return PS_SKIP_BAD_IPV4_HEADER;
    }

    ps_byte_reader r;
    ps_reader_init(&r, data, len);
    uint16_t total_len = 0u;
    uint16_t frag_field = 0u;
    uint8_t proto = 0u;
    if (!ps_reader_skip(&r, 2u) ||
        !ps_read_u16_be(&r, &total_len) ||
        !ps_reader_skip(&r, 2u) ||
        !ps_read_u16_be(&r, &frag_field) ||
        !ps_reader_skip(&r, 1u) ||
        !ps_read_u8(&r, &proto) ||
        !ps_reader_skip(&r, 2u)) {
        return PS_SKIP_TRUNCATED_IPV4;
    }

    /* Handle TCP segmentation offload where total_len is reported as 0 */
    size_t eff_len = (total_len == 0u) ? len : (size_t)total_len;
    if (eff_len < ihl_bytes || eff_len > len) {
        return PS_SKIP_BAD_IPV4_HEADER;
    }

    /* More Fragments (bit 13) or non-zero fragment offset (bits 0..12) */
    if ((frag_field & 0x3FFFu) != 0u) {
        return PS_SKIP_IPV4_FRAGMENT;
    }

    memset(out->src_ip, 0, sizeof(out->src_ip));
    memset(out->dst_ip, 0, sizeof(out->dst_ip));
    if (!ps_read_bytes(&r, out->src_ip, 4u) ||
        !ps_read_bytes(&r, out->dst_ip, 4u)) {
        return PS_SKIP_TRUNCATED_IPV4;
    }

    out->ip_version = 4u;
    out->l4_proto = proto;
    *out_l4 = data + ihl_bytes;
    *out_l4_len = eff_len - ihl_bytes;
    return PS_SKIP_NONE;
}

ps_skip_reason ps_decode_ipv6(const uint8_t* data, size_t len,
                              ps_decoded_packet* out,
                              const uint8_t** out_l4,
                              size_t* out_l4_len) {
    if (!data || !out || !out_l4 || !out_l4_len) {
        return PS_SKIP_TRUNCATED_IPV6;
    }
    if (len < 40u) {
        return PS_SKIP_TRUNCATED_IPV6;
    }

    uint8_t version = (uint8_t)(data[0] >> 4);
    if (version != 6u) {
        return PS_SKIP_BAD_IPV6_HEADER;
    }

    ps_byte_reader r;
    ps_reader_init(&r, data, len);
    uint16_t payload_len = 0u;
    uint8_t next_hdr = 0u;
    if (!ps_reader_skip(&r, 4u) ||
        !ps_read_u16_be(&r, &payload_len) ||
        !ps_read_u8(&r, &next_hdr) ||
        !ps_reader_skip(&r, 1u) ||
        !ps_read_bytes(&r, out->src_ip, 16u) ||
        !ps_read_bytes(&r, out->dst_ip, 16u)) {
        return PS_SKIP_TRUNCATED_IPV6;
    }

    size_t avail = len - 40u;
    size_t eff_len = (payload_len == 0u) ? avail : (size_t)payload_len;
    if (eff_len > avail) {
        return PS_SKIP_BAD_IPV6_HEADER;
    }

    const uint8_t* cur = data + 40u;
    size_t cur_len = eff_len;
    unsigned int walked = 0u;
    while (next_hdr == PS_IPV6_EXT_HOPBYHOP ||
           next_hdr == PS_IPV6_EXT_ROUTING ||
           next_hdr == PS_IPV6_EXT_DSTOPS ||
           next_hdr == PS_IPV6_EXT_FRAGMENT) {
        if (walked >= PS_MAX_IPV6_EXT_HEADERS) {
            return PS_SKIP_IPV6_EXT_LIMIT;
        }
        if (next_hdr == PS_IPV6_EXT_FRAGMENT) {
            return PS_SKIP_IPV6_FRAGMENT;
        }
        if (cur_len < 8u) {
            return PS_SKIP_BAD_IPV6_HEADER;
        }
        uint8_t ext_next = cur[0];
        uint8_t ext_len = cur[1];
        size_t hdr_bytes = ((size_t)ext_len + 1u) * 8u;
        if (hdr_bytes > cur_len) {
            return PS_SKIP_BAD_IPV6_HEADER;
        }
        next_hdr = ext_next;
        cur += hdr_bytes;
        cur_len -= hdr_bytes;
        walked++;
    }

    if (next_hdr == PS_IPV6_EXT_NONEXT) {
        return PS_SKIP_UNSUPPORTED_L4;
    }

    out->ip_version = 6u;
    out->l4_proto = next_hdr;
    *out_l4 = cur;
    *out_l4_len = cur_len;
    return PS_SKIP_NONE;
}
