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

ps_skip_reason ps_decode_packet(uint16_t link_type, const uint8_t* data, size_t len,
                                ps_decoded_packet* out) {
    if (!out) {
        return PS_SKIP_TRUNCATED_ETH;
    }
    memset(out, 0, sizeof(*out));
    if (link_type != PS_LINKTYPE_ETHERNET) {
        return PS_SKIP_UNSUPPORTED_LINKTYPE;
    }

    uint16_t ethertype = 0u;
    const uint8_t* l2_payload = NULL;
    size_t l2_payload_len = 0u;
    ps_skip_reason r = ps_decode_ethernet(data, len, &ethertype, &l2_payload, &l2_payload_len);
    if (r != PS_SKIP_NONE) {
        return r;
    }

    r = ps_decode_vlan(ethertype, l2_payload, l2_payload_len, &ethertype,
                       &out->vlan_id, &out->vlan_count, &l2_payload, &l2_payload_len);
    if (r != PS_SKIP_NONE) {
        return r;
    }

    const uint8_t* l4 = NULL;
    size_t l4_len = 0u;
    if (ethertype == PS_ETHERTYPE_IPV4) {
        r = ps_decode_ipv4(l2_payload, l2_payload_len, out, &l4, &l4_len);
    } else if (ethertype == PS_ETHERTYPE_IPV6) {
        r = ps_decode_ipv6(l2_payload, l2_payload_len, out, &l4, &l4_len);
    } else {
        return PS_SKIP_UNSUPPORTED_ETHERTYPE;
    }
    if (r != PS_SKIP_NONE) {
        return r;
    }

    if (out->l4_proto == PS_IP_PROTO_TCP) {
        return ps_decode_tcp(l4, l4_len, out);
    }
    if (out->l4_proto == PS_IP_PROTO_UDP) {
        return ps_decode_udp(l4, l4_len, out);
    }
    return PS_SKIP_UNSUPPORTED_L4;
}

void ps_format_ip(uint8_t ip_version, const uint8_t addr[16], char* out, size_t out_size) {
    if (!out || out_size == 0u) {
        return;
    }
    if (ip_version == 4u) {
        snprintf(out, out_size, "%u.%u.%u.%u",
                 (unsigned)addr[0], (unsigned)addr[1],
                 (unsigned)addr[2], (unsigned)addr[3]);
        return;
    }
    if (ip_version == 6u) {
        uint16_t groups[8];
        for (size_t i = 0u; i < 8u; ++i) {
            groups[i] = (uint16_t)(((uint16_t)addr[i * 2u] << 8) | (uint16_t)addr[i * 2u + 1u]);
        }
        /* Find longest run of zero groups for RFC 5952 compression */
        size_t best_start = 8u;
        size_t best_len = 0u;
        size_t cur_start = 0u;
        size_t cur_len = 0u;
        for (size_t i = 0u; i < 8u; ++i) {
            if (groups[i] == 0u) {
                if (cur_len == 0u) {
                    cur_start = i;
                }
                cur_len++;
                if (cur_len > best_len) {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0u;
            }
        }
        if (best_len < 2u) {
            best_start = 8u;
            best_len = 0u;
        }
        size_t pos = 0u;
        for (size_t i = 0u; i < 8u; ++i) {
            if (i == best_start) {
                int w = snprintf(out + pos, out_size - pos, "::");
                if (w > 0 && (size_t)w < out_size - pos) {
                    pos += (size_t)w;
                }
                i += best_len - 1u;
                continue;
            }
            const char* sep = (pos > 0u && out[pos - 1u] != ':') ? ":" : "";
            int w = snprintf(out + pos, out_size - pos, "%s%x", sep, (unsigned)groups[i]);
            if (w > 0 && (size_t)w < out_size - pos) {
                pos += (size_t)w;
            }
        }
        return;
    }
    out[0] = '\0';
}

ps_skip_reason ps_decode_tcp(const uint8_t* data, size_t len,
                             ps_decoded_packet* out) {
    if (!data || !out || len < 20u) {
        return PS_SKIP_TRUNCATED_TCP;
    }

    ps_byte_reader r;
    ps_reader_init(&r, data, len);
    uint8_t doff_byte = 0u;
    if (!ps_read_u16_be(&r, &out->src_port) ||
        !ps_read_u16_be(&r, &out->dst_port) ||
        !ps_read_u32_be(&r, &out->tcp_seq) ||
        !ps_read_u32_be(&r, &out->tcp_ack) ||
        !ps_read_u8(&r, &doff_byte) ||
        !ps_read_u8(&r, &out->tcp_flags) ||
        !ps_read_u16_be(&r, &out->tcp_window) ||
        !ps_reader_skip(&r, 4u)) {
        return PS_SKIP_TRUNCATED_TCP;
    }

    uint8_t doff_words = (uint8_t)(doff_byte >> 4);
    size_t hdr_len = (size_t)doff_words * 4u;
    if (doff_words < 5u || hdr_len > len) {
        return PS_SKIP_BAD_TCP_HEADER;
    }

    /* Parse TCP options */
    size_t opt_end = hdr_len;
    size_t opt_pos = 20u;
    while (opt_pos < opt_end) {
        uint8_t kind = data[opt_pos];
        if (kind == 0u) {  /* EOL */
            break;
        }
        if (kind == 1u) {  /* NOP */
            opt_pos++;
            continue;
        }
        if (opt_pos + 2u > opt_end) {
            break;
        }
        uint8_t olen = data[opt_pos + 1u];
        if (olen < 2u || opt_pos + olen > opt_end) {
            break;
        }
        if (kind == 2u && olen == 4u) {
            uint16_t mss = 0u;
            if (ps_peek_u16_endian(data, opt_end, opt_pos + 2u, 1, &mss)) {
                out->has_tcp_mss = 1;
                out->tcp_mss = mss;
            }
        } else if (kind == 3u && olen == 3u) {
            out->has_tcp_wscale = 1;
            out->tcp_wscale = data[opt_pos + 2u];
        } else if (kind == 4u && olen == 2u) {
            out->has_tcp_sack_perm = 1;
        } else if (kind == 8u && olen == 10u) {
            uint32_t tsval = 0u;
            uint32_t tsecr = 0u;
            if (ps_peek_u32_endian(data, opt_end, opt_pos + 2u, 1, &tsval) &&
                ps_peek_u32_endian(data, opt_end, opt_pos + 6u, 1, &tsecr)) {
                out->has_tcp_ts = 1;
                out->tcp_tsval = tsval;
                out->tcp_tsecr = tsecr;
            }
        }
        opt_pos += olen;
    }

    out->payload = data + hdr_len;
    out->payload_len = len - hdr_len;
    return PS_SKIP_NONE;
}

ps_skip_reason ps_decode_udp(const uint8_t* data, size_t len,
                             ps_decoded_packet* out) {
    if (!data || !out || len < 8u) {
        return PS_SKIP_TRUNCATED_UDP;
    }

    ps_byte_reader r;
    ps_reader_init(&r, data, len);
    uint16_t udp_len = 0u;
    if (!ps_read_u16_be(&r, &out->src_port) ||
        !ps_read_u16_be(&r, &out->dst_port) ||
        !ps_read_u16_be(&r, &udp_len) ||
        !ps_reader_skip(&r, 2u)) {
        return PS_SKIP_TRUNCATED_UDP;
    }

    if (udp_len < 8u || (size_t)udp_len > len) {
        return PS_SKIP_BAD_UDP_LENGTH;
    }

    out->payload = data + 8u;
    out->payload_len = (size_t)udp_len - 8u;

    if (out->src_port == PS_PORT_DNS || out->dst_port == PS_PORT_DNS) {
        out->is_dns_udp = 1;
        return PS_SKIP_NONE;
    }
    if (out->src_port == PS_PORT_DOT || out->dst_port == PS_PORT_DOT) {
        return PS_SKIP_ENCRYPTED_DNS;
    }
    if (out->src_port == PS_PORT_QUIC || out->dst_port == PS_PORT_QUIC) {
        return PS_SKIP_QUIC;
    }
    return PS_SKIP_UNSUPPORTED_L4;
}
