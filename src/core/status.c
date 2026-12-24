#include "packetscribe/status.h"

const char* ps_status_str(ps_status st) {
    switch (st) {
        case PS_OK:                    return "ok";
        case PS_EOF:                   return "eof";
        case PS_ERR_INVALID_ARG:       return "invalid_arg";
        case PS_ERR_IO:                return "io_error";
        case PS_ERR_TRUNCATED:         return "truncated";
        case PS_ERR_BAD_MAGIC:         return "bad_magic";
        case PS_ERR_OVERSIZED_BLOCK:   return "oversized_block";
        case PS_ERR_BAD_BLOCK_LEN:     return "bad_block_length";
        case PS_ERR_MALFORMED_OPTION:  return "malformed_option";
        case PS_ERR_NO_SECTION:        return "no_section";
        case PS_ERR_UNKNOWN_INTERFACE: return "unknown_interface";
        case PS_ERR_OUT_OF_MEMORY:     return "out_of_memory";
        case PS_ERR_UNSUPPORTED:       return "unsupported";
        default:                       return "unknown_status";
    }
}

const char* ps_skip_reason_str(ps_skip_reason reason) {
    switch (reason) {
        case PS_SKIP_NONE:                  return "none";
        case PS_SKIP_TRUNCATED_BLOCK:       return "truncated_block";
        case PS_SKIP_OVERSIZED_BLOCK:       return "oversized_block";
        case PS_SKIP_BAD_BLOCK_LENGTH:      return "bad_block_length";
        case PS_SKIP_UNKNOWN_BLOCK:         return "unknown_block";
        case PS_SKIP_UNKNOWN_INTERFACE:     return "unknown_interface";
        case PS_SKIP_UNSUPPORTED_LINKTYPE:  return "unsupported_linktype";
        case PS_SKIP_TRUNCATED_ETH:         return "truncated_eth";
        case PS_SKIP_UNSUPPORTED_ETHERTYPE: return "unsupported_ethertype";
        case PS_SKIP_TRUNCATED_VLAN:        return "truncated_vlan";
        case PS_SKIP_TRUNCATED_IPV4:        return "truncated_ipv4";
        case PS_SKIP_BAD_IPV4_HEADER:       return "bad_ipv4_header";
        case PS_SKIP_IPV4_FRAGMENT:         return "ipv4_fragment";
        case PS_SKIP_TRUNCATED_IPV6:        return "truncated_ipv6";
        case PS_SKIP_BAD_IPV6_HEADER:       return "bad_ipv6_header";
        case PS_SKIP_IPV6_FRAGMENT:         return "ipv6_fragment";
        case PS_SKIP_IPV6_EXT_LIMIT:        return "ipv6_ext_limit";
        case PS_SKIP_UNSUPPORTED_L4:        return "unsupported_l4";
        case PS_SKIP_TRUNCATED_TCP:         return "truncated_tcp";
        case PS_SKIP_BAD_TCP_HEADER:        return "bad_tcp_header";
        case PS_SKIP_TRUNCATED_UDP:         return "truncated_udp";
        case PS_SKIP_BAD_UDP_LENGTH:        return "bad_udp_length";
        case PS_SKIP_QUIC:                  return "quic";
        case PS_SKIP_ENCRYPTED_DNS:         return "encrypted_dns";
        case PS_SKIP_DNS_OVER_TCP:          return "dns_over_tcp";
        case PS_SKIP_MALFORMED_DNS:         return "malformed_dns";
        case PS_SKIP_COUNT:
        default:                            return "unknown_skip";
    }
}
