#ifndef PACKETSCRIBE_DECODER_H
#define PACKETSCRIBE_DECODER_H

#include "packetscribe/status.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PS_LINKTYPE_ETHERNET 1u

#define PS_ETH_HEADER_LEN 14u
#define PS_VLAN_HEADER_LEN 4u
#define PS_ETHERTYPE_IPV4 0x0800u
#define PS_ETHERTYPE_IPV6 0x86DDu
#define PS_ETHERTYPE_VLAN 0x8100u
#define PS_ETHERTYPE_QINQ 0x88A8u

#define PS_IP_PROTO_TCP 6u
#define PS_IP_PROTO_UDP 17u
#define PS_IPV6_EXT_HOPBYHOP 0u
#define PS_IPV6_EXT_ROUTING 43u
#define PS_IPV6_EXT_FRAGMENT 44u
#define PS_IPV6_EXT_NONEXT 59u
#define PS_IPV6_EXT_DSTOPS 60u

#define PS_TCP_FLAG_FIN 0x01u
#define PS_TCP_FLAG_SYN 0x02u
#define PS_TCP_FLAG_RST 0x04u
#define PS_TCP_FLAG_PSH 0x08u
#define PS_TCP_FLAG_ACK 0x10u
#define PS_TCP_FLAG_URG 0x20u

#define PS_PORT_DNS 53u
#define PS_PORT_DOT 853u
#define PS_PORT_QUIC 443u

#define PS_MAX_VLAN_TAGS 4u
#define PS_MAX_IPV6_EXT_HEADERS 16u

typedef struct ps_decoded_packet {
    int64_t timestamp_ns;
    uint32_t interface_id;
    uint32_t captured_len;
    uint32_t original_len;

    uint16_t vlan_id;
    uint8_t vlan_count;
    uint8_t ip_version;   /* 4 or 6 */
    uint8_t l4_proto;     /* 6 (TCP) or 17 (UDP) */

    uint8_t src_ip[16];
    uint8_t dst_ip[16];

    uint16_t src_port;
    uint16_t dst_port;

    /* TCP fields */
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t tcp_flags;
    uint16_t tcp_window;
    int has_tcp_mss;
    uint16_t tcp_mss;
    int has_tcp_wscale;
    uint8_t tcp_wscale;
    int has_tcp_sack_perm;
    int has_tcp_ts;
    uint32_t tcp_tsval;
    uint32_t tcp_tsecr;

    /* L4 payload slice (points into original packet buffer) */
    const uint8_t* payload;
    size_t payload_len;

    /* Flags */
    int is_dns_udp;
} ps_decoded_packet;

ps_skip_reason ps_decode_ethernet(const uint8_t* data, size_t len,
                                  uint16_t* out_ethertype,
                                  const uint8_t** out_payload,
                                  size_t* out_payload_len);

ps_skip_reason ps_decode_vlan(uint16_t initial_ethertype,
                              const uint8_t* data, size_t len,
                              uint16_t* out_ethertype,
                              uint16_t* out_vlan_id,
                              uint8_t* out_vlan_count,
                              const uint8_t** out_payload,
                              size_t* out_payload_len);

ps_skip_reason ps_decode_ipv4(const uint8_t* data, size_t len,
                              ps_decoded_packet* out,
                              const uint8_t** out_l4,
                              size_t* out_l4_len);

ps_skip_reason ps_decode_ipv6(const uint8_t* data, size_t len,
                              ps_decoded_packet* out,
                              const uint8_t** out_l4,
                              size_t* out_l4_len);

ps_skip_reason ps_decode_tcp(const uint8_t* data, size_t len,
                             ps_decoded_packet* out);

ps_skip_reason ps_decode_udp(const uint8_t* data, size_t len,
                             ps_decoded_packet* out);

ps_skip_reason ps_decode_packet(uint16_t link_type, const uint8_t* data, size_t len,
                                ps_decoded_packet* out);

void ps_format_ip(uint8_t ip_version, const uint8_t addr[16], char* out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* PACKETSCRIBE_DECODER_H */
