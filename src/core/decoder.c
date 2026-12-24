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
