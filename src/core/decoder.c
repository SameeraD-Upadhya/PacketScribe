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
