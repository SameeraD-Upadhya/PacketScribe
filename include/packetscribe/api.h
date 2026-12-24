#ifndef PACKETSCRIBE_API_H
#define PACKETSCRIBE_API_H

#include "packetscribe/decoder.h"
#include "packetscribe/status.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ps_stream_stats {
    uint64_t total_packets;
    uint64_t decoded_tcp;
    uint64_t decoded_udp_dns;
    uint64_t skipped_total;
    uint64_t skip_counts[PS_SKIP_COUNT];
} ps_stream_stats;

typedef void (*ps_packet_callback)(const ps_decoded_packet* pkt, void* user_ctx);
typedef void (*ps_skip_callback)(ps_skip_reason reason, int64_t timestamp_ns, void* user_ctx);

/* Stream a PCAPng file, invoking callbacks for each decoded packet or skip reason. */
ps_status ps_stream_pcapng_file(const char* path,
                                size_t max_block_size,
                                ps_packet_callback on_packet,
                                ps_skip_callback on_skip,
                                void* user_ctx,
                                ps_stream_stats* out_stats);

#ifdef __cplusplus
}
#endif

#endif /* PACKETSCRIBE_API_H */
