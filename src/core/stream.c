#include "packetscribe/api.h"
#include "packetscribe/pcapng_reader.h"

#include <string.h>

ps_status ps_stream_pcapng_file(const char* path,
                                size_t max_block_size,
                                ps_packet_callback on_packet,
                                ps_skip_callback on_skip,
                                void* user_ctx,
                                ps_stream_stats* out_stats) {
    if (!path) {
        return PS_ERR_INVALID_ARG;
    }

    ps_pcapng_reader reader;
    ps_status st = ps_pcapng_open(&reader, path, max_block_size);
    if (st != PS_OK) {
        return st;
    }

    ps_stream_stats stats;
    memset(&stats, 0, sizeof(stats));

    for (;;) {
        ps_pcapng_packet raw;
        st = ps_pcapng_next_packet(&reader, &raw);
        if (st == PS_EOF) {
            st = PS_OK;
            break;
        }
        if (st != PS_OK) {
            /* Fatal reader error (truncated/bad/oversized block or IO error) */
            break;
        }

        stats.total_packets++;

        ps_decoded_packet pkt;
        ps_skip_reason reason = ps_decode_packet(raw.link_type, raw.data,
                                                 (size_t)raw.captured_len, &pkt);
        if (reason != PS_SKIP_NONE) {
            stats.skipped_total++;
            stats.skip_counts[reason]++;
            if (on_skip) {
                on_skip(reason, raw.timestamp_ns, user_ctx);
            }
            continue;
        }

        pkt.timestamp_ns = raw.timestamp_ns;
        pkt.interface_id = raw.interface_id;
        pkt.captured_len = raw.captured_len;
        pkt.original_len = raw.original_len;

        if (pkt.l4_proto == PS_IP_PROTO_TCP) {
            if (pkt.src_port == PS_PORT_DNS || pkt.dst_port == PS_PORT_DNS) {
                stats.skip_counts[PS_SKIP_DNS_OVER_TCP]++;
            } else if (pkt.src_port == PS_PORT_DOT || pkt.dst_port == PS_PORT_DOT) {
                stats.skip_counts[PS_SKIP_ENCRYPTED_DNS]++;
            }
            stats.decoded_tcp++;
        } else if (pkt.is_dns_udp) {
            stats.decoded_udp_dns++;
        }

        if (on_packet) {
            on_packet(&pkt, user_ctx);
        }
    }

    /* Fold reader-level skip counts (unknown blocks, unknown interfaces, etc.) */
    for (int i = 0; i < PS_SKIP_COUNT; ++i) {
        stats.skip_counts[i] += reader.skip_counts[i];
    }

    if (out_stats) {
        *out_stats = stats;
    }

    ps_pcapng_close(&reader);
    return st;
}
