#ifndef PACKETSCRIBE_PCAPNG_READER_H
#define PACKETSCRIBE_PCAPNG_READER_H

#include "packetscribe/status.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PS_PCAPNG_BLOCK_SHB 0x0A0D0D0Au
#define PS_PCAPNG_BLOCK_IDB 0x00000001u
#define PS_PCAPNG_BLOCK_EPB 0x00000006u
#define PS_PCAPNG_BYTE_ORDER_MAGIC 0x1A2B3C4Du
#define PS_PCAPNG_DEFAULT_MAX_BLOCK_SIZE (16u * 1024u * 1024u)
#define PS_PCAPNG_MAX_INTERFACES 256u

typedef struct ps_pcapng_interface {
    uint16_t link_type;
    uint32_t snap_len;
    uint8_t ts_resol_raw;
    int ts_resol_is_binary;
    uint8_t ts_resol_exp;
    int64_t ts_offset_sec;
} ps_pcapng_interface;

typedef struct ps_pcapng_block {
    uint32_t type;
    uint32_t total_len;
    const uint8_t* body;
    size_t body_len;
} ps_pcapng_block;

typedef struct ps_pcapng_packet {
    uint32_t interface_id;
    uint16_t link_type;
    int64_t timestamp_ns;
    uint32_t captured_len;
    uint32_t original_len;
    const uint8_t* data;
} ps_pcapng_packet;

typedef struct ps_pcapng_reader {
    FILE* fp;
    uint8_t* buf;
    size_t buf_cap;
    size_t max_block_size;
    int big_endian;
    int has_section;
    uint32_t section_count;
    ps_pcapng_interface interfaces[PS_PCAPNG_MAX_INTERFACES];
    size_t interface_count;
    uint64_t skip_counts[PS_SKIP_COUNT];
} ps_pcapng_reader;

ps_status ps_pcapng_open(ps_pcapng_reader* reader, const char* path, size_t max_block_size);
ps_status ps_pcapng_open_fp(ps_pcapng_reader* reader, FILE* fp, size_t max_block_size);
void ps_pcapng_close(ps_pcapng_reader* reader);

ps_status ps_pcapng_read_block(ps_pcapng_reader* reader, ps_pcapng_block* out_block);
ps_status ps_pcapng_parse_shb(ps_pcapng_reader* reader, const ps_pcapng_block* block);
ps_status ps_pcapng_parse_idb(ps_pcapng_reader* reader, const ps_pcapng_block* block);
ps_status ps_pcapng_parse_epb(ps_pcapng_reader* reader, const ps_pcapng_block* block,
                              ps_pcapng_packet* out_packet);
ps_status ps_pcapng_next_packet(ps_pcapng_reader* reader, ps_pcapng_packet* out_packet);

#ifdef __cplusplus
}
#endif

#endif /* PACKETSCRIBE_PCAPNG_READER_H */
