#include "packetscribe/pcapng_reader.h"
#include "packetscribe/byte_reader.h"

#include <stdlib.h>
#include <string.h>

static uint32_t decode_u32(const uint8_t* p, int big_endian) {
    if (big_endian) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static ps_status ensure_buf(ps_pcapng_reader* reader, size_t needed) {
    if (needed > reader->max_block_size) {
        return PS_ERR_OVERSIZED_BLOCK;
    }
    if (needed <= reader->buf_cap) {
        return PS_OK;
    }
    size_t new_cap = reader->buf_cap == 0u ? 65536u : reader->buf_cap;
    while (new_cap < needed) {
        if (new_cap > reader->max_block_size / 2u) {
            new_cap = reader->max_block_size;
            break;
        }
        new_cap *= 2u;
    }
    uint8_t* next = (uint8_t*)realloc(reader->buf, new_cap);
    if (!next) {
        return PS_ERR_OUT_OF_MEMORY;
    }
    reader->buf = next;
    reader->buf_cap = new_cap;
    return PS_OK;
}

ps_status ps_pcapng_open_fp(ps_pcapng_reader* reader, FILE* fp, size_t max_block_size) {
    if (!reader || !fp) {
        return PS_ERR_INVALID_ARG;
    }
    memset(reader, 0, sizeof(*reader));
    reader->fp = fp;
    reader->max_block_size = max_block_size > 0u ? max_block_size : PS_PCAPNG_DEFAULT_MAX_BLOCK_SIZE;
    return PS_OK;
}

ps_status ps_pcapng_open(ps_pcapng_reader* reader, const char* path, size_t max_block_size) {
    if (!reader || !path) {
        return PS_ERR_INVALID_ARG;
    }
    FILE* fp = fopen(path, "rb");
    if (!fp) {
        return PS_ERR_IO;
    }
    ps_status st = ps_pcapng_open_fp(reader, fp, max_block_size);
    if (st != PS_OK) {
        fclose(fp);
    }
    return st;
}

void ps_pcapng_close(ps_pcapng_reader* reader) {
    if (!reader) {
        return;
    }
    if (reader->fp) {
        fclose(reader->fp);
        reader->fp = NULL;
    }
    free(reader->buf);
    reader->buf = NULL;
    reader->buf_cap = 0u;
}

ps_status ps_pcapng_read_block(ps_pcapng_reader* reader, ps_pcapng_block* out_block) {
    if (!reader || !reader->fp || !out_block) {
        return PS_ERR_INVALID_ARG;
    }
    uint8_t hdr[8];
    size_t got = fread(hdr, 1u, 8u, reader->fp);
    if (got == 0u) {
        return feof(reader->fp) ? PS_EOF : PS_ERR_IO;
    }
    if (got < 8u) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    int be = reader->big_endian;
    uint32_t raw_type = decode_u32(hdr, be);
    uint32_t total_len = decode_u32(hdr + 4u, be);

    /* Detect SHB even when endianness differs from the current section */
    int is_shb = (raw_type == PS_PCAPNG_BLOCK_SHB);
    if (is_shb) {
        /* Peek magic lazily after reading header + body */
    }

    if (total_len < 12u || (total_len % 4u) != 0u) {
        /* If this might be a new SHB with opposite byte order, try swapping */
        if (is_shb) {
            be = !be;
            total_len = decode_u32(hdr + 4u, be);
        }
        if (total_len < 12u || (total_len % 4u) != 0u) {
            reader->skip_counts[PS_SKIP_BAD_BLOCK_LENGTH]++;
            return PS_ERR_BAD_BLOCK_LEN;
        }
    }

    if (total_len > reader->max_block_size) {
        reader->skip_counts[PS_SKIP_OVERSIZED_BLOCK]++;
        return PS_ERR_OVERSIZED_BLOCK;
    }

    ps_status st = ensure_buf(reader, total_len);
    if (st != PS_OK) {
        return st;
    }

    memcpy(reader->buf, hdr, 8u);
    size_t rem = (size_t)total_len - 8u;
    size_t body_got = fread(reader->buf + 8u, 1u, rem, reader->fp);
    if (body_got < rem) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    uint32_t trailing = decode_u32(reader->buf + (size_t)total_len - 4u, be);
    if (trailing != total_len) {
        reader->skip_counts[PS_SKIP_BAD_BLOCK_LENGTH]++;
        return PS_ERR_BAD_BLOCK_LEN;
    }

    out_block->type = raw_type;
    out_block->total_len = total_len;
    out_block->body = reader->buf + 8u;
    out_block->body_len = (size_t)total_len - 12u;
    return PS_OK;
}
