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
    if (is_shb && (total_len < 12u || (total_len % 4u) != 0u || total_len > reader->max_block_size)) {
        be = !be;
        total_len = decode_u32(hdr + 4u, be);
    }

    if (total_len < 12u || (total_len % 4u) != 0u) {
        reader->skip_counts[PS_SKIP_BAD_BLOCK_LENGTH]++;
        return PS_ERR_BAD_BLOCK_LEN;
    }

    if (total_len > reader->max_block_size) {
        reader->skip_counts[PS_SKIP_OVERSIZED_BLOCK]++;
        return PS_ERR_OVERSIZED_BLOCK;
    }

    if (is_shb && total_len < 28u) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    if (!is_shb && !reader->has_section) {
        return PS_ERR_NO_SECTION;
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

ps_status ps_pcapng_parse_shb(ps_pcapng_reader* reader, const ps_pcapng_block* block) {
    if (!reader || !block || block->body_len < 16u) {
        return PS_ERR_TRUNCATED;
    }
    const uint8_t* b = block->body;
    uint32_t magic_le = decode_u32(b, 0);
    uint32_t magic_be = decode_u32(b, 1);
    int be = 0;
    if (magic_le == PS_PCAPNG_BYTE_ORDER_MAGIC) {
        be = 0;
    } else if (magic_be == PS_PCAPNG_BYTE_ORDER_MAGIC) {
        be = 1;
    } else {
        return PS_ERR_BAD_MAGIC;
    }

    ps_byte_reader r;
    ps_reader_init(&r, b, block->body_len);
    uint32_t magic = 0u;
    uint16_t major = 0u;
    uint16_t minor = 0u;
    uint64_t section_len = 0u;
    if (!ps_read_u32_endian(&r, be, &magic) ||
        !ps_read_u16_endian(&r, be, &major) ||
        !ps_read_u16_endian(&r, be, &minor) ||
        !ps_read_u64_endian(&r, be, &section_len)) {
        return PS_ERR_TRUNCATED;
    }

    reader->big_endian = be;
    reader->has_section = 1;
    reader->section_count++;
    reader->interface_count = 0u;
    return PS_OK;
}

ps_status ps_pcapng_parse_idb(ps_pcapng_reader* reader, const ps_pcapng_block* block) {
    if (!reader || !block) {
        return PS_ERR_INVALID_ARG;
    }
    if (!reader->has_section) {
        return PS_ERR_NO_SECTION;
    }
    if (block->body_len < 8u) {
        return PS_ERR_TRUNCATED;
    }
    if (reader->interface_count >= PS_PCAPNG_MAX_INTERFACES) {
        return PS_ERR_UNSUPPORTED;
    }

    ps_byte_reader r;
    ps_reader_init(&r, block->body, block->body_len);
    int be = reader->big_endian;

    uint16_t link_type = 0u;
    uint16_t reserved = 0u;
    uint32_t snap_len = 0u;
    if (!ps_read_u16_endian(&r, be, &link_type) ||
        !ps_read_u16_endian(&r, be, &reserved) ||
        !ps_read_u32_endian(&r, be, &snap_len)) {
        return PS_ERR_TRUNCATED;
    }

    ps_pcapng_interface iface;
    memset(&iface, 0, sizeof(iface));
    iface.link_type = link_type;
    iface.snap_len = snap_len;
    iface.ts_resol_raw = 6u;       /* default: microseconds (10^-6) */
    iface.ts_resol_is_binary = 0;
    iface.ts_resol_exp = 6u;
    iface.ts_offset_sec = 0;

    while (ps_reader_remaining(&r) >= 4u) {
        uint16_t opt_code = 0u;
        uint16_t opt_len = 0u;
        if (!ps_read_u16_endian(&r, be, &opt_code) ||
            !ps_read_u16_endian(&r, be, &opt_len)) {
            return PS_ERR_MALFORMED_OPTION;
        }
        if (opt_code == 0u) {  /* opt_endofopt */
            break;
        }
        size_t padded_len = ((size_t)opt_len + 3u) & ~(size_t)3u;
        if (ps_reader_remaining(&r) < padded_len) {
            return PS_ERR_MALFORMED_OPTION;
        }
        const uint8_t* val = NULL;
        if (!ps_read_slice(&r, padded_len, &val)) {
            return PS_ERR_MALFORMED_OPTION;
        }
        if (opt_code == 9u && opt_len >= 1u) {  /* if_tsresol */
            uint8_t raw = val[0];
            iface.ts_resol_raw = raw;
            iface.ts_resol_is_binary = (raw & 0x80u) != 0u ? 1 : 0;
            iface.ts_resol_exp = (uint8_t)(raw & 0x7Fu);
        } else if (opt_code == 14u && opt_len == 8u) {  /* if_tsoffset */
            ps_byte_reader vr;
            uint64_t off_u = 0u;
            ps_reader_init(&vr, val, 8u);
            if (ps_read_u64_endian(&vr, be, &off_u)) {
                iface.ts_offset_sec = (int64_t)off_u;
            }
        }
    }

    reader->interfaces[reader->interface_count++] = iface;
    return PS_OK;
}

static int64_t pow10_u64(uint8_t exp) {
    int64_t v = 1;
    for (uint8_t i = 0u; i < exp && i < 18u; ++i) {
        v *= 10;
    }
    return v;
}

static int64_t timestamp_to_ns(uint64_t raw_ts, const ps_pcapng_interface* iface) {
    int64_t ns = 0;
    if (!iface->ts_resol_is_binary) {
        uint8_t exp = iface->ts_resol_exp;
        if (exp == 9u) {
            ns = (int64_t)raw_ts;
        } else if (exp < 9u) {
            ns = (int64_t)raw_ts * pow10_u64((uint8_t)(9u - exp));
        } else {
            int64_t div = pow10_u64((uint8_t)(exp - 9u));
            ns = div > 0 ? (int64_t)(raw_ts / (uint64_t)div) : 0;
        }
    } else {
        uint8_t exp = iface->ts_resol_exp;
        if (exp >= 63u) {
            ns = 0;
        } else {
            uint64_t sec = raw_ts >> exp;
            uint64_t mask = (exp == 0u) ? 0u : ((UINT64_C(1) << exp) - 1u);
            uint64_t frac = raw_ts & mask;
            uint64_t sub_ns = 0u;
            if (exp > 0u) {
                /* Avoid 64-bit overflow via double only if exp is large */
                sub_ns = (uint64_t)(((double)frac * 1000000000.0) / (double)(UINT64_C(1) << exp));
            }
            ns = (int64_t)(sec * UINT64_C(1000000000) + sub_ns);
        }
    }
    return ns + (iface->ts_offset_sec * INT64_C(1000000000));
}

ps_status ps_pcapng_parse_epb(ps_pcapng_reader* reader, const ps_pcapng_block* block,
                              ps_pcapng_packet* out_packet) {
    if (!reader || !block || !out_packet) {
        return PS_ERR_INVALID_ARG;
    }
    if (!reader->has_section) {
        return PS_ERR_NO_SECTION;
    }
    if (block->body_len < 20u) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    ps_byte_reader r;
    ps_reader_init(&r, block->body, block->body_len);
    int be = reader->big_endian;

    uint32_t iface_id = 0u;
    uint32_t ts_high = 0u;
    uint32_t ts_low = 0u;
    uint32_t cap_len = 0u;
    uint32_t orig_len = 0u;
    if (!ps_read_u32_endian(&r, be, &iface_id) ||
        !ps_read_u32_endian(&r, be, &ts_high) ||
        !ps_read_u32_endian(&r, be, &ts_low) ||
        !ps_read_u32_endian(&r, be, &cap_len) ||
        !ps_read_u32_endian(&r, be, &orig_len)) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    if (iface_id >= reader->interface_count) {
        reader->skip_counts[PS_SKIP_UNKNOWN_INTERFACE]++;
        return PS_ERR_UNKNOWN_INTERFACE;
    }

    if (ps_reader_remaining(&r) < (size_t)cap_len) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    const uint8_t* pkt_data = NULL;
    if (!ps_read_slice(&r, (size_t)cap_len, &pkt_data)) {
        reader->skip_counts[PS_SKIP_TRUNCATED_BLOCK]++;
        return PS_ERR_TRUNCATED;
    }

    uint64_t raw_ts = ((uint64_t)ts_high << 32) | (uint64_t)ts_low;
    const ps_pcapng_interface* iface = &reader->interfaces[iface_id];

    out_packet->interface_id = iface_id;
    out_packet->link_type = iface->link_type;
    out_packet->timestamp_ns = timestamp_to_ns(raw_ts, iface);
    out_packet->captured_len = cap_len;
    out_packet->original_len = orig_len;
    out_packet->data = pkt_data;
    return PS_OK;
}

ps_status ps_pcapng_next_packet(ps_pcapng_reader* reader, ps_pcapng_packet* out_packet) {
    if (!reader || !out_packet) {
        return PS_ERR_INVALID_ARG;
    }
    for (;;) {
        ps_pcapng_block blk;
        ps_status st = ps_pcapng_read_block(reader, &blk);
        if (st == PS_EOF) {
            return PS_EOF;
        }
        if (st != PS_OK) {
            return st;
        }
        if (blk.type == PS_PCAPNG_BLOCK_SHB) {
            st = ps_pcapng_parse_shb(reader, &blk);
            if (st != PS_OK) {
                return st;
            }
        } else if (blk.type == PS_PCAPNG_BLOCK_IDB) {
            st = ps_pcapng_parse_idb(reader, &blk);
            if (st != PS_OK) {
                return st;
            }
        } else if (blk.type == PS_PCAPNG_BLOCK_EPB) {
            st = ps_pcapng_parse_epb(reader, &blk, out_packet);
            if (st == PS_OK) {
                return PS_OK;
            }
            if (st == PS_ERR_UNKNOWN_INTERFACE || st == PS_ERR_TRUNCATED) {
                continue;
            }
            return st;
        } else {
            reader->skip_counts[PS_SKIP_UNKNOWN_BLOCK]++;
        }
    }
}
