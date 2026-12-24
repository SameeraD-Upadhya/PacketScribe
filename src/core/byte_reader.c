#include "packetscribe/byte_reader.h"

#include <string.h>

void ps_reader_init(ps_byte_reader* r, const uint8_t* data, size_t size) {
    if (!r) {
        return;
    }
    r->data = data;
    r->size = data ? size : 0u;
    r->pos = 0u;
}

size_t ps_reader_remaining(const ps_byte_reader* r) {
    if (!r || r->pos > r->size) {
        return 0u;
    }
    return r->size - r->pos;
}

int ps_reader_skip(ps_byte_reader* r, size_t n) {
    if (!r || n > ps_reader_remaining(r)) {
        return 0;
    }
    r->pos += n;
    return 1;
}

int ps_read_u8(ps_byte_reader* r, uint8_t* out) {
    if (!r || !out || ps_reader_remaining(r) < 1u) {
        return 0;
    }
    *out = r->data[r->pos++];
    return 1;
}

int ps_read_u16_be(ps_byte_reader* r, uint16_t* out) {
    if (!r || !out || ps_reader_remaining(r) < 2u) {
        return 0;
    }
    const uint8_t* p = r->data + r->pos;
    *out = (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    r->pos += 2u;
    return 1;
}

int ps_read_u32_be(ps_byte_reader* r, uint32_t* out) {
    if (!r || !out || ps_reader_remaining(r) < 4u) {
        return 0;
    }
    const uint8_t* p = r->data + r->pos;
    *out = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    r->pos += 4u;
    return 1;
}

int ps_read_u16_le(ps_byte_reader* r, uint16_t* out) {
    if (!r || !out || ps_reader_remaining(r) < 2u) {
        return 0;
    }
    const uint8_t* p = r->data + r->pos;
    *out = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    r->pos += 2u;
    return 1;
}

int ps_read_u32_le(ps_byte_reader* r, uint32_t* out) {
    if (!r || !out || ps_reader_remaining(r) < 4u) {
        return 0;
    }
    const uint8_t* p = r->data + r->pos;
    *out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    r->pos += 4u;
    return 1;
}

int ps_read_u64_le(ps_byte_reader* r, uint64_t* out) {
    uint32_t lo = 0u;
    uint32_t hi = 0u;
    if (!out || !ps_read_u32_le(r, &lo) || !ps_read_u32_le(r, &hi)) {
        return 0;
    }
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return 1;
}

int ps_read_u16_endian(ps_byte_reader* r, int big_endian, uint16_t* out) {
    return big_endian ? ps_read_u16_be(r, out) : ps_read_u16_le(r, out);
}

int ps_read_u32_endian(ps_byte_reader* r, int big_endian, uint32_t* out) {
    return big_endian ? ps_read_u32_be(r, out) : ps_read_u32_le(r, out);
}

int ps_read_u64_endian(ps_byte_reader* r, int big_endian, uint64_t* out) {
    uint32_t a = 0u;
    uint32_t b = 0u;
    if (!out || !ps_read_u32_endian(r, big_endian, &a) ||
        !ps_read_u32_endian(r, big_endian, &b)) {
        return 0;
    }
    *out = big_endian ? (((uint64_t)a << 32) | (uint64_t)b)
                      : ((uint64_t)a | ((uint64_t)b << 32));
    return 1;
}

int ps_read_bytes(ps_byte_reader* r, uint8_t* out, size_t n) {
    if (!r || !out || n > ps_reader_remaining(r)) {
        return 0;
    }
    if (n > 0u) {
        memcpy(out, r->data + r->pos, n);
        r->pos += n;
    }
    return 1;
}

int ps_read_slice(ps_byte_reader* r, size_t n, const uint8_t** out_ptr) {
    if (!r || !out_ptr || n > ps_reader_remaining(r)) {
        return 0;
    }
    *out_ptr = r->data + r->pos;
    r->pos += n;
    return 1;
}

int ps_peek_u16_endian(const uint8_t* data, size_t size, size_t offset, int big_endian, uint16_t* out) {
    ps_byte_reader r;
    if (!data || offset > size || (size - offset) < 2u) {
        return 0;
    }
    ps_reader_init(&r, data + offset, size - offset);
    return ps_read_u16_endian(&r, big_endian, out);
}

int ps_peek_u32_endian(const uint8_t* data, size_t size, size_t offset, int big_endian, uint32_t* out) {
    ps_byte_reader r;
    if (!data || offset > size || (size - offset) < 4u) {
        return 0;
    }
    ps_reader_init(&r, data + offset, size - offset);
    return ps_read_u32_endian(&r, big_endian, out);
}
