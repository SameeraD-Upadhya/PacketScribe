#ifndef PACKETSCRIBE_BYTE_READER_H
#define PACKETSCRIBE_BYTE_READER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ps_byte_reader {
    const uint8_t* data;
    size_t size;
    size_t pos;
} ps_byte_reader;

void ps_reader_init(ps_byte_reader* r, const uint8_t* data, size_t size);
size_t ps_reader_remaining(const ps_byte_reader* r);
int ps_reader_skip(ps_byte_reader* r, size_t n);

int ps_read_u8(ps_byte_reader* r, uint8_t* out);
int ps_read_u16_be(ps_byte_reader* r, uint16_t* out);
int ps_read_u32_be(ps_byte_reader* r, uint32_t* out);
int ps_read_u16_le(ps_byte_reader* r, uint16_t* out);
int ps_read_u32_le(ps_byte_reader* r, uint32_t* out);
int ps_read_u64_le(ps_byte_reader* r, uint64_t* out);
int ps_read_u16_endian(ps_byte_reader* r, int big_endian, uint16_t* out);
int ps_read_u32_endian(ps_byte_reader* r, int big_endian, uint32_t* out);
int ps_read_u64_endian(ps_byte_reader* r, int big_endian, uint64_t* out);
int ps_read_bytes(ps_byte_reader* r, uint8_t* out, size_t n);
int ps_read_slice(ps_byte_reader* r, size_t n, const uint8_t** out_ptr);

/* Direct offset helpers (do not advance reader) */
int ps_peek_u16_endian(const uint8_t* data, size_t size, size_t offset, int big_endian, uint16_t* out);
int ps_peek_u32_endian(const uint8_t* data, size_t size, size_t offset, int big_endian, uint32_t* out);

#ifdef __cplusplus
}
#endif

#endif /* PACKETSCRIBE_BYTE_READER_H */
