#ifndef PACKETSCRIBE_TEST_PCAPNG_WRITER_HPP
#define PACKETSCRIBE_TEST_PCAPNG_WRITER_HPP

#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace ps_fixture {

class PcapngWriter {
public:
    explicit PcapngWriter(bool big_endian = false) : big_endian_(big_endian) {}

    void set_big_endian(bool be) { big_endian_ = be; }

    void write_shb(uint16_t major = 1, uint16_t minor = 0) {
        std::vector<uint8_t> body;
        append_u32(body, 0x1A2B3C4Du);  // byte-order magic
        append_u16(body, major);
        append_u16(body, minor);
        append_u64(body, UINT64_MAX);  // section length unspecified
        append_block(0x0A0D0D0Au, body);
    }

    void write_idb(uint16_t link_type = 1, uint32_t snap_len = 65535,
                   bool has_tsresol = false, uint8_t tsresol = 6,
                   bool has_tsoffset = false, int64_t tsoffset = 0) {
        std::vector<uint8_t> body;
        append_u16(body, link_type);
        append_u16(body, 0);
        append_u32(body, snap_len);

        if (has_tsresol || has_tsoffset) {
            if (has_tsresol) {
                append_u16(body, 9);  // if_tsresol
                append_u16(body, 1);
                body.push_back(tsresol);
                body.push_back(0);
                body.push_back(0);
                body.push_back(0);
            }
            if (has_tsoffset) {
                append_u16(body, 14);  // if_tsoffset
                append_u16(body, 8);
                append_u64(body, static_cast<uint64_t>(tsoffset));
            }
            append_u16(body, 0);  // opt_endofopt
            append_u16(body, 0);
        }

        append_block(0x00000001u, body);
    }

    void write_epb(uint32_t interface_id, uint64_t timestamp_raw,
                   const std::vector<uint8_t>& packet, uint32_t orig_len = 0) {
        std::vector<uint8_t> body;
        append_u32(body, interface_id);
        append_u32(body, static_cast<uint32_t>(timestamp_raw >> 32));
        append_u32(body, static_cast<uint32_t>(timestamp_raw & 0xFFFFFFFFu));
        append_u32(body, static_cast<uint32_t>(packet.size()));
        append_u32(body, orig_len == 0 ? static_cast<uint32_t>(packet.size()) : orig_len);
        body.insert(body.end(), packet.begin(), packet.end());
        while ((body.size() % 4u) != 0u) {
            body.push_back(0);
        }
        append_block(0x00000006u, body);
    }

    void write_raw_block(uint32_t block_type, const std::vector<uint8_t>& body) {
        std::vector<uint8_t> padded = body;
        while ((padded.size() % 4u) != 0u) {
            padded.push_back(0);
        }
        append_block(block_type, padded);
    }

    void append_raw_bytes(const std::vector<uint8_t>& bytes) {
        buf_.insert(buf_.end(), bytes.begin(), bytes.end());
    }

    const std::vector<uint8_t>& data() const { return buf_; }

    void save(const std::string& path) const {
        std::ofstream out(path, std::ios::binary);
        if (!out) {
            throw std::runtime_error("failed to open fixture file for writing: " + path);
        }
        out.write(reinterpret_cast<const char*>(buf_.data()),
                  static_cast<std::streamsize>(buf_.size()));
        if (!out) {
            throw std::runtime_error("failed to write fixture file: " + path);
        }
    }

private:
    void append_u16(std::vector<uint8_t>& out, uint16_t v) const {
        if (big_endian_) {
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
        } else {
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        }
    }

    void append_u32(std::vector<uint8_t>& out, uint32_t v) const {
        if (big_endian_) {
            out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
        } else {
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
        }
    }

    void append_u64(std::vector<uint8_t>& out, uint64_t v) const {
        if (big_endian_) {
            append_u32(out, static_cast<uint32_t>(v >> 32));
            append_u32(out, static_cast<uint32_t>(v & 0xFFFFFFFFu));
        } else {
            append_u32(out, static_cast<uint32_t>(v & 0xFFFFFFFFu));
            append_u32(out, static_cast<uint32_t>(v >> 32));
        }
    }

    void append_block(uint32_t type, const std::vector<uint8_t>& body) {
        const uint32_t total = static_cast<uint32_t>(12u + body.size());
        append_u32(buf_, type);
        append_u32(buf_, total);
        buf_.insert(buf_.end(), body.begin(), body.end());
        append_u32(buf_, total);
    }

    bool big_endian_;
    std::vector<uint8_t> buf_;
};

}  // namespace ps_fixture

#endif /* PACKETSCRIBE_TEST_PCAPNG_WRITER_HPP */
