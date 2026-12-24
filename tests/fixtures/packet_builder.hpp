#ifndef PACKETSCRIBE_TEST_PACKET_BUILDER_HPP
#define PACKETSCRIBE_TEST_PACKET_BUILDER_HPP

#include <array>
#include <cstdint>
#include <vector>

namespace ps_fixture {

using MacAddr = std::array<uint8_t, 6>;
using Ipv4Addr = std::array<uint8_t, 4>;
using Ipv6Addr = std::array<uint8_t, 16>;

inline constexpr uint16_t kEtherIpv4 = 0x0800u;
inline constexpr uint16_t kEtherIpv6 = 0x86DDu;
inline constexpr uint16_t kEtherVlan = 0x8100u;
inline constexpr uint16_t kEtherQinQ = 0x88A8u;

inline constexpr uint8_t kProtoTcp = 6u;
inline constexpr uint8_t kProtoUdp = 17u;
inline constexpr uint8_t kProtoIpv6Frag = 44u;
inline constexpr uint8_t kProtoIpv6HopByHop = 0u;
inline constexpr uint8_t kProtoIpv6Route = 43u;
inline constexpr uint8_t kProtoIpv6DstOpts = 60u;
inline constexpr uint8_t kProtoNoNext = 59u;

inline constexpr uint8_t kTcpFin = 0x01u;
inline constexpr uint8_t kTcpSyn = 0x02u;
inline constexpr uint8_t kTcpRst = 0x04u;
inline constexpr uint8_t kTcpPsh = 0x08u;
inline constexpr uint8_t kTcpAck = 0x10u;

inline void put_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

inline void put_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

inline std::vector<uint8_t> build_eth(const MacAddr& src, const MacAddr& dst,
                                      uint16_t ethertype,
                                      const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> frame;
    frame.reserve(14u + payload.size());
    frame.insert(frame.end(), dst.begin(), dst.end());
    frame.insert(frame.end(), src.begin(), src.end());
    put_be16(frame, ethertype);
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

inline std::vector<uint8_t> build_vlan_eth(const MacAddr& src, const MacAddr& dst,
                                           uint16_t vlan_id, uint16_t inner_ethertype,
                                           const std::vector<uint8_t>& payload,
                                           uint16_t tpid = kEtherVlan) {
    std::vector<uint8_t> frame;
    frame.reserve(18u + payload.size());
    frame.insert(frame.end(), dst.begin(), dst.end());
    frame.insert(frame.end(), src.begin(), src.end());
    put_be16(frame, tpid);
    put_be16(frame, static_cast<uint16_t>(vlan_id & 0x0FFFu));
    put_be16(frame, inner_ethertype);
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

inline std::vector<uint8_t> build_ipv4(const Ipv4Addr& src, const Ipv4Addr& dst,
                                       uint8_t proto, const std::vector<uint8_t>& payload,
                                       bool zero_total_len = false,
                                       uint16_t frag_field = 0x4000u) {
    std::vector<uint8_t> pkt;
    pkt.reserve(20u + payload.size());
    pkt.push_back(0x45u);  // version 4, IHL 5 (20 bytes)
    pkt.push_back(0x00u);  // TOS
    const uint16_t total_len =
        zero_total_len ? 0u : static_cast<uint16_t>(20u + payload.size());
    put_be16(pkt, total_len);
    put_be16(pkt, 0x1234u);     // identification
    put_be16(pkt, frag_field);  // flags + frag offset
    pkt.push_back(64u);         // TTL
    pkt.push_back(proto);
    put_be16(pkt, 0u);          // checksum (not validated)
    pkt.insert(pkt.end(), src.begin(), src.end());
    pkt.insert(pkt.end(), dst.begin(), dst.end());
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

inline std::vector<uint8_t> build_ipv6(const Ipv6Addr& src, const Ipv6Addr& dst,
                                       uint8_t next_header,
                                       const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> pkt;
    pkt.reserve(40u + payload.size());
    put_be32(pkt, 0x60000000u);  // version 6
    put_be16(pkt, static_cast<uint16_t>(payload.size()));
    pkt.push_back(next_header);
    pkt.push_back(64u);  // hop limit
    pkt.insert(pkt.end(), src.begin(), src.end());
    pkt.insert(pkt.end(), dst.begin(), dst.end());
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

inline std::vector<uint8_t> build_ipv6_ext_generic(uint8_t next_header,
                                                   uint8_t hdr_ext_len = 0) {
    const std::size_t total = static_cast<std::size_t>(hdr_ext_len + 1u) * 8u;
    std::vector<uint8_t> ext(total, 0u);
    ext[0] = next_header;
    ext[1] = hdr_ext_len;
    return ext;
}

inline std::vector<uint8_t> build_ipv6_frag_ext(uint8_t next_header,
                                                uint16_t offset_and_flags) {
    std::vector<uint8_t> ext(8u, 0u);
    ext[0] = next_header;
    ext[1] = 0u;
    ext[2] = static_cast<uint8_t>((offset_and_flags >> 8) & 0xFFu);
    ext[3] = static_cast<uint8_t>(offset_and_flags & 0xFFu);
    return ext;
}

inline std::vector<uint8_t> build_tcp(uint16_t src_port, uint16_t dst_port,
                                      uint32_t seq, uint32_t ack, uint8_t flags,
                                      const std::vector<uint8_t>& payload = {},
                                      const std::vector<uint8_t>& options = {},
                                      uint16_t window = 64240u) {
    std::vector<uint8_t> opts = options;
    while ((opts.size() % 4u) != 0u) {
        opts.push_back(0u);
    }
    const uint8_t data_offset_words = static_cast<uint8_t>(5u + (opts.size() / 4u));
    std::vector<uint8_t> seg;
    seg.reserve(20u + opts.size() + payload.size());
    put_be16(seg, src_port);
    put_be16(seg, dst_port);
    put_be32(seg, seq);
    put_be32(seg, ack);
    seg.push_back(static_cast<uint8_t>(data_offset_words << 4));
    seg.push_back(flags);
    put_be16(seg, window);
    put_be16(seg, 0u);  // checksum
    put_be16(seg, 0u);  // urgent pointer
    seg.insert(seg.end(), opts.begin(), opts.end());
    seg.insert(seg.end(), payload.begin(), payload.end());
    return seg;
}

inline std::vector<uint8_t> build_udp(uint16_t src_port, uint16_t dst_port,
                                      const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> dgram;
    dgram.reserve(8u + payload.size());
    put_be16(dgram, src_port);
    put_be16(dgram, dst_port);
    put_be16(dgram, static_cast<uint16_t>(8u + payload.size()));
    put_be16(dgram, 0u);  // checksum
    dgram.insert(dgram.end(), payload.begin(), payload.end());
    return dgram;
}

}  // namespace ps_fixture

#endif /* PACKETSCRIBE_TEST_PACKET_BUILDER_HPP */
