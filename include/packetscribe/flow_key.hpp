#ifndef PACKETSCRIBE_FLOW_KEY_HPP
#define PACKETSCRIBE_FLOW_KEY_HPP

#include "packetscribe/decoder.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace packetscribe {

struct Endpoint {
    uint8_t ip_version = 0;
    std::array<uint8_t, 16> ip{};
    uint16_t port = 0;

    bool operator==(const Endpoint& other) const {
        return ip_version == other.ip_version && port == other.port && ip == other.ip;
    }

    bool operator<(const Endpoint& other) const {
        if (ip_version != other.ip_version) return ip_version < other.ip_version;
        if (ip != other.ip) return ip < other.ip;
        return port < other.port;
    }

    std::string format_ip() const {
        char buf[64];
        ps_format_ip(ip_version, ip.data(), buf, sizeof(buf));
        return std::string(buf);
    }

    std::string format() const {
        const std::string addr = format_ip();
        if (ip_version == 6u) {
            return "[" + addr + "]:" + std::to_string(port);
        }
        return addr + ":" + std::to_string(port);
    }
};

struct FlowKey {
    uint32_t interface_id = 0;
    uint16_t vlan_id = 0;
    uint8_t proto = 0;
    Endpoint ep_a{};
    Endpoint ep_b{};

    bool operator==(const FlowKey& other) const {
        return interface_id == other.interface_id &&
               vlan_id == other.vlan_id &&
               proto == other.proto &&
               ep_a == other.ep_a &&
               ep_b == other.ep_b;
    }

    static FlowKey make(const ps_decoded_packet& pkt, bool& out_is_a_to_b) {
        Endpoint src;
        src.ip_version = pkt.ip_version;
        std::memcpy(src.ip.data(), pkt.src_ip, 16u);
        src.port = pkt.src_port;

        Endpoint dst;
        dst.ip_version = pkt.ip_version;
        std::memcpy(dst.ip.data(), pkt.dst_ip, 16u);
        dst.port = pkt.dst_port;

        FlowKey key;
        key.interface_id = pkt.interface_id;
        key.vlan_id = pkt.vlan_id;
        key.proto = pkt.l4_proto;

        if (dst < src) {
            key.ep_a = dst;
            key.ep_b = src;
            out_is_a_to_b = false;
        } else {
            key.ep_a = src;
            key.ep_b = dst;
            out_is_a_to_b = true;
        }
        return key;
    }
};

struct FlowKeyHash {
    static void hash_combine(std::size_t& seed, uint64_t val) {
        seed ^= static_cast<std::size_t>(val) + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
    }

    std::size_t operator()(const FlowKey& k) const {
        std::size_t h = 0;
        hash_combine(h, k.interface_id);
        hash_combine(h, k.vlan_id);
        hash_combine(h, k.proto);
        hash_combine(h, k.ep_a.ip_version);
        hash_combine(h, k.ep_a.port);
        hash_combine(h, k.ep_b.ip_version);
        hash_combine(h, k.ep_b.port);
        for (std::size_t i = 0; i < 16; i += 8) {
            uint64_t a = 0;
            uint64_t b = 0;
            std::memcpy(&a, k.ep_a.ip.data() + i, 8u);
            std::memcpy(&b, k.ep_b.ip.data() + i, 8u);
            hash_combine(h, a);
            hash_combine(h, b);
        }
        return h;
    }
};

}  // namespace packetscribe

#endif /* PACKETSCRIBE_FLOW_KEY_HPP */
