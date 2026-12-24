#ifndef PACKETSCRIBE_TCP_SEQ_HPP
#define PACKETSCRIBE_TCP_SEQ_HPP

#include <cstdint>

namespace packetscribe {

inline int32_t seq_diff(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b);
}

inline bool seq_lt(uint32_t a, uint32_t b) {
    return seq_diff(a, b) < 0;
}

inline bool seq_le(uint32_t a, uint32_t b) {
    return seq_diff(a, b) <= 0;
}

inline bool seq_gt(uint32_t a, uint32_t b) {
    return seq_diff(a, b) > 0;
}

inline bool seq_ge(uint32_t a, uint32_t b) {
    return seq_diff(a, b) >= 0;
}

}  // namespace packetscribe

#endif /* PACKETSCRIBE_TCP_SEQ_HPP */
