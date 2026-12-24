#ifndef PACKETSCRIBE_SEQ_INTERVAL_SET_HPP
#define PACKETSCRIBE_SEQ_INTERVAL_SET_HPP

#include "packetscribe/tcp_seq.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace packetscribe {

/*
 * Merged half-open sequence interval set [start, end) with 32-bit wraparound.
 * Memory cap: at most `max_intervals_` disjoint intervals are retained per
 * direction. If exceeded, the oldest adjacent pair is merged to preserve
 * bounded O(max_intervals_) memory.
 */
class SeqIntervalSet {
public:
    struct Interval {
        uint32_t start;
        uint32_t end;
    };

    explicit SeqIntervalSet(std::size_t max_intervals = 256u)
        : max_intervals_(max_intervals > 0u ? max_intervals : 1u) {}

    bool empty() const { return intervals_.empty(); }
    std::size_t size() const { return intervals_.size(); }
    uint32_t max_seq_seen() const { return max_seq_; }
    bool has_max_seq() const { return has_max_; }

    bool overlaps(uint32_t start, uint32_t end) const {
        if (seq_ge(start, end)) {
            return false;
        }
        for (const auto& iv : intervals_) {
            if (seq_lt(start, iv.end) && seq_gt(end, iv.start)) {
                return true;
            }
        }
        return false;
    }

    bool contains_all(uint32_t start, uint32_t end) const {
        if (seq_ge(start, end)) {
            return true;
        }
        for (const auto& iv : intervals_) {
            if (seq_le(iv.start, start) && seq_ge(iv.end, end)) {
                return true;
            }
        }
        return false;
    }

    void insert(uint32_t start, uint32_t end) {
        if (seq_ge(start, end)) {
            return;
        }
        if (!has_max_ || seq_gt(end, max_seq_)) {
            max_seq_ = end;
            has_max_ = true;
        }

        // Insert while keeping sorted and merging overlapping/adjacent intervals.
        std::size_t pos = 0u;
        while (pos < intervals_.size() && seq_lt(intervals_[pos].end, start)) {
            ++pos;
        }

        uint32_t merged_start = start;
        uint32_t merged_end = end;
        std::size_t erase_end = pos;
        while (erase_end < intervals_.size() && seq_le(intervals_[erase_end].start, merged_end)) {
            if (seq_lt(intervals_[erase_end].start, merged_start)) {
                merged_start = intervals_[erase_end].start;
            }
            if (seq_gt(intervals_[erase_end].end, merged_end)) {
                merged_end = intervals_[erase_end].end;
            }
            ++erase_end;
        }

        if (erase_end == pos) {
            intervals_.insert(intervals_.begin() + static_cast<std::ptrdiff_t>(pos),
                              Interval{merged_start, merged_end});
        } else {
            intervals_[pos] = Interval{merged_start, merged_end};
            if (erase_end > pos + 1u) {
                intervals_.erase(
                    intervals_.begin() + static_cast<std::ptrdiff_t>(pos + 1u),
                    intervals_.begin() + static_cast<std::ptrdiff_t>(erase_end));
            }
        }

        // Enforce memory cap by coalescing the two oldest intervals.
        while (intervals_.size() > max_intervals_ && intervals_.size() >= 2u) {
            intervals_[0].end = intervals_[1].end;
            intervals_.erase(intervals_.begin() + 1);
        }
    }

private:
    std::size_t max_intervals_;
    std::vector<Interval> intervals_;
    uint32_t max_seq_ = 0u;
    bool has_max_ = false;
};

}  // namespace packetscribe

#endif /* PACKETSCRIBE_SEQ_INTERVAL_SET_HPP */
