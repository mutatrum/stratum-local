#include "stratum-local/prefix_slicer.h"
#include <algorithm>
#include <functional>

namespace stratum_local {

PrefixSlicer::PrefixSlicer(
    std::vector<uint8_t> base_session_extranonce,
    uint8_t base_extranonce2_len,
    uint8_t min_child_budget,
    uint8_t slot_bytes,
    std::chrono::seconds bucket_interval)
    : m_base_session_extranonce(std::move(base_session_extranonce)),
      m_base_extranonce2_len(base_extranonce2_len),
      m_min_child_budget(min_child_budget),
      m_slot_bytes(slot_bytes),
      m_bucket_interval(bucket_interval.count() > 0 ? bucket_interval : std::chrono::seconds{0}) {}

void PrefixSlicer::set_base(
    std::vector<uint8_t> base_session_extranonce,
    uint8_t base_extranonce2_len,
    uint8_t min_child_budget,
    uint8_t slot_bytes) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_base_session_extranonce = std::move(base_session_extranonce);
    m_base_extranonce2_len = base_extranonce2_len;
    m_min_child_budget = min_child_budget;
    m_slot_bytes = slot_bytes;
    m_bitmap.clear();
    for (auto& bucket : m_quarantine_buckets) {
        bucket.clear();
    }
    m_quarantine_head = 0;
    m_quarantine_epoch = {};
    m_active_count = 0;
}

void PrefixSlicer::update_budget(uint8_t base_extranonce2_len, uint8_t min_child_budget) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_base_extranonce2_len = base_extranonce2_len;
    m_min_child_budget = min_child_budget;
}

void PrefixSlicer::set_quarantine_bucket_interval(std::chrono::seconds interval) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_bucket_interval = interval.count() > 0 ? interval : std::chrono::seconds{0};
}

std::chrono::seconds PrefixSlicer::quarantine_bucket_interval() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_bucket_interval;
}

void PrefixSlicer::trim_bitmap_locked() {
    while (m_bitmap.size() > 1 && m_bitmap.back() == 0ULL) {
        m_bitmap.pop_back();
    }
}

void PrefixSlicer::advance_quarantine_locked(std::chrono::steady_clock::time_point now) {
    if (m_bucket_interval.count() <= 0) {
        return;
    }
    if (m_quarantine_epoch == std::chrono::steady_clock::time_point{}) {
        m_quarantine_epoch = now;
        return;
    }
    if (now <= m_quarantine_epoch) {
        return;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_quarantine_epoch);
    const auto steps = elapsed.count() / m_bucket_interval.count();
    if (steps <= 0) {
        return;
    }
    m_quarantine_epoch += std::chrono::seconds(steps * m_bucket_interval.count());

    const size_t to_retire = static_cast<size_t>(std::min<int64_t>(steps, kQuarantineBuckets));
    bool reclaimed = false;
    for (size_t i = 0; i < to_retire; ++i) {
        m_quarantine_head = (m_quarantine_head + 1) % kQuarantineBuckets;
        auto& bucket = m_quarantine_buckets[m_quarantine_head];
        for (uint32_t slot : bucket) {
            const size_t word_idx = slot / 64;
            const int bit_idx = slot % 64;
            if (word_idx < m_bitmap.size()) {
                m_bitmap[word_idx] &= ~(1ULL << bit_idx);
            }
            reclaimed = true;
        }
        bucket.clear();
    }
    if (reclaimed) {
        trim_bitmap_locked();
    }
}

uint8_t PrefixSlicer::slot_encoded_length(uint32_t slot) {
    if (slot < 128) return 1;
    if (slot < 16512) return 2;
    if (slot < 2113664) return 3;
    return 4;
}

uint8_t PrefixSlicer::prefix_length(uint8_t lead_byte) {
    if ((lead_byte & 0x80) == 0x00) return 1;
    if ((lead_byte & 0xC0) == 0x80) return 2;
    if ((lead_byte & 0xE0) == 0xC0) return 3;
    if ((lead_byte & 0xF0) == 0xE0) return 4;
    return 0; // reserved
}

std::vector<uint8_t> PrefixSlicer::encode_slot(uint32_t slot) {
    std::vector<uint8_t> out;
    if (slot < 128) {
        out.push_back(static_cast<uint8_t>(slot & 0x7F));
    } else if (slot < 16512) {
        uint32_t s = slot - 128;
        out.push_back(static_cast<uint8_t>(0x80 | ((s >> 8) & 0x3F)));
        out.push_back(static_cast<uint8_t>(s & 0xFF));
    } else if (slot < 2113664) {
        uint32_t s = slot - 16512;
        out.push_back(static_cast<uint8_t>(0xC0 | ((s >> 16) & 0x1F)));
        out.push_back(static_cast<uint8_t>((s >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(s & 0xFF));
    } else {
        uint32_t s = slot - 2113664;
        out.push_back(static_cast<uint8_t>(0xE0 | ((s >> 24) & 0x0F)));
        out.push_back(static_cast<uint8_t>((s >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((s >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(s & 0xFF));
    }
    return out;
}

std::optional<uint32_t> PrefixSlicer::decode_slot(std::span<const uint8_t> bytes) {
    if (bytes.empty()) return std::nullopt;
    uint8_t lead = bytes[0];
    if ((lead & 0x80) == 0x00) {
        return static_cast<uint32_t>(lead);
    } else if ((lead & 0xC0) == 0x80) {
        if (bytes.size() < 2) return std::nullopt;
        uint32_t s = (static_cast<uint32_t>(lead & 0x3F) << 8) | bytes[1];
        return 128 + s;
    } else if ((lead & 0xE0) == 0xC0) {
        if (bytes.size() < 3) return std::nullopt;
        uint32_t s = (static_cast<uint32_t>(lead & 0x1F) << 16) |
                     (static_cast<uint32_t>(bytes[1]) << 8) |
                     bytes[2];
        return 16512 + s;
    } else if ((lead & 0xF0) == 0xE0) {
        if (bytes.size() < 4) return std::nullopt;
        uint32_t s = (static_cast<uint32_t>(lead & 0x0F) << 24) |
                     (static_cast<uint32_t>(bytes[1]) << 16) |
                     (static_cast<uint32_t>(bytes[2]) << 8) |
                     bytes[3];
        return 2113664 + s;
    }
    return std::nullopt;
}

std::optional<SubAllocation> PrefixSlicer::allocate(
    std::optional<uint8_t> min_child_budget_override,
    std::chrono::steady_clock::time_point now) {
    std::lock_guard<std::mutex> lock(m_mutex);

    advance_quarantine_locked(now);

    uint8_t min_budget = min_child_budget_override.value_or(m_min_child_budget);

    // Find the first free slot using variable-length 64-bit bitmask
    uint32_t slot = UINT32_MAX;
    for (size_t i = 0; i < m_bitmap.size(); ++i) {
        if (m_bitmap[i] != ~0ULL) {
            int bit = __builtin_ctzll(~m_bitmap[i]);
            slot = static_cast<uint32_t>(i * 64 + static_cast<size_t>(bit));
            break;
        }
    }
    if (slot == UINT32_MAX) {
        slot = static_cast<uint32_t>(m_bitmap.size() * 64);
    }

    uint8_t slot_bytes = (m_slot_bytes > 0) ? m_slot_bytes : slot_encoded_length(slot);

    // Variable-length Tier 3 ceiling: 270,549,120 distinct prefix-free slots.
    if (m_slot_bytes == 0 && slot >= 270549120U) {
        return std::nullopt;
    }

    // Fixed slot size overflow protection
    if (m_slot_bytes > 0 && m_slot_bytes < 4) {
        uint64_t max_fixed_slots = 1ULL << (8 * m_slot_bytes);
        if (slot >= max_fixed_slots) {
            return std::nullopt;
        }
    }

    // Budget check: ensure remaining extranonce2 length satisfies min_budget
    if (m_base_extranonce2_len < slot_bytes + min_budget) {
        return std::nullopt;
    }

    // Mark slot as allocated in bitmask
    size_t word_idx = slot / 64;
    int bit_idx = slot % 64;
    if (word_idx >= m_bitmap.size()) {
        m_bitmap.resize(word_idx + 1, 0ULL);
    }
    m_bitmap[word_idx] |= (1ULL << bit_idx);
    m_active_count++;

    // Construct session_extranonce
    std::vector<uint8_t> child_session_en = m_base_session_extranonce;
    if (m_slot_bytes == 0) {
        auto enc = encode_slot(slot);
        child_session_en.insert(child_session_en.end(), enc.begin(), enc.end());
    } else if (slot_bytes == 1) {
        child_session_en.push_back(static_cast<uint8_t>(slot & 0xff));
    } else {
        for (int b = static_cast<int>(slot_bytes) - 1; b >= 0; --b) {
            child_session_en.push_back(static_cast<uint8_t>((slot >> (8 * b)) & 0xff));
        }
    }

    uint8_t child_budget = m_base_extranonce2_len - slot_bytes;

    return SubAllocation{
        .session_extranonce = std::move(child_session_en),
        .extranonce2_len = child_budget,
        .slot_id = slot
    };
}

void PrefixSlicer::release(
    const SubAllocation& alloc,
    std::chrono::steady_clock::time_point now,
    bool quarantine) {
    std::lock_guard<std::mutex> lock(m_mutex);
    advance_quarantine_locked(now);

    uint32_t slot = alloc.slot_id;
    size_t word_idx = slot / 64;
    int bit_idx = slot % 64;
    if (word_idx < m_bitmap.size() && (m_bitmap[word_idx] & (1ULL << bit_idx)) != 0ULL) {
        if (m_active_count > 0) {
            m_active_count--;
        }
        if (!quarantine || m_bucket_interval.count() <= 0) {
            m_bitmap[word_idx] &= ~(1ULL << bit_idx);
            trim_bitmap_locked();
        } else {
            // Keep bit set in m_bitmap until this bucket rotates out (2..3 intervals = 120..180s).
            m_quarantine_buckets[m_quarantine_head].push_back(slot);
        }
    }
}

std::vector<uint8_t> PrefixSlicer::base_session_extranonce() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_base_session_extranonce;
}

uint8_t PrefixSlicer::base_extranonce2_len() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_base_extranonce2_len;
}

size_t PrefixSlicer::active_count() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_active_count;
}

size_t PrefixSlicer::quarantined_count() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t count = 0;
    for (const auto& bucket : m_quarantine_buckets) {
        count += bucket.size();
    }
    return count;
}

size_t PrefixSlicer::max_slots() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_base_extranonce2_len <= m_min_child_budget) return 0;
    uint8_t avail = m_base_extranonce2_len - m_min_child_budget;
    if (m_slot_bytes > 0) {
        if (avail < m_slot_bytes) return 0;
        if (m_slot_bytes == 1) return 256;
        if (m_slot_bytes == 2) return 65536;
        if (m_slot_bytes == 3) return 16777216;
        return 4294967296ULL;
    }
    if (avail >= 4) return 270549120;
    if (avail == 3) return 2113664;
    if (avail == 2) return 16512;
    if (avail == 1) return 128;
    return 0;
}

} // namespace stratum_local
