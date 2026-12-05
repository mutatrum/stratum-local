#include "stratum-local/prefix_slicer.h"
#include <cassert>
#include <iostream>

using namespace stratum_local;

static void test_high_bit_slot_encode_decode() {
    // Tier 0: 0..127 (1 byte)
    auto e0 = PrefixSlicer::encode_slot(0);
    assert(e0.size() == 1);
    assert(e0[0] == 0x00);
    assert(PrefixSlicer::prefix_length(e0[0]) == 1);
    assert(PrefixSlicer::decode_slot(e0) == 0);

    auto e127 = PrefixSlicer::encode_slot(127);
    assert(e127.size() == 1);
    assert(e127[0] == 0x7F);
    assert(PrefixSlicer::prefix_length(e127[0]) == 1);
    assert(PrefixSlicer::decode_slot(e127) == 127);

    // Tier 1: 128..16511 (2 bytes)
    auto e128 = PrefixSlicer::encode_slot(128);
    assert(e128.size() == 2);
    assert(e128[0] == 0x80 && e128[1] == 0x00);
    assert(PrefixSlicer::prefix_length(e128[0]) == 2);
    assert(PrefixSlicer::decode_slot(e128) == 128);

    auto e16511 = PrefixSlicer::encode_slot(16511);
    assert(e16511.size() == 2);
    assert(e16511[0] == 0xBF && e16511[1] == 0xFF);
    assert(PrefixSlicer::prefix_length(e16511[0]) == 2);
    assert(PrefixSlicer::decode_slot(e16511) == 16511);

    // Tier 2: 16512..2113663 (3 bytes)
    auto e16512 = PrefixSlicer::encode_slot(16512);
    assert(e16512.size() == 3);
    assert(e16512[0] == 0xC0 && e16512[1] == 0x00 && e16512[2] == 0x00);
    assert(PrefixSlicer::prefix_length(e16512[0]) == 3);
    assert(PrefixSlicer::decode_slot(e16512) == 16512);

    auto e2113663 = PrefixSlicer::encode_slot(2113663);
    assert(e2113663.size() == 3);
    assert(e2113663[0] == 0xDF && e2113663[1] == 0xFF && e2113663[2] == 0xFF);
    assert(PrefixSlicer::prefix_length(e2113663[0]) == 3);
    assert(PrefixSlicer::decode_slot(e2113663) == 2113663);

    // Tier 3: 2113664..270549119 (4 bytes)
    auto e2113664 = PrefixSlicer::encode_slot(2113664);
    assert(e2113664.size() == 4);
    assert(e2113664[0] == 0xE0 && e2113664[1] == 0x00 && e2113664[2] == 0x00 && e2113664[3] == 0x00);
    assert(PrefixSlicer::prefix_length(e2113664[0]) == 4);
    assert(PrefixSlicer::decode_slot(e2113664) == 2113664);

    // Verify invalid lead byte
    assert(PrefixSlicer::prefix_length(0xF0) == 0);
    assert(PrefixSlicer::prefix_length(0xFF) == 0);
}

static void test_variable_high_bit_slicer() {
    // Variable High-Bit slicer (slot_bytes = 0) with 8-byte base extranonce2, min child budget 4
    PrefixSlicer slicer({}, 8, 4, 0);
    assert(slicer.max_slots() == 270549120);

    auto a0 = slicer.allocate();
    assert(a0.has_value());
    assert(a0->slot_id == 0);
    assert(a0->session_extranonce.size() == 1);
    assert(a0->session_extranonce[0] == 0x00);
    assert(a0->extranonce2_len == 7);

    auto a1 = slicer.allocate();
    assert(a1.has_value());
    assert(a1->slot_id == 1);
    assert(a1->session_extranonce.size() == 1);
    assert(a1->session_extranonce[0] == 0x01);
    assert(a1->extranonce2_len == 7);

    // Free a0 and verify 3-bucket ring holds slot 0 for at least 120s (retires after 3 x 60s)
    auto t0 = std::chrono::steady_clock::now();
    slicer.release(*a0, t0);
    assert(slicer.active_count() == 1);
    assert(slicer.quarantined_count() == 1);

    auto a_during = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(120));
    assert(a_during.has_value());
    assert(a_during->slot_id == 2); // slot 0 is still quarantined in bucket 0

    auto a_reused = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(180));
    assert(a_reused.has_value());
    assert(a_reused->slot_id == 0);
    assert(a_reused->session_extranonce[0] == 0x00);
    assert(slicer.quarantined_count() == 0);
}

static void test_byte_slicer_allocation_and_recycling() {
    PrefixSlicer slicer({}, 4, 1, 1, std::chrono::seconds{0});
    assert(slicer.base_session_extranonce().empty());
    assert(slicer.base_extranonce1().empty());
    assert(slicer.base_extranonce2_len() == 4);
    assert(slicer.active_count() == 0);

    auto a0 = slicer.allocate();
    assert(a0.has_value());
    assert(a0->slot_id == 0);
    assert(a0->session_extranonce.size() == 1);
    assert(a0->session_extranonce[0] == 0x00);
    assert(a0->extranonce2_len == 3);

    auto a1 = slicer.allocate();
    assert(a1.has_value());
    assert(a1->slot_id == 1);
    assert(a1->session_extranonce.size() == 1);
    assert(a1->session_extranonce[0] == 0x01);
    assert(a1->extranonce2_len == 3);

    // Release a0 and verify slot 0 is recycled first
    slicer.release(*a0);
    assert(slicer.active_count() == 1);

    auto a_reused = slicer.allocate();
    assert(a_reused.has_value());
    assert(a_reused->slot_id == 0);
    assert(a_reused->session_extranonce[0] == 0x00);
    assert(slicer.active_count() == 2);
}

static void test_byte_slicer_with_base_prefix() {
    std::vector<uint8_t> base = {0xAA, 0xBB};
    PrefixSlicer slicer(base, 4, 2, 1);
    assert(slicer.base_session_extranonce() == base);
    assert(slicer.base_extranonce1() == base);
    assert(slicer.base_extranonce2_len() == 4);

    auto a0 = slicer.allocate();
    assert(a0.has_value());
    assert(a0->slot_id == 0);
    std::vector<uint8_t> exp0 = {0xAA, 0xBB, 0x00};
    assert(a0->session_extranonce == exp0);
    assert(a0->extranonce2_len == 3);

    auto a1 = slicer.allocate();
    assert(a1.has_value());
    assert(a1->slot_id == 1);
    std::vector<uint8_t> exp1 = {0xAA, 0xBB, 0x01};
    assert(a1->session_extranonce == exp1);
    assert(a1->extranonce2_len == 3);
}

static void test_byte_slicer_multi_byte_slots() {
    // 8-byte base extranonce2, 4-byte slot allocation, min child budget 4
    PrefixSlicer slicer({}, 8, 4, 4);
    assert(slicer.max_slots() == 4294967296ULL);

    auto a0 = slicer.allocate();
    assert(a0.has_value());
    assert(a0->slot_id == 0);
    std::vector<uint8_t> exp0 = {0x00, 0x00, 0x00, 0x00};
    assert(a0->session_extranonce == exp0);
    assert(a0->extranonce2_len == 4);

    auto a1 = slicer.allocate();
    assert(a1.has_value());
    assert(a1->slot_id == 1);
    std::vector<uint8_t> exp1 = {0x00, 0x00, 0x00, 0x01};
    assert(a1->session_extranonce == exp1);
    assert(a1->extranonce2_len == 4);

    // 8-byte base extranonce2, 2-byte slot allocation, min child budget 4
    PrefixSlicer slicer2({}, 8, 4, 2);
    assert(slicer2.max_slots() == 65536);
}

static void test_byte_slicer_budget_exhaustion() {
    // 2-byte extranonce2, 1-byte slot, min child budget 2 -> requires 1 + 2 = 3 bytes -> fails!
    PrefixSlicer slicer({}, 2, 2, 1);
    auto a0 = slicer.allocate();
    assert(!a0.has_value());

    // min child budget 1 -> 1 + 1 = 2 bytes <= 2 -> succeeds!
    slicer.set_base({}, 2, 1, 1);
    auto a1 = slicer.allocate();
    assert(a1.has_value());
    assert(a1->extranonce2_len == 1);
}

static void test_byte_combine() {
    std::vector<uint8_t> outer = {0x01, 0x02};
    std::vector<uint8_t> inner = {0x03, 0x04};
    auto res = PrefixSlicer::combine(outer, inner);
    std::vector<uint8_t> expected = {0x01, 0x02, 0x03, 0x04};
    assert(res == expected);

    assert(PrefixSlicer::combine({}, inner) == inner);
    assert(PrefixSlicer::combine(outer, {}) == outer);
}

static void test_bitmap_multi_word_allocation_and_recycling() {
    PrefixSlicer slicer({}, 8, 4, 0, std::chrono::seconds{0});

    // Allocate 150 slots (spans word 0: 0..63, word 1: 64..127, word 2: 128..149)
    std::vector<SubAllocation> allocs;
    allocs.reserve(150);
    for (uint32_t i = 0; i < 150; ++i) {
        auto a = slicer.allocate();
        assert(a.has_value());
        assert(a->slot_id == i);
        allocs.push_back(*a);
    }
    assert(slicer.active_count() == 150);

    // Release slot 70 (in word 1) and slot 5 (in word 0)
    slicer.release(allocs[70]);
    slicer.release(allocs[5]);
    assert(slicer.active_count() == 148);

    // Allocate next: must reclaim lowest slot first (slot 5)
    auto r1 = slicer.allocate();
    assert(r1.has_value());
    assert(r1->slot_id == 5);

    // Allocate next: must reclaim slot 70
    auto r2 = slicer.allocate();
    assert(r2.has_value());
    assert(r2->slot_id == 70);

    // Allocate next: must take slot 150
    auto r3 = slicer.allocate();
    assert(r3.has_value());
    assert(r3->slot_id == 150);

    // Release r1, r2, r3
    slicer.release(*r1);
    slicer.release(*r2);
    slicer.release(*r3);

    // Release all remaining
    for (size_t i = 0; i < allocs.size(); ++i) {
        if (i != 5 && i != 70) {
            slicer.release(allocs[i]);
        }
    }
    assert(slicer.active_count() == 0);

    // After all freed, next slot must be slot 0 again
    auto fresh = slicer.allocate();
    assert(fresh.has_value());
    assert(fresh->slot_id == 0);
}

static void test_prefix_quarantine_lifecycle() {
    PrefixSlicer slicer({}, 8, 4, 0);
    assert(slicer.quarantine_bucket_interval() == std::chrono::seconds(60));

    auto t0 = std::chrono::steady_clock::now();
    auto s0 = slicer.allocate(std::nullopt, t0);
    auto s1 = slicer.allocate(std::nullopt, t0);
    assert(s0 && s0->slot_id == 0);
    assert(s1 && s1->slot_id == 1);
    assert(slicer.active_count() == 2);

    // Release s0 at the end of minute 0 (t0 + 59s); it must remain quarantined
    // for at least 120s (retires when bucket 0 rotates out at t0 + 180s).
    slicer.release(*s0, t0 + std::chrono::seconds(59));
    assert(slicer.active_count() == 1);
    assert(slicer.quarantined_count() == 1);

    // At t0 + 179s (120s after release), bucket 0 has not rotated out yet.
    auto s2 = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(179));
    assert(s2 && s2->slot_id == 2);
    assert(slicer.active_count() == 2);
    assert(slicer.quarantined_count() == 1);

    // At t0 + 180s (3 x 60s), bucket 0 retires and slot 0 is reclaimed.
    auto s_reclaimed = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(180));
    assert(s_reclaimed && s_reclaimed->slot_id == 0);
    assert(slicer.active_count() == 3);
    assert(slicer.quarantined_count() == 0);

    // set_base clears both active and quarantined slots.
    slicer.release(*s1, t0 + std::chrono::seconds(180));
    assert(slicer.quarantined_count() == 1);
    slicer.set_base({}, 8, 4, 0);
    assert(slicer.active_count() == 0);
    assert(slicer.quarantined_count() == 0);
    auto fresh = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(180));
    assert(fresh && fresh->slot_id == 0);
}

static void test_update_budget_preserves_active_and_quarantined_slots() {
    PrefixSlicer slicer({}, 8, 1, 0);
    auto t0 = std::chrono::steady_clock::now();

    // Simulate 3 downstream miners registering before upstream mining.subscribe completes
    auto s0 = slicer.allocate(std::nullopt, t0);
    auto s1 = slicer.allocate(std::nullopt, t0);
    auto s2 = slicer.allocate(std::nullopt, t0);
    assert(s0 && s0->slot_id == 0);
    assert(s1 && s1->slot_id == 1);
    assert(s2 && s2->slot_id == 2);
    slicer.release(*s1, t0);
    assert(slicer.active_count() == 2);
    assert(slicer.quarantined_count() == 1);

    // Upstream subscribe arrives with extranonce2_size=8, min_roll=4
    slicer.update_budget(8, 4);
    assert(slicer.active_count() == 2);
    assert(slicer.quarantined_count() == 1);
    assert(slicer.base_extranonce2_len() == 8);

    // Next allocation must NOT collide with active slots 0, 2 or quarantined slot 1
    auto s3 = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(1));
    assert(s3 && s3->slot_id == 3);
    assert(s3->extranonce2_len == 7); // 8 - 1 byte prefix >= min_roll(4)
}

static void test_immediate_release_bypasses_quarantine() {
    PrefixSlicer slicer({}, 8, 4, 0, std::chrono::seconds(60));
    auto t0 = std::chrono::steady_clock::now();

    auto s0 = slicer.allocate(std::nullopt, t0);
    auto s1 = slicer.allocate(std::nullopt, t0);
    assert(s0 && s0->slot_id == 0);
    assert(s1 && s1->slot_id == 1);
    assert(slicer.active_count() == 2);

    // Releasing s0 with quarantine=false frees the slot immediately.
    slicer.release(*s0, t0 + std::chrono::seconds(1), /*quarantine=*/false);
    assert(slicer.active_count() == 1);
    assert(slicer.quarantined_count() == 0);

    auto s_reused = slicer.allocate(std::nullopt, t0 + std::chrono::seconds(1));
    assert(s_reused && s_reused->slot_id == 0);
    assert(slicer.active_count() == 2);
    assert(slicer.quarantined_count() == 0);
}

int main() {
    std::cout << "[TEST] Running PrefixSlicer byte-level unit tests..." << std::endl;
    test_high_bit_slot_encode_decode();
    test_variable_high_bit_slicer();
    test_byte_slicer_allocation_and_recycling();
    test_byte_slicer_with_base_prefix();
    test_byte_slicer_multi_byte_slots();
    test_byte_slicer_budget_exhaustion();
    test_byte_combine();
    test_bitmap_multi_word_allocation_and_recycling();
    test_prefix_quarantine_lifecycle();
    test_update_budget_preserves_active_and_quarantined_slots();
    test_immediate_release_bypasses_quarantine();
    std::cout << "[PASS] All PrefixSlicer unit tests passed successfully!" << std::endl;
    return 0;
}
