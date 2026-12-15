#include "test_helpers.h"
#include "stratum-local/sv1/coinbase_splitter.h"
#include "stratum-local/common.h"
#include "stratum-local/vardiff.h"
#include <cassert>
#include <iostream>
#include <cmath>

using namespace stratum_local;

static void test_split_and_assemble_mode_a() {
    MiningJobData job;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xFFFFFFFE;
    job.coinbase_lock_time = 840000;
    job.script_sig_head = encode_bip34_height(840001);
    job.script_sig_head.push_back(0x42); // pool marker
    job.script_sig_tail = {0xAA, 0xBB};

    // Construct 2 dummy template outputs
    // Output 0: 50 BTC P2PKH
    job.template_vouts.insert(job.template_vouts.end(), {
        0x00, 0xF2, 0x05, 0x2A, 0x01, 0x00, 0x00, 0x00, // 5,000,000,000 sats (8B LE)
        0x19, // script len = 25
        0x76, 0xa9, 0x14, // OP_DUP OP_HASH160 OP_PUSH20
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x88, 0xac // OP_EQUALVERIFY OP_CHECKSIG
    });
    // Output 1: OP_RETURN SegWit commitment (38 bytes)
    job.template_vouts.insert(job.template_vouts.end(), {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 0 sats
        0x26, // script len = 38
        0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed // OP_RETURN OP_PUSH36 0xaa21a9ed...
    });
    job.template_vouts.insert(job.template_vouts.end(), 32, 0x77);
    job.template_vout_count = 2;

    Sv1CoinbaseSplit split;
    bool ok = CoinbaseSplitter::split_job_to_coinb(job, 2, 2, split);
    assert(ok);
    assert(!split.coinb1.empty());
    assert(!split.coinb2.empty());

    // 2-byte extranonce1 + 2-byte extranonce2 = 4-byte extranonce
    const uint8_t extranonce1[2] = {0x12, 0x34};
    const uint8_t en2[2] = {0x56, 0x78};
    uint8_t full_en[4] = {0x12, 0x34, 0x56, 0x78};

    // Assembled via SV1 split
    auto sv1_cb = CoinbaseSplitter::assemble_coinbase_from_coinb(
        split.coinb1, extranonce1, en2, split.coinb2);

    // Assembled via standard Stratum Local consensus assembler
    auto local_cb = assemble_legacy_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        full_en,
        job.template_graffiti,
        {}, // empty graffiti
        {}, 0, // no miner vouts
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time);

    assert(sv1_cb.size() == local_cb.size());
    assert(sv1_cb == local_cb);

    // Verify txid calculation
    auto txid1 = CoinbaseSplitter::compute_cb_txid(split.coinb1, extranonce1, en2, split.coinb2);
    auto txid2 = sha256d(local_cb);
    assert(txid1 == txid2);
}

static void test_parse_mode_b() {
    // Simulate an upstream SV1 pool with coinb1 and coinb2
    MiningJobData original;
    original.coinbase_version = 2;
    original.coinbase_sequence = 0xFFFFFFFE;
    original.coinbase_lock_time = 750000;
    original.script_sig_head = {0x03, 0x70, 0x71, 0x0b}; // BIP 34 height
    original.script_sig_tail = {0x99, 0x88};
    original.template_vouts = {
        0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, // 100,000,000 sats
        0x01, 0x51 // OP_1
    };
    original.template_vout_count = 1;

    // Upstream pool has 4-byte extranonce1 and 4-byte extranonce2
    const uint8_t pool_extranonce1[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t miner_en2[4] = {0x11, 0x22, 0x33, 0x44};

    Sv1CoinbaseSplit split;
    assert(CoinbaseSplitter::split_job_to_coinb(original, 4, 4, split));

    // Parse pool's template into Stratum Local MiningJobData
    MiningJobData parsed_job;
    bool ok = CoinbaseSplitter::parse_coinb_to_job(split.coinb1, split.coinb2, pool_extranonce1, 4, parsed_job);
    assert(ok);
    assert(parsed_job.coinbase_version == 2);
    assert(parsed_job.coinbase_sequence == 0xFFFFFFFE);
    assert(parsed_job.coinbase_lock_time == 750000);
    assert(parsed_job.height == 749936); // 0x0b7170 from BIP 34 push 03 70 71 0b
    assert(parsed_job.template_vout_count == 1);
    assert(parsed_job.template_vouts == original.template_vouts);
    assert(parsed_job.total_sats == 100000000ULL);
    assert(parsed_job.script_sig_tail == original.script_sig_tail);

    // Verify script_sig_head = original bip34 + pool_extranonce1
    std::vector<uint8_t> expected_head = original.script_sig_head;
    expected_head.insert(expected_head.end(), pool_extranonce1, pool_extranonce1 + 4);
    assert(parsed_job.script_sig_head == expected_head);

    // Now assemble from Stratum Local with extranonce1 + miner_en2
    auto local_cb = assemble_legacy_coinbase(
        parsed_job.coinbase_version,
        parsed_job.script_sig_head,
        parsed_job.script_sig_tail,
        miner_en2,
        parsed_job.template_graffiti,
        {},
        {}, 0,
        parsed_job.template_vouts,
        parsed_job.template_vout_count,
        parsed_job.coinbase_sequence,
        parsed_job.coinbase_lock_time);

    // Assemble via pool's SV1 concatenation
    auto pool_cb = CoinbaseSplitter::assemble_coinbase_from_coinb(
        split.coinb1, pool_extranonce1, miner_en2, split.coinb2);

    assert(local_cb == pool_cb);
}

static void test_diff_target_conversions() {
    // 1. Difficulty 1.0 target (0x00000000ffff0000... -> LE: bytes 26, 27 are 0xff)
    auto t1 = target_from_difficulty(1.0);
    assert(t1[26] == 0xFF && t1[27] == 0xFF);
    for (size_t i = 0; i < 26; ++i) assert(t1[i] == 0x00);
    for (size_t i = 28; i < 32; ++i) assert(t1[i] == 0x00);

    double d1 = difficulty_from_target(t1);
    assert(std::abs(d1 - 1.0) < 1e-4);

    // 2. Difficulty 16.0
    auto t16 = target_from_difficulty(16.0);
    double d16 = difficulty_from_target(t16);
    assert(std::abs(d16 - 16.0) < 1e-4);

    // 3. Difficulty 1000.0
    auto t1000 = target_from_difficulty(1000.0);
    double d1000 = difficulty_from_target(t1000);
    assert(std::abs(d1000 - 1000.0) < 1e-2);
}

static void test_prevhash_endian_swap() {
    std::array<uint8_t, 32> wire{};
    for (size_t i = 0; i < 32; ++i) wire[i] = static_cast<uint8_t>(i);

    std::array<uint8_t, 32> sv1{};
    wire_prevhash_to_sv1(wire, sv1);

    // Check first 4-byte chunk is reversed
    assert(sv1[0] == wire[3]);
    assert(sv1[1] == wire[2]);
    assert(sv1[2] == wire[1]);
    assert(sv1[3] == wire[0]);

    // Invert back to wire
    std::array<uint8_t, 32> wire_back{};
    sv1_prevhash_to_wire(sv1, wire_back);
    assert(wire == wire_back);
}

static void test_split_and_assemble_with_miner_graffiti() {
    MiningJobData job;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xFFFFFFFE;
    job.coinbase_lock_time = 840000;
    job.script_sig_head = encode_bip34_height(840001);
    job.script_sig_head.push_back(0x42);
    job.template_graffiti = {'/', 'P', 'o', 'o', 'l', '/'};
    job.script_sig_tail = {0xAA, 0xBB};
    job.template_vouts = {
        0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x51
    };
    job.template_vout_count = 1;

    std::vector<uint8_t> miner_graffiti = {'/', 'B', 'i', 't', 'a', 'x', 'e', '/'};

    Sv1CoinbaseSplit split;
    bool ok = CoinbaseSplitter::split_job_to_coinb(job, 2, 2, split, {}, 0, miner_graffiti);
    assert(ok);

    const uint8_t extranonce1[2] = {0x12, 0x34};
    const uint8_t en2[2] = {0x56, 0x78};
    uint8_t full_en[4] = {0x12, 0x34, 0x56, 0x78};

    auto sv1_cb = CoinbaseSplitter::assemble_coinbase_from_coinb(
        split.coinb1, extranonce1, en2, split.coinb2);

    auto local_cb = assemble_legacy_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        full_en,
        job.template_graffiti,
        miner_graffiti,
        {}, 0,
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time);

    assert(sv1_cb.size() == local_cb.size());
    assert(sv1_cb == local_cb);

    auto txid1 = CoinbaseSplitter::compute_cb_txid(split.coinb1, extranonce1, en2, split.coinb2);
    auto txid2 = sha256d(local_cb);
    assert(txid1 == txid2);
}

static void test_parse_mode_b_scriptsig_bounds() {
    MiningJobData original;
    original.coinbase_version = 2;
    original.coinbase_sequence = 0xFFFFFFFE;
    original.coinbase_lock_time = 750000;
    original.script_sig_head = {0x03, 0x70, 0x71, 0x0b};
    original.script_sig_tail = {0x99, 0x88};
    original.template_vouts = {
        0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x51
    };
    original.template_vout_count = 1;

    const uint8_t pool_en1[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    Sv1CoinbaseSplit split;
    assert(CoinbaseSplitter::split_job_to_coinb(original, 4, 4, split));

    // scriptSigLen byte is at offset 41 (4B ver + 1B vin_cnt + 36B prevout)
    assert(split.coinb1.size() > 41);
    MiningJobData out;

    // 1. scriptSigLen < 2 rejected
    {
        auto bad_c1 = split.coinb1;
        bad_c1[41] = 1;
        assert(!CoinbaseSplitter::parse_coinb_to_job(bad_c1, split.coinb2, pool_en1, 4, out));
    }
    // 2. scriptSigLen > 100 rejected
    {
        auto bad_c1 = split.coinb1;
        bad_c1[41] = 101;
        assert(!CoinbaseSplitter::parse_coinb_to_job(bad_c1, split.coinb2, pool_en1, 4, out));
    }
    // 3. scriptSigLen < head_consumed (4B head + 4B en1 + 4B en2 = 12) rejected
    {
        auto bad_c1 = split.coinb1;
        bad_c1[41] = 10;
        assert(!CoinbaseSplitter::parse_coinb_to_job(bad_c1, split.coinb2, pool_en1, 4, out));
    }
}

static void test_bip34_height_decoding() {
    // Round-trip encode_bip34_height -> decode_bip34_height across byte boundaries
    const uint32_t heights[] = {
        0, 1, 16, 17, 127, 128, 32767, 32768, 500000, 840000,
        0x007fffffU, 0x00800000U, 0x7fffffffU, 0x80000000U, 0xffffffffU
    };
    for (uint32_t h : heights) {
        auto encoded = encode_bip34_height(h);
        encoded.push_back(0x2f); // trailing pool graffiti byte '/'
        auto decoded = decode_bip34_height(encoded);
        assert(decoded.has_value());
        assert(*decoded == h);
    }

    // Minimal script opcodes OP_0 and OP_1..OP_16, plus non-minimal 1-byte pushes
    {
        const uint8_t op0[] = {0x00, 0x42};
        assert(decode_bip34_height(op0) == std::optional<uint32_t>(0));
        for (uint32_t h = 1; h <= 16; ++h) {
            const uint8_t op[] = {static_cast<uint8_t>(0x50 + h), 0x42};
            assert(decode_bip34_height(op) == std::optional<uint32_t>(h));
        }
        const uint8_t nonmin0[] = {0x01, 0x00};
        const uint8_t nonmin1[] = {0x01, 0x01};
        const uint8_t nonmin16[] = {0x01, 0x10};
        assert(decode_bip34_height(nonmin0) == std::optional<uint32_t>(0));
        assert(decode_bip34_height(nonmin1) == std::optional<uint32_t>(1));
        assert(decode_bip34_height(nonmin16) == std::optional<uint32_t>(16));
    }

    // Invalid / non-BIP34 prefixes return nullopt
    assert(!decode_bip34_height({}).has_value());
    {
        const uint8_t truncated[] = {0x03, 0x70, 0x71};
        assert(!decode_bip34_height(truncated).has_value());
    }
    {
        const uint8_t neg1[] = {0x01, 0x81};
        const uint8_t neg3[] = {0x03, 0x00, 0x00, 0x80};
        assert(!decode_bip34_height(neg1).has_value());
        assert(!decode_bip34_height(neg3).has_value());
    }
    {
        const uint8_t overflow5[] = {0x05, 0x00, 0x00, 0x00, 0x00, 0x01};
        const uint8_t pushdata1[] = {0x4c, 0x01, 0x01};
        const uint8_t len6[] = {0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00};
        assert(!decode_bip34_height(overflow5).has_value());
        assert(!decode_bip34_height(pushdata1).has_value());
        assert(!decode_bip34_height(len6).has_value());
    }

    // Empty coinb1 script prefix must not decode extranonce1 bytes as BIP 34 height
    {
        MiningJobData original;
        original.coinbase_version = 2;
        original.coinbase_sequence = 0xFFFFFFFE;
        original.coinbase_lock_time = 0;
        original.script_sig_head.clear();
        original.template_vouts = {
            0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x51
        };
        original.template_vout_count = 1;

        const uint8_t pool_en1[4] = {0x01, 0x42, 0x00, 0x00};
        Sv1CoinbaseSplit split;
        assert(CoinbaseSplitter::split_job_to_coinb(original, 4, 4, split));

        MiningJobData parsed;
        parsed.height = 999999; // ensure stale value is cleared
        assert(CoinbaseSplitter::parse_coinb_to_job(split.coinb1, split.coinb2, pool_en1, 4, parsed));
        assert(parsed.height == 0);
    }
}

static void test_split_job_bounds_and_zero_vouts() {
    MiningJobData job;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xFFFFFFFE;
    job.coinbase_lock_time = 0;
    job.script_sig_head = encode_bip34_height(840001);
    job.template_vout_count = 0;
    job.template_vouts.clear();

    // 0 total outputs must be rejected
    {
        Sv1CoinbaseSplit split;
        assert(!CoinbaseSplitter::split_job_to_coinb(job, 2, 2, split));
        assert(split.coinb1.empty() && split.coinb2.empty());
    }

    // 0 template outputs + 1 miner output must succeed
    {
        std::vector<uint8_t> miner_vout = {
            0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x51
        };
        Sv1CoinbaseSplit split;
        assert(CoinbaseSplitter::split_job_to_coinb(job, 2, 2, split, miner_vout, 1));
        assert(!split.coinb1.empty() && !split.coinb2.empty());
    }

    // scriptSig length < 2 must be rejected
    {
        MiningJobData tiny = job;
        tiny.script_sig_head.clear();
        tiny.template_vouts = {0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x51};
        tiny.template_vout_count = 1;
        Sv1CoinbaseSplit split;
        assert(!CoinbaseSplitter::split_job_to_coinb(tiny, 1, 0, split));
    }

    // scriptSig length > MAX_SCRIPTSIG_LEN must be rejected
    {
        MiningJobData huge = job;
        huge.script_sig_head.assign(MAX_SCRIPTSIG_LEN, 0x42);
        huge.template_vouts = {0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x51};
        huge.template_vout_count = 1;
        Sv1CoinbaseSplit split;
        assert(!CoinbaseSplitter::split_job_to_coinb(huge, 1, 0, split));
    }
}

int main() {
    std::cout << "Running CoinbaseSplitter and SV1 translation tests..." << std::endl;
    test_split_and_assemble_mode_a();
    test_split_and_assemble_with_miner_graffiti();
    test_split_job_bounds_and_zero_vouts();
    test_parse_mode_b();
    test_parse_mode_b_scriptsig_bounds();
    test_bip34_height_decoding();
    test_diff_target_conversions();
    test_prevhash_endian_swap();
    std::cout << "All CoinbaseSplitter tests passed successfully!" << std::endl;
    return 0;
}
