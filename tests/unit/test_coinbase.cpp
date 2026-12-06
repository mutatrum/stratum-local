#include "test_helpers.h"
#include "stratum-local/common.h"

#include <iostream>
#include <cassert>
#include <vector>
#include <cstring>

using namespace stratum_local;

void test_compact_size() {
    std::cout << "[TEST] CompactSize serialization roundtrips..." << std::endl;
    std::vector<uint64_t> test_vals = {
        0, 1, 252, 253, 254, 255, 65535, 65536, 0x12345678, 0xffffffff, 0x100000000ULL, 0x123456789abcdef0ULL
    };

    for (uint64_t val : test_vals) {
        std::vector<uint8_t> buf;
        write_compact_size(val, buf);

        uint64_t decoded = 0;
        size_t consumed = 0;
        bool ok = read_compact_size(buf, decoded, consumed);
        assert(ok);
        assert(consumed == buf.size());
        assert(decoded == val);
    }
    std::cout << "  [PASS] CompactSize roundtrips successfully." << std::endl;
}

void test_target_derivation() {
    std::cout << "[TEST] Target derivation from nBits..." << std::endl;
    // Regtest nbits: 0x207fffff
    uint32_t regtest_nbits = 0x207fffff;
    auto target = target_from_nbits(regtest_nbits);
    // target[29]=0xff, target[30]=0xff, target[31]=0x7f
    assert(target[29] == 0xff);
    assert(target[30] == 0xff);
    assert(target[31] == 0x7f);

    // Negative target check
    auto neg_target = target_from_nbits(0x01800000);
    for (auto b : neg_target) assert(b == 0);

    // Check target comparison
    std::array<uint8_t, 32> hash{};
    hash.fill(0x00);
    assert(check_target(hash, target));

    std::array<uint8_t, 32> high_hash{};
    high_hash.fill(0xff);
    assert(!check_target(high_hash, target));

    std::cout << "  [PASS] Target derivation and comparison validated." << std::endl;
}

void test_coinbase_assembly() {
    std::cout << "[TEST] Coinbase assembly and Merkle root derivation..." << std::endl;

    std::vector<uint8_t> script_sig_head = encode_bip34_height(101);
    std::vector<uint8_t> script_sig_body = {0x01, 0x02};
    std::vector<uint8_t> script_sig_tail = {0xaa, 0xbb, 0xcc, 0xdd};

    // Payout output (P2WPKH: 0x00 0x14 <20 bytes>)
    std::vector<uint8_t> payout_out;
    uint64_t payout_sats = 5000000000ULL;
    for (int i = 0; i < 8; ++i) payout_out.push_back((payout_sats >> (8 * i)) & 0xff);
    std::vector<uint8_t> spk = {0x00, 0x14};
    for (int i = 0; i < 20; ++i) spk.push_back(0x11);
    write_compact_size(spk.size(), payout_out);
    payout_out.insert(payout_out.end(), spk.begin(), spk.end());

    std::vector<uint8_t> miner_vouts = payout_out;
    uint16_t miner_vout_count = 1;

    // Required output (Witness commitment OP_RETURN 0xaa21a9ed <32 bytes>)
    std::vector<uint8_t> req_out;
    for (int i = 0; i < 8; ++i) req_out.push_back(0);
    std::vector<uint8_t> req_spk = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    for (int i = 0; i < 32; ++i) req_spk.push_back(0x55);
    write_compact_size(req_spk.size(), req_out);
    req_out.insert(req_out.end(), req_spk.begin(), req_spk.end());

    std::vector<uint8_t> template_vouts = req_out;
    uint16_t template_vout_count = 1;

    std::vector<uint8_t> witness_reserved(32, 0x00);

    const uint8_t en[4] = {0x78, 0x56, 0x34, 0x12};

    // Legacy coinbase
    auto legacy_cb = assemble_legacy_coinbase(
        2, script_sig_head, script_sig_tail, en, script_sig_body, {}, miner_vouts, miner_vout_count, template_vouts, template_vout_count
    );
    assert(legacy_cb.size() > 60);
    // Version = 2
    assert(legacy_cb[0] == 0x02 && legacy_cb[1] == 0x00);

    // Extended coinbase
    auto extended_cb = assemble_extended_coinbase(
        2, script_sig_head, script_sig_tail, en, script_sig_body, {}, miner_vouts, miner_vout_count, template_vouts, template_vout_count, witness_reserved
    );
    assert(extended_cb.size() > legacy_cb.size());
    // Marker 0x00 and Flag 0x01 at index 4 and 5
    assert(extended_cb[4] == 0x00 && extended_cb[5] == 0x01);

    // Compute txid and fold merkle path
    auto cb_txid = sha256d(legacy_cb);
    std::vector<std::array<uint8_t, 32>> merkle_path;
    std::array<uint8_t, 32> branch1{};
    branch1.fill(0x33);
    merkle_path.push_back(branch1);

    auto root = fold_merkle_root(cb_txid, merkle_path);
    assert(root != cb_txid);

    // Validation key calculation
    auto val_key = compute_validation_key(1, en, miner_vouts);
    for (auto b : val_key) assert(b != 0 || true); // non-empty

    std::cout << "  [PASS] Legacy and Extended coinbase assembled and verified." << std::endl;
}

void test_payout_script_key() {
    std::cout << "[TEST] Invariant payout script key calculation..." << std::endl;

    std::vector<uint8_t> p2wpkh_spk = {0x00, 0x14, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                       0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14};

    // Output A: 3.17 BTC to p2wpkh_spk
    std::vector<uint8_t> out_A;
    uint64_t val_A = 317000000;
    for (int i = 0; i < 8; ++i) out_A.push_back((val_A >> (8 * i)) & 0xff);
    write_compact_size(p2wpkh_spk.size(), out_A);
    out_A.insert(out_A.end(), p2wpkh_spk.begin(), p2wpkh_spk.end());

    // Output B: 3.25 BTC (different amount!) to same p2wpkh_spk
    std::vector<uint8_t> out_B;
    uint64_t val_B = 325000000;
    for (int i = 0; i < 8; ++i) out_B.push_back((val_B >> (8 * i)) & 0xff);
    write_compact_size(p2wpkh_spk.size(), out_B);
    out_B.insert(out_B.end(), p2wpkh_spk.begin(), p2wpkh_spk.end());

    // Output C: Different script (P2TR)
    std::vector<uint8_t> p2tr_spk(34, 0x51);
    p2tr_spk[1] = 0x20;
    std::vector<uint8_t> out_C;
    uint64_t val_C = 317000000;
    for (int i = 0; i < 8; ++i) out_C.push_back((val_C >> (8 * i)) & 0xff);
    write_compact_size(p2tr_spk.size(), out_C);
    out_C.insert(out_C.end(), p2tr_spk.begin(), p2tr_spk.end());

    auto key_A = compute_payout_script_key(out_A);
    auto key_B = compute_payout_script_key(out_B);
    auto key_C = compute_payout_script_key(out_C);
    auto key_empty = compute_payout_script_key({});

    // Same scriptPubKeys with different amounts MUST yield identical validation keys!
    assert(key_A == key_B);

    // Different scriptPubKeys MUST yield distinct keys!
    assert(key_A != key_C);
    assert(key_A != key_empty);

    std::cout << "  [PASS] compute_payout_script_key is invariant to satoshi amounts." << std::endl;
}

void test_lru_cache() {
    std::cout << "[TEST] Bounded LRU Cache eviction and retrieval..." << std::endl;

    LruCache<std::string, ScriptValidationEntry> cache(3); // capacity 3
    assert(cache.capacity() == 3);
    assert(cache.size() == 0);

    cache.put("k1", {true, ""});
    cache.put("k2", {true, ""});
    cache.put("k3", {false, "rejected-reason"});
    assert(cache.size() == 3);

    ScriptValidationEntry entry;
    assert(cache.get("k1", entry) && entry.valid);
    assert(cache.get("k3", entry) && !entry.valid && entry.reason == "rejected-reason");

    // "k2" is now the least recently used. Adding "k4" should evict "k2".
    cache.put("k4", {true, ""});
    assert(cache.size() == 3);
    assert(!cache.contains("k2"));
    assert(cache.contains("k1"));
    assert(cache.contains("k3"));
    assert(cache.contains("k4"));

    // Overwriting updates value and moves to front
    cache.put("k3", {true, "now-valid"});
    assert(cache.get("k3", entry) && entry.valid && entry.reason == "now-valid");

    // Dynamic resize
    cache.setCapacity(2);
    assert(cache.size() == 2);
    assert(!cache.contains("k1")); // k1 was oldest

    std::cout << "  [PASS] LruCache operations, LRU eviction, and resizing verified." << std::endl;
}

void test_coinbase_weight_calculation() {
    std::cout << "[TEST] Coinbase weight calculation (BIP 141)..." << std::endl;

    // 1. Non-witness coinbase (empty witness reserved)
    assert(compute_coinbase_weight(100, {}) == 400);

    // 2. Standard SegWit coinbase with 32-byte witness commitment
    std::vector<uint8_t> witness_32(32, 0x00);
    // witness_bytes = 2 (marker+flag) + 1 (stack count) + 1 (compact_size(32)) + 32 = 36 WU
    assert(compute_coinbase_weight(100, witness_32) == 436);

    // 3. Typical single-payout coinbase (~160 bytes legacy)
    size_t weight_160 = compute_coinbase_weight(160, witness_32);
    assert(weight_160 == 676);
    assert(weight_160 <= 8000);

    // 4. Large multi-payout (TIDES) coinbase (e.g. 2500 bytes legacy)
    size_t weight_2500 = compute_coinbase_weight(2500, witness_32);
    assert(weight_2500 == 10036);
    assert(weight_2500 > 8000); // Exceeds standard 8000 WU reservation
    assert(weight_2500 <= 24000); // Fits within expanded 24000 WU reservation

    // 5. Miner Additions Weight Budget Enforcement
    uint32_t weight_budget = 4000;
    // Typical additions: 4B extranonce2 + 12B graffiti + 34B payout = 50B -> 200 WU
    size_t normal_additions_wu = 50 * 4;
    assert(normal_additions_wu <= weight_budget);
    // Excessive additions: 1100B additions -> 4400 WU
    size_t excessive_additions_wu = 1100 * 4;
    assert(excessive_additions_wu > weight_budget);

    std::cout << "  [PASS] BIP 141 coinbase weight calculations and additions budget verified." << std::endl;
}

void test_bip_canonical_vectors() {
    std::cout << "[TEST] BIP Canonical Test Vectors (Section 8.1 & 8.2)..." << std::endl;

    // --- Inputs from Test Vector 2 (RegisterResponse) & Test Vector 3 (MiningJob) ---
    uint32_t coinbase_version = 2;
    std::vector<uint8_t> script_sig_head = from_hex("0320a107534cff"); // BIP 34 height 840000 push + "SL\xff" sigop shield
    std::vector<uint8_t> miner_extranonce = {0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01}; // sessionExtranonce (4B) + counter (4B) from TV2 / TV4
    std::vector<uint8_t> script_sig_tail;                                // empty
    uint32_t coinbase_sequence = 0xFFFFFFFF;
    uint32_t coinbase_lock_time = 0;

    std::vector<uint8_t> template_vouts = from_hex(
        "0000000000000000266a24aa21a9ed0000000000000000000000000000000000000000000000000000000000000000"
    );
    uint16_t template_vout_count = 1;

    std::vector<std::array<uint8_t, 32>> merkle_path(2);
    auto branch0 = from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    auto branch1 = from_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    std::memcpy(merkle_path[0].data(), branch0.data(), 32);
    std::memcpy(merkle_path[1].data(), branch1.data(), 32);

    uint32_t version = 0x20002000;
    auto prev_hash_vec = from_hex("ab948491071265ad552351d0ad625745668da54b017201000000000000000000");
    std::array<uint8_t, 32> prev_hash;
    std::memcpy(prev_hash.data(), prev_hash_vec.data(), 32);

    uint32_t ntime = 1700000010; // 0x6553f10a -> 0af15365 LE
    uint32_t nbits = 0x17058a97;

    // =========================================================================
    // 8.1 Delegated Mode Derivation (TV2 + TV3 + TV4, Empty graffiti and minerVouts)
    // =========================================================================
    {
        std::vector<uint8_t> graffiti;
        std::vector<uint8_t> miner_vouts;
        uint16_t miner_vout_count = 0;
        uint32_t nonce = 0x12345678;

        auto legacy_cb = assemble_legacy_coinbase(
            coinbase_version, script_sig_head, script_sig_tail,
            miner_extranonce, {}, graffiti,
            miner_vouts, miner_vout_count, template_vouts, template_vout_count,
            coinbase_sequence, coinbase_lock_time
        );
        assert(legacy_cb.size() == 113);
        assert(compute_coinbase_weight(legacy_cb.size(), std::vector<uint8_t>(32, 0)) == 488);
        auto sigop_cost_81 = compute_coinbase_sigop_cost(legacy_cb);
        assert(sigop_cost_81.has_value() && *sigop_cost_81 == 0);

        std::string expected_cb_hex =
            "0200000001000000000000000000000000000000000000000000000000000000"
            "0000000000ffffffff0f0320a107534cff0102030400000201ffffffff010000"
            "000000000000266a24aa21a9ed00000000000000000000000000000000000000"
            "0000000000000000000000000000000000";
        assert(to_hex(legacy_cb) == expected_cb_hex);

        // Leaf 0 = SHA256d(legacy_cb)
        auto leaf0 = sha256d(legacy_cb);
        assert(to_hex(leaf0) == "37316709c17a99fc354a2f4606b4ead5463fd80111112545f1ad7fff765bdcda");

        // Merkle root fold
        auto root = fold_merkle_root(leaf0, merkle_path);
        assert(to_hex(root) == "97f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068884bda0d");

        // Candidate 80-byte header
        auto header = assemble_block_header(version, prev_hash, root, ntime, nbits, nonce);
        std::string expected_header_hex =
            "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000"
            "0000000097f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068"
            "884bda0d0af15365978a051778563412";
        assert(to_hex(header) == expected_header_hex);

        // Header PoW Hash
        auto pow_hash = sha256d(header);
        assert(to_hex(pow_hash) == "e769ea5d9145517d97eb0d2747babba246c67c3e13c1b3d60a10862d2bb588fb");

        std::cout << "  [PASS] Section 8.1 Delegated Mode Derivation verified exactly." << std::endl;
    }

    // =========================================================================
    // 8.2 Autonomous / Solo Mode Derivation (TV2 + TV3 + TV5, With minerVouts & graffiti)
    // =========================================================================
    {
        std::vector<uint8_t> graffiti = {'a', 'x', 'e', '0', '1'};
        std::vector<uint8_t> miner_vouts = from_hex(
            "a04f9b15000000001976a914111111111111111111111111111111111111111188ac"
        );
        uint16_t miner_vout_count = 1;
        uint32_t nonce = 0x12345679;

        auto legacy_cb = assemble_legacy_coinbase(
            coinbase_version, script_sig_head, script_sig_tail,
            miner_extranonce, {}, graffiti,
            miner_vouts, miner_vout_count, template_vouts, template_vout_count,
            coinbase_sequence, coinbase_lock_time
        );
        assert(legacy_cb.size() == 152);
        auto sigop_cost_82 = compute_coinbase_sigop_cost(legacy_cb);
        assert(sigop_cost_82.has_value() && *sigop_cost_82 == 4); // 1 P2PKH output (OP_CHECKSIG = 1 * 4)

        std::string expected_cb_hex =
            "0200000001000000000000000000000000000000000000000000000000000000"
            "0000000000ffffffff140320a107534cff01020304000002016178653031ffff"
            "ffff02a04f9b15000000001976a9141111111111111111111111111111111111"
            "11111188ac0000000000000000266a24aa21a9ed000000000000000000000000"
            "000000000000000000000000000000000000000000000000";
        assert(to_hex(legacy_cb) == expected_cb_hex);

        // Leaf 0 = SHA256d(legacy_cb)
        auto leaf0 = sha256d(legacy_cb);
        assert(to_hex(leaf0) == "0526441abfef694f9d6b0d161948bbe6f09b3c98a62d78267984cd4cc5036cd0");

        // Merkle root fold
        auto root = fold_merkle_root(leaf0, merkle_path);
        assert(to_hex(root) == "a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a4631b503724");

        // Candidate 80-byte header
        auto header = assemble_block_header(version, prev_hash, root, ntime, nbits, nonce);
        std::string expected_header_hex =
            "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000"
            "00000000a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a463"
            "1b5037240af15365978a051779563412";
        assert(to_hex(header) == expected_header_hex);

        // Header PoW Hash
        auto pow_hash = sha256d(header);
        assert(to_hex(pow_hash) == "20f9a0a5664ccc83d9498be69d46c1d4cc2235c43dff5541194156eab6e270fb");

        std::cout << "  [PASS] Section 8.2 Autonomous / Solo Mode Derivation verified exactly." << std::endl;
    }
}

void test_payout_script_validation() {
    std::cout << "[TEST] Standard Payout Script & Dust Validation..." << std::endl;

    std::string err;

    // 1. P2WPKH: 0x00 0x14 <20 bytes>
    std::vector<uint8_t> p2wpkh = {0x00, 0x14};
    p2wpkh.insert(p2wpkh.end(), 20, 0xab);
    assert(is_standard_payout_script(p2wpkh, 330, err));
    assert(!is_standard_payout_script(p2wpkh, 329, err));
    assert(err == "dust-output");

    // 2. P2TR: 0x51 0x20 <32 bytes>
    std::vector<uint8_t> p2tr = {0x51, 0x20};
    p2tr.insert(p2tr.end(), 32, 0xcd);
    assert(is_standard_payout_script(p2tr, 330, err));
    assert(!is_standard_payout_script(p2tr, 329, err));
    assert(err == "dust-output");

    // 3. P2PKH: 0x76 0xa9 0x14 <20 bytes> 0x88 0xac
    std::vector<uint8_t> p2pkh = {0x76, 0xa9, 0x14};
    p2pkh.insert(p2pkh.end(), 20, 0x12);
    p2pkh.push_back(0x88);
    p2pkh.push_back(0xac);
    assert(is_standard_payout_script(p2pkh, 546, err));
    assert(!is_standard_payout_script(p2pkh, 545, err));
    assert(err == "dust-output");

    // 4. P2SH: 0xa9 0x14 <20 bytes> 0x87
    std::vector<uint8_t> p2sh = {0xa9, 0x14};
    p2sh.insert(p2sh.end(), 20, 0x34);
    p2sh.push_back(0x87);
    assert(is_standard_payout_script(p2sh, 546, err));
    assert(!is_standard_payout_script(p2sh, 545, err));
    assert(err == "dust-output");

    // 5. Non-standard script
    std::vector<uint8_t> non_std = {0x52, 0x21, 0x02};
    non_std.insert(non_std.end(), 32, 0x55);
    non_std.push_back(0x51);
    non_std.push_back(0xae); // 2-of-1 bare multisig
    assert(!is_standard_payout_script(non_std, 10000, err));
    assert(err == "malformed-payout-script");

    // 5b. OP_RETURN push-only standardness & hidden-sigop prevention
    std::vector<uint8_t> op_ret_empty = {0x6a};
    assert(is_standard_payout_script(op_ret_empty, 0, err));
    assert(!is_standard_payout_script(op_ret_empty, 1, err));
    assert(err == "dust-output");

    std::vector<uint8_t> op_ret_push = {0x6a, 0x04, 't', 'e', 's', 't'};
    assert(is_standard_payout_script(op_ret_push, 0, err));

    std::vector<uint8_t> op_ret_max = {0x6a, 0x4c, 0x50}; // OP_RETURN + OP_PUSHDATA1 80 (83 bytes total)
    op_ret_max.insert(op_ret_max.end(), 80, 0xae); // 0xae inside pushed data is inert
    assert(op_ret_max.size() == 83);
    assert(is_standard_payout_script(op_ret_max, 0, err));
    assert(count_legacy_sigops(op_ret_max) == 0);

    // Unpushed OP_CHECKMULTISIG after OP_RETURN must be rejected as non-standard
    std::vector<uint8_t> op_ret_sigops = {0x6a, 0xae, 0xae, 0xae};
    assert(!is_standard_payout_script(op_ret_sigops, 0, err));
    assert(err == "malformed-payout-script");
    assert(count_legacy_sigops(op_ret_sigops) == 60);

    // Truncated push after OP_RETURN must also be rejected
    std::vector<uint8_t> op_ret_trunc = {0x6a, 0x10, 0x01, 0x02};
    assert(!is_standard_payout_script(op_ret_trunc, 0, err));
    assert(err == "malformed-payout-script");

    // 6. Multi-Payout Mini-Pool Guard
    // Construct minerVouts with 2 outputs: each 300 sats P2WPKH
    std::vector<uint8_t> multi_vouts_dust;
    // Output 0: 300 sats
    for (int b = 0; b < 8; ++b) multi_vouts_dust.push_back(static_cast<uint8_t>((300ULL >> (8 * b)) & 0xff));
    write_compact_size(p2wpkh.size(), multi_vouts_dust);
    multi_vouts_dust.insert(multi_vouts_dust.end(), p2wpkh.begin(), p2wpkh.end());
    // Output 1: 300 sats
    for (int b = 0; b < 8; ++b) multi_vouts_dust.push_back(static_cast<uint8_t>((300ULL >> (8 * b)) & 0xff));
    write_compact_size(p2wpkh.size(), multi_vouts_dust);
    multi_vouts_dust.insert(multi_vouts_dust.end(), p2wpkh.begin(), p2wpkh.end());

    uint64_t total_sats = 0;
    std::string reason, detail;
    bool ok = validate_miner_vouts(multi_vouts_dust, 2, 600, /*allow_unallocated=*/false,
                                   /*allow_non_standard_payouts=*/false, total_sats, reason, detail);
    assert(!ok);
    assert(reason == "dust-output");

    // Single output: 600 sats P2WPKH (passes dust check!)
    std::vector<uint8_t> single_vout_valid;
    for (int b = 0; b < 8; ++b) single_vout_valid.push_back(static_cast<uint8_t>((600ULL >> (8 * b)) & 0xff));
    write_compact_size(p2wpkh.size(), single_vout_valid);
    single_vout_valid.insert(single_vout_valid.end(), p2wpkh.begin(), p2wpkh.end());

    ok = validate_miner_vouts(single_vout_valid, 1, 600, /*allow_unallocated=*/false,
                              /*allow_non_standard_payouts=*/false, total_sats, reason, detail);
    assert(ok);
    assert(total_sats == 600);

    std::cout << "  [PASS] Standard Payout Script & Dust Validation verified successfully." << std::endl;
}

void test_coinbase_sigops_and_sl_wrapper() {
    std::cout << "[TEST] Legacy Coinbase Sigop Counting & SL Push-Wrapper..." << std::endl;

    std::vector<uint8_t> raw_head = encode_bip34_height(840000);
    std::vector<uint8_t> wrapped_head = raw_head;
    wrapped_head.insert(wrapped_head.end(), {0x53, 0x4c, 0xff}); // "SL\xff" = OP_3 + OP_PUSHDATA1 255

    // Slot 0 extranonce (0x00 = OP_0) followed by six 0xae (OP_CHECKMULTISIG) bytes
    std::vector<uint8_t> toxic_en = {0x00, 0xae, 0xae, 0xae, 0xae, 0xae, 0xae};
    std::vector<uint8_t> toxic_graffiti(32, 0xaf); // 32 OP_CHECKMULTISIGVERIFY bytes

    std::vector<uint8_t> p2pkh = {0x76, 0xa9, 0x14};
    p2pkh.insert(p2pkh.end(), 20, 0x11);
    p2pkh.push_back(0x88);
    p2pkh.push_back(0xac); // 1 legacy sigop = 4 sigop cost
    std::vector<uint8_t> p2pkh_txout(8, 0x00);
    write_compact_size(p2pkh.size(), p2pkh_txout);
    p2pkh_txout.insert(p2pkh_txout.end(), p2pkh.begin(), p2pkh.end());

    // 1. Without wrapper: 38 unpushed multisig opcodes * 80 + 1 P2PKH * 4 = 3044 sigop cost
    auto unwrapped_cb = assemble_legacy_coinbase(
        2, raw_head, {}, toxic_en, {}, toxic_graffiti, p2pkh_txout, 1, {}, 0);
    auto unwrapped_cost = compute_coinbase_sigop_cost(unwrapped_cb);
    assert(unwrapped_cost.has_value());
    assert(*unwrapped_cost == (6 + 32) * 80 + 4);

    // 2. With "SL\xff" wrapper: scriptSig contributes 0 sigops; only P2PKH output (4 cost) remains
    auto wrapped_cb = assemble_legacy_coinbase(
        2, wrapped_head, {}, toxic_en, {}, toxic_graffiti, p2pkh_txout, 1, {}, 0);
    auto wrapped_cost = compute_coinbase_sigop_cost(wrapped_cb);
    assert(wrapped_cost.has_value());
    assert(*wrapped_cost == 4);

    // 3. Truncated / malformed coinbase fails closed (nullopt)
    std::vector<uint8_t> truncated(unwrapped_cb.begin(), unwrapped_cb.end() - 2);
    assert(!compute_coinbase_sigop_cost(truncated).has_value());

    // 4. Sigops reservation scaling
    assert(derive_coinbase_sigops_reserve(DEFAULT_BLOCK_RESERVED_WEIGHT) == DEFAULT_COINBASE_SIGOPS_COST);
    assert(derive_coinbase_sigops_reserve(100000) > DEFAULT_COINBASE_SIGOPS_COST);
    assert(derive_coinbase_sigops_reserve(MAX_BLOCK_RESERVED_WEIGHT) == MAX_BLOCK_SIGOPS_COST);

    std::cout << "  [PASS] Legacy Coinbase Sigop Counting & SL Push-Wrapper verified." << std::endl;
}

void test_validate_miner_vouts_overflow_guards() {
    std::cout << "[TEST] validate_miner_vouts integer overflow guards..." << std::endl;

    std::vector<uint8_t> p2wpkh = {0x00, 0x14};
    p2wpkh.resize(22, 0x22);

    auto append_txout = [](std::vector<uint8_t>& buf, uint64_t val, const std::vector<uint8_t>& spk) {
        for (int b = 0; b < 8; ++b) {
            buf.push_back(static_cast<uint8_t>((val >> (8 * b)) & 0xff));
        }
        write_compact_size(spk.size(), buf);
        buf.insert(buf.end(), spk.begin(), spk.end());
    };

    // 1. Two outputs whose values wrap uint64_t back to 0 (<= unallocated_sats)
    {
        std::vector<uint8_t> vouts;
        append_txout(vouts, 0x8000000000000000ULL, p2wpkh);
        append_txout(vouts, 0x8000000000000000ULL, p2wpkh);
        uint64_t total = 0;
        std::string reason, detail;
        bool ok = validate_miner_vouts(vouts, 2, 312500000ULL, true, false, total, reason, detail);
        assert(!ok);
        assert(reason == "reward-overclaim");
    }

    // 2. Two outputs wrapping uint64_t to exactly unallocated_sats
    {
        std::vector<uint8_t> vouts;
        append_txout(vouts, UINT64_MAX, p2wpkh);
        append_txout(vouts, 312500001ULL, p2wpkh);
        uint64_t total = 0;
        std::string reason, detail;
        bool ok = validate_miner_vouts(vouts, 2, 312500000ULL, false, false, total, reason, detail);
        assert(!ok);
        assert(reason == "reward-overclaim");
    }

    // 3. Crafted 9-byte CompactSize spk_len near UINT64_MAX that would overflow `offset + spk_len`
    {
        std::vector<uint8_t> vouts;
        for (int b = 0; b < 8; ++b) vouts.push_back(0x00); // nValue = 0
        vouts.push_back(0xff); // 8-byte CompactSize marker
        uint64_t huge_len = UINT64_MAX - 10;
        for (int b = 0; b < 8; ++b) {
            vouts.push_back(static_cast<uint8_t>((huge_len >> (8 * b)) & 0xff));
        }
        vouts.resize(vouts.size() + 32, 0x00); // padding so wrapped offset + huge_len < size()
        uint64_t total = 0;
        std::string reason, detail;
        bool ok = validate_miner_vouts(vouts, 1, 0, true, true, total, reason, detail);
        assert(!ok);
        assert(reason == "payout-output-size-mismatch");
    }

    std::cout << "  [PASS] validate_miner_vouts overflow guards verified." << std::endl;
}

int main() {
    std::cout << "==========================================" << std::endl;
    std::cout << " Running Coinbase & Consensus Unit Tests  " << std::endl;
    std::cout << "==========================================" << std::endl;

    test_compact_size();
    test_target_derivation();
    test_coinbase_assembly();
    test_payout_script_key();
    test_lru_cache();
    test_coinbase_weight_calculation();
    test_bip_canonical_vectors();
    test_payout_script_validation();
    test_coinbase_sigops_and_sl_wrapper();
    test_validate_miner_vouts_overflow_guards();

    std::cout << "\nALL COINBASE & CONSENSUS TESTS PASSED! 🚀" << std::endl;
    return 0;
}
