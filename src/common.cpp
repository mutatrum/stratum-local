#include "stratum-local/common.h"
#include "stratum-local/compat/utils.h"
#include "crypto/common.h"
#include "crypto/sha256.h"

#include <sys/resource.h>

#include <iomanip>
#include <sstream>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <cmath>
#include <cstring>
#include <cctype>
#include <charconv>
#include <system_error>

namespace stratum_local {

// ==============================================================================
// 1. LEB128 (7-Bit Continuation Varint)
// ==============================================================================

size_t encode_varint7(uint64_t val, uint8_t *out) {
    size_t len = 0;
    while (val >= 0x80) {
        out[len++] = static_cast<uint8_t>((val & 0x7f) | 0x80);
        val >>= 7;
    }
    out[len++] = static_cast<uint8_t>(val & 0x7f);
    return len;
}

bool decode_varint7(std::span<const uint8_t> in, uint64_t &val, size_t &consumed) {
    val = 0;
    size_t shift = 0;
    for (size_t i = 0; i < in.size(); ++i) {
        uint8_t b = in[i];
        val |= (static_cast<uint64_t>(b & 0x7f)) << shift;
        if (!(b & 0x80)) {
            consumed = i + 1;
            return true;
        }
        shift += 7;
        if (shift >= 64) {
            consumed = 0;
            return false; // Integer overflow (> 64 bits)
        }
    }
    consumed = 0;
    return false; // Truncated buffer
}

// ==============================================================================
// 2. Cryptographic Hashing
// ==============================================================================

std::string init_crypto() {
    return SHA256AutoDetect();
}

std::array<uint8_t, 32> sha256(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

std::array<uint8_t, 32> sha256d(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> first_pass;
    std::array<uint8_t, 32> second_pass;

    CSHA256().Write(data.data(), data.size()).Finalize(first_pass.data());
    CSHA256().Write(first_pass.data(), first_pass.size()).Finalize(second_pass.data());

    return second_pass;
}

std::array<uint8_t, 32> sha256d_pair(const std::array<uint8_t, 32> &left,
                                     const std::array<uint8_t, 32> &right) {
    alignas(16) uint8_t combined[64];
    std::memcpy(combined, left.data(), 32);
    std::memcpy(combined + 32, right.data(), 32);

    std::array<uint8_t, 32> out;
    SHA256D64(out.data(), combined, 1);
    return out;
}

// ==============================================================================
// 3. Consensus Serialization Helpers
// ==============================================================================

void write_compact_size(uint64_t val, std::vector<uint8_t>& out) {
    if (val < 253) {
        out.push_back(static_cast<uint8_t>(val));
    } else if (val <= 0xffff) {
        out.push_back(253);
        out.push_back(static_cast<uint8_t>(val & 0xff));
        out.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
    } else if (val <= 0xffffffff) {
        out.push_back(254);
        out.push_back(static_cast<uint8_t>(val & 0xff));
        out.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>((val >> 16) & 0xff));
        out.push_back(static_cast<uint8_t>((val >> 24) & 0xff));
    } else {
        out.push_back(255);
        for (int i = 0; i < 8; ++i) {
            out.push_back(static_cast<uint8_t>((val >> (8 * i)) & 0xff));
        }
    }
}

bool read_compact_size(std::span<const uint8_t> in, uint64_t& val, size_t& consumed) {
    if (in.empty()) return false;
    uint8_t first = in[0];
    if (first < 253) {
        val = first;
        consumed = 1;
        return true;
    } else if (first == 253) {
        if (in.size() < 3) return false;
        val = ReadLE16(in.data() + 1);
        consumed = 3;
        return true;
    } else if (first == 254) {
        if (in.size() < 5) return false;
        val = ReadLE32(in.data() + 1);
        consumed = 5;
        return true;
    } else {
        if (in.size() < 9) return false;
        val = ReadLE64(in.data() + 1);
        consumed = 9;
        return true;
    }
}

std::array<uint8_t, 32> target_from_nbits(uint32_t nbits) {
    std::array<uint8_t, 32> target{};
    uint32_t exp = (nbits >> 24) & 0xff;
    uint32_t mantissa = nbits & 0x7fffff;
    if (nbits & 0x800000) {
        return target;
    }
    if (exp <= 3) {
        mantissa >>= (8 * (3 - exp));
        target[0] = static_cast<uint8_t>(mantissa & 0xff);
        target[1] = static_cast<uint8_t>((mantissa >> 8) & 0xff);
        target[2] = static_cast<uint8_t>((mantissa >> 16) & 0xff);
    } else {
        size_t offset = exp - 3;
        if (offset < 30) {
            target[offset] = static_cast<uint8_t>(mantissa & 0xff);
            target[offset + 1] = static_cast<uint8_t>((mantissa >> 8) & 0xff);
            target[offset + 2] = static_cast<uint8_t>((mantissa >> 16) & 0xff);
        }
    }
    return target;
}

double difficulty_from_target(const std::array<uint8_t, 32>& target) {
    int highest = -1;
    for (int i = 31; i >= 0; --i) {
        if (target[static_cast<size_t>(i)] != 0) {
            highest = i;
            break;
        }
    }
    if (highest < 0) {
        return 1e18; // Infinitely hard
    }

    uint64_t val = 0;
    int count = std::min(8, highest + 1);
    for (int i = 0; i < count; ++i) {
        val = (val << 8) | target[static_cast<size_t>(highest - i)];
    }
    if (val == 0) return 1e18;

    double dval = static_cast<double>(val);
    int lowest_byte = highest - count + 1;
    double shift_bytes = 26.0 - static_cast<double>(lowest_byte);
    double diff = (65535.0 / dval) * std::pow(256.0, shift_bytes);
    return diff;
}

void sv1_prevhash_to_wire(std::span<const uint8_t, 32> sv1_in, std::span<uint8_t, 32> wire_out) {
    for (size_t i = 0; i < 8; ++i) {
        wire_out[i * 4 + 0] = sv1_in[i * 4 + 3];
        wire_out[i * 4 + 1] = sv1_in[i * 4 + 2];
        wire_out[i * 4 + 2] = sv1_in[i * 4 + 1];
        wire_out[i * 4 + 3] = sv1_in[i * 4 + 0];
    }
}

void wire_prevhash_to_sv1(std::span<const uint8_t, 32> wire_in, std::span<uint8_t, 32> sv1_out) {
    for (size_t i = 0; i < 8; ++i) {
        sv1_out[i * 4 + 0] = wire_in[i * 4 + 3];
        sv1_out[i * 4 + 1] = wire_in[i * 4 + 2];
        sv1_out[i * 4 + 2] = wire_in[i * 4 + 1];
        sv1_out[i * 4 + 3] = wire_in[i * 4 + 0];
    }
}

std::array<uint8_t, 32> fold_merkle_root(
    const std::array<uint8_t, 32>& cb_txid,
    const std::vector<std::array<uint8_t, 32>>& merkle_path) {
    alignas(16) uint8_t combined[64];
    alignas(16) uint8_t out[32];
    std::memcpy(combined, cb_txid.data(), 32);
    for (const auto& branch : merkle_path) {
        std::memcpy(combined + 32, branch.data(), 32);
        SHA256D64(out, combined, 1);
        std::memcpy(combined, out, 32);
    }
    std::array<uint8_t, 32> root;
    std::memcpy(root.data(), combined, 32);
    return root;
}

std::vector<uint8_t> assemble_legacy_coinbase(
    uint32_t coinbase_version,
    std::span<const uint8_t> script_sig_head,
    std::span<const uint8_t> script_sig_tail,
    std::span<const uint8_t> miner_extranonce,
    std::span<const uint8_t> template_graffiti,
    std::span<const uint8_t> miner_graffiti,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    std::span<const uint8_t> template_vouts,
    uint16_t template_vout_count,
    uint32_t coinbase_sequence,
    uint32_t coinbase_lock_time) {

    std::vector<uint8_t> tx;
    // 1. Version (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_version & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 24) & 0xff));

    // 2. Vin count = 1
    write_compact_size(1, tx);

    // 3. Vin[0]: prevout hash (32 zero bytes)
    for (int i = 0; i < 32; ++i) tx.push_back(0x00);
    // Prevout index (0xFFFFFFFF)
    for (int i = 0; i < 4; ++i) tx.push_back(0xff);

    // ScriptSig: scriptSigHead || minerExtranonce || templateGraffiti || minerGraffiti || scriptSigTail
    std::vector<uint8_t> script_sig;
    script_sig.insert(script_sig.end(), script_sig_head.begin(), script_sig_head.end());
    script_sig.insert(script_sig.end(), miner_extranonce.begin(), miner_extranonce.end());
    script_sig.insert(script_sig.end(), template_graffiti.begin(), template_graffiti.end());
    script_sig.insert(script_sig.end(), miner_graffiti.begin(), miner_graffiti.end());
    script_sig.insert(script_sig.end(), script_sig_tail.begin(), script_sig_tail.end());

    write_compact_size(script_sig.size(), tx);
    tx.insert(tx.end(), script_sig.begin(), script_sig.end());

    // Sequence (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_sequence & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 24) & 0xff));

    // 4. Vout count = miner_vout_count + template_vout_count
    write_compact_size(static_cast<uint64_t>(miner_vout_count) + template_vout_count, tx);
    tx.insert(tx.end(), miner_vouts.begin(), miner_vouts.end());
    tx.insert(tx.end(), template_vouts.begin(), template_vouts.end());

    // 5. Locktime (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_lock_time & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 24) & 0xff));

    return tx;
}

size_t append_open_mode_graffiti(
    MiningJobData& job,
    std::string_view graffiti,
    std::vector<uint8_t>* appended) {
    if (appended != nullptr) {
        appended->clear();
    }
    if (graffiti.empty() || job.script_sig_len > 0) {
        return 0;
    }

    // Reserve at least 1 byte for minerExtranonce within Bitcoin's 100-byte scriptSig ceiling.
    const size_t static_now = job.script_sig_head.size()
                            + job.template_graffiti.size()
                            + job.script_sig_tail.size();
    const size_t physical_room = (static_now + 1 < MAX_SCRIPTSIG_LEN)
        ? (MAX_SCRIPTSIG_LEN - 1 - static_now)
        : 0;

    // Intermediaries (appended != nullptr) must stay within upstream graffitiBudget (BIP §6.2);
    // root servers (appended == nullptr) are bounded by the 100-byte consensus scriptSig limit.
    const size_t max_len = (appended != nullptr)
        ? std::min<size_t>(job.graffiti_budget, physical_room)
        : physical_room;
    if (graffiti.size() > max_len) {
        SL_LOG_WARN("[JOB] Skipping open-mode graffiti (" << graffiti.size()
                    << " bytes exceeds allowed " << max_len << " bytes)");
        return 0;
    }

    const size_t current_fixed = static_now + MAX_MINER_EXTRANONCE_LEN;
    const size_t available = (current_fixed < MAX_SCRIPTSIG_LEN)
        ? (MAX_SCRIPTSIG_LEN - current_fixed)
        : 0;

    auto first = reinterpret_cast<const uint8_t*>(graffiti.data());
    job.template_graffiti.insert(job.template_graffiti.end(), first, first + graffiti.size());
    if (appended != nullptr) {
        appended->assign(first, first + graffiti.size());
    }

    auto new_headroom = static_cast<uint16_t>(
        (available > graffiti.size()) ? (available - graffiti.size()) : 0);
    uint16_t remaining_budget = (appended != nullptr)
        ? static_cast<uint16_t>(job.graffiti_budget - graffiti.size())
        : static_cast<uint16_t>(job.graffiti_budget);
    job.graffiti_budget = static_cast<uint8_t>(std::min(remaining_budget, new_headroom));

    uint64_t graf_wu = static_cast<uint64_t>(graffiti.size()) * 4;
    job.coinbase_weight_budget = (job.coinbase_weight_budget > graf_wu)
        ? static_cast<uint32_t>(job.coinbase_weight_budget - graf_wu) : 0;
    return graffiti.size();
}

std::vector<uint8_t> reconstruct_miner_extranonce(
    std::span<const uint8_t> miner_en,
    std::span<const uint8_t> session_extranonce) {
    std::vector<uint8_t> full_en;
    if (!session_extranonce.empty()) {
        if (miner_en.size() < session_extranonce.size() ||
            std::memcmp(miner_en.data(), session_extranonce.data(), session_extranonce.size()) != 0) {
            full_en.insert(full_en.end(), session_extranonce.begin(), session_extranonce.end());
            full_en.insert(full_en.end(), miner_en.begin(), miner_en.end());
            return full_en;
        }
    }
    full_en.assign(miner_en.begin(), miner_en.end());
    return full_en;
}

std::vector<uint8_t> assemble_extended_coinbase(
    uint32_t coinbase_version,
    std::span<const uint8_t> script_sig_head,
    std::span<const uint8_t> script_sig_tail,
    std::span<const uint8_t> miner_extranonce,
    std::span<const uint8_t> template_graffiti,
    std::span<const uint8_t> miner_graffiti,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    std::span<const uint8_t> template_vouts,
    uint16_t template_vout_count,
    std::span<const uint8_t> witness_reserved,
    uint32_t coinbase_sequence,
    uint32_t coinbase_lock_time) {

    std::vector<uint8_t> tx;
    // 1. Version (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_version & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_version >> 24) & 0xff));

    // Extended format marker (0x00) and flag (0x01)
    tx.push_back(0x00);
    tx.push_back(0x01);

    // 2. Vin count = 1
    write_compact_size(1, tx);

    // 3. Vin[0]: prevout hash (32 zero bytes)
    for (int i = 0; i < 32; ++i) tx.push_back(0x00);
    // Prevout index (0xFFFFFFFF)
    for (int i = 0; i < 4; ++i) tx.push_back(0xff);

    // ScriptSig: scriptSigHead || minerExtranonce || templateGraffiti || minerGraffiti || scriptSigTail
    std::vector<uint8_t> script_sig;
    script_sig.insert(script_sig.end(), script_sig_head.begin(), script_sig_head.end());
    script_sig.insert(script_sig.end(), miner_extranonce.begin(), miner_extranonce.end());
    script_sig.insert(script_sig.end(), template_graffiti.begin(), template_graffiti.end());
    script_sig.insert(script_sig.end(), miner_graffiti.begin(), miner_graffiti.end());
    script_sig.insert(script_sig.end(), script_sig_tail.begin(), script_sig_tail.end());

    write_compact_size(script_sig.size(), tx);
    tx.insert(tx.end(), script_sig.begin(), script_sig.end());

    // Sequence (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_sequence & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_sequence >> 24) & 0xff));

    // 4. Vout count = miner_vout_count + template_vout_count
    write_compact_size(static_cast<uint64_t>(miner_vout_count) + template_vout_count, tx);
    tx.insert(tx.end(), miner_vouts.begin(), miner_vouts.end());
    tx.insert(tx.end(), template_vouts.begin(), template_vouts.end());

    // 5. Witness data for vin[0]:
    // 1 item in stack
    write_compact_size(1, tx);
    // item length
    write_compact_size(witness_reserved.size(), tx);
    tx.insert(tx.end(), witness_reserved.begin(), witness_reserved.end());

    // 6. Locktime (LE)
    tx.push_back(static_cast<uint8_t>(coinbase_lock_time & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 8) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 16) & 0xff));
    tx.push_back(static_cast<uint8_t>((coinbase_lock_time >> 24) & 0xff));

    return tx;
}

std::array<uint8_t, 80> assemble_block_header(
    uint32_t version,
    const std::array<uint8_t, 32>& prev_hash,
    const std::array<uint8_t, 32>& merkle_root,
    uint32_t ntime,
    uint32_t nbits,
    uint32_t nonce) {

    std::array<uint8_t, 80> hdr{};
    hdr[0] = static_cast<uint8_t>(version & 0xff);
    hdr[1] = static_cast<uint8_t>((version >> 8) & 0xff);
    hdr[2] = static_cast<uint8_t>((version >> 16) & 0xff);
    hdr[3] = static_cast<uint8_t>((version >> 24) & 0xff);

    std::copy(prev_hash.begin(), prev_hash.end(), hdr.begin() + 4);
    std::copy(merkle_root.begin(), merkle_root.end(), hdr.begin() + 36);

    hdr[68] = static_cast<uint8_t>(ntime & 0xff);
    hdr[69] = static_cast<uint8_t>((ntime >> 8) & 0xff);
    hdr[70] = static_cast<uint8_t>((ntime >> 16) & 0xff);
    hdr[71] = static_cast<uint8_t>((ntime >> 24) & 0xff);

    hdr[72] = static_cast<uint8_t>(nbits & 0xff);
    hdr[73] = static_cast<uint8_t>((nbits >> 8) & 0xff);
    hdr[74] = static_cast<uint8_t>((nbits >> 16) & 0xff);
    hdr[75] = static_cast<uint8_t>((nbits >> 24) & 0xff);

    hdr[76] = static_cast<uint8_t>(nonce & 0xff);
    hdr[77] = static_cast<uint8_t>((nonce >> 8) & 0xff);
    hdr[78] = static_cast<uint8_t>((nonce >> 16) & 0xff);
    hdr[79] = static_cast<uint8_t>((nonce >> 24) & 0xff);

    return hdr;
}

std::vector<std::array<uint8_t, 32>> parse_merkle_branches(std::span<const uint8_t> merkle_path_bytes) {
    std::vector<std::array<uint8_t, 32>> branches;
    branches.reserve(merkle_path_bytes.size() / 32);
    for (size_t off = 0; off + 32 <= merkle_path_bytes.size(); off += 32) {
        std::array<uint8_t, 32> h{};
        std::memcpy(h.data(), merkle_path_bytes.data() + off, 32);
        branches.push_back(h);
    }
    return branches;
}

ValidatedSharePoW evaluate_share_pow(
    uint32_t coinbase_version,
    std::span<const uint8_t> script_sig_head,
    std::span<const uint8_t> script_sig_tail,
    std::span<const uint8_t> miner_extranonce,
    std::span<const uint8_t> template_graffiti,
    std::span<const uint8_t> miner_graffiti,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    std::span<const uint8_t> template_vouts,
    uint16_t template_vout_count,
    uint32_t coinbase_sequence,
    uint32_t coinbase_lock_time,
    const std::vector<std::array<uint8_t, 32>>& merkle_path,
    uint32_t version,
    const std::array<uint8_t, 32>& prev_hash,
    uint32_t ntime,
    uint32_t nbits,
    uint32_t nonce) {

    ValidatedSharePoW out;
    out.legacy_coinbase = assemble_legacy_coinbase(
        coinbase_version,
        script_sig_head,
        script_sig_tail,
        miner_extranonce,
        template_graffiti,
        miner_graffiti,
        miner_vouts,
        miner_vout_count,
        template_vouts,
        template_vout_count,
        coinbase_sequence,
        coinbase_lock_time);
    out.coinbase_txid = sha256d(out.legacy_coinbase);
    out.merkle_root = fold_merkle_root(out.coinbase_txid, merkle_path);
    out.header = assemble_block_header(version, prev_hash, out.merkle_root, ntime, nbits, nonce);
    out.header_hash = sha256d(out.header);
    out.net_target = target_from_nbits(nbits);
    out.block_found = check_target(out.header_hash, out.net_target);
    out.share_diff = difficulty_from_target(out.header_hash);
    return out;
}

ValidatedSharePoW evaluate_share_pow(
    uint32_t coinbase_version,
    std::span<const uint8_t> script_sig_head,
    std::span<const uint8_t> script_sig_tail,
    std::span<const uint8_t> miner_extranonce,
    std::span<const uint8_t> template_graffiti,
    std::span<const uint8_t> miner_graffiti,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    std::span<const uint8_t> template_vouts,
    uint16_t template_vout_count,
    uint32_t coinbase_sequence,
    uint32_t coinbase_lock_time,
    std::span<const uint8_t> merkle_path_bytes,
    uint32_t version,
    const std::array<uint8_t, 32>& prev_hash,
    uint32_t ntime,
    uint32_t nbits,
    uint32_t nonce) {

    auto branches = parse_merkle_branches(merkle_path_bytes);
    return evaluate_share_pow(
        coinbase_version,
        script_sig_head,
        script_sig_tail,
        miner_extranonce,
        template_graffiti,
        miner_graffiti,
        miner_vouts,
        miner_vout_count,
        template_vouts,
        template_vout_count,
        coinbase_sequence,
        coinbase_lock_time,
        branches,
        version,
        prev_hash,
        ntime,
        nbits,
        nonce);
}

std::vector<uint8_t> assemble_raw_block(
    const std::array<uint8_t, 80>& header,
    uint64_t total_tx_count,
    const std::vector<uint8_t>& extended_coinbase,
    std::span<const uint8_t> raw_template_block,
    size_t vtx1_offset) {

    std::vector<uint8_t> block;
    block.insert(block.end(), header.begin(), header.end());
    write_compact_size(total_tx_count, block);
    block.insert(block.end(), extended_coinbase.begin(), extended_coinbase.end());
    if (vtx1_offset < raw_template_block.size()) {
        block.insert(block.end(), raw_template_block.begin() + static_cast<std::ptrdiff_t>(vtx1_offset), raw_template_block.end());
    }
    return block;
}

std::array<uint8_t, 32> compute_validation_key(
    uint64_t job_id,
    std::span<const uint8_t> session_extranonce,
    std::span<const uint8_t> miner_vouts) {

    std::vector<uint8_t> data;
    for (int i = 0; i < 8; ++i) {
        data.push_back(static_cast<uint8_t>((job_id >> (8 * i)) & 0xff));
    }
    data.insert(data.end(), session_extranonce.begin(), session_extranonce.end());
    data.insert(data.end(), miner_vouts.begin(), miner_vouts.end());

    std::array<uint8_t, 32> out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

std::array<uint8_t, 32> compute_payout_script_key(
    std::span<const uint8_t> miner_vouts) {

    CSHA256 sha;
    size_t offset = 0;
    while (offset + 8 < miner_vouts.size()) {
        offset += 8; // skip nValue
        uint64_t spk_len = 0;
        size_t cs_len = 0;
        if (!read_compact_size(miner_vouts.subspan(offset), spk_len, cs_len)) {
            break;
        }
        offset += cs_len;
        if (spk_len > miner_vouts.size() - offset) {
            break;
        }
        sha.Write(miner_vouts.data() + offset, static_cast<size_t>(spk_len));
        offset += static_cast<size_t>(spk_len);
    }

    std::array<uint8_t, 32> out{};
    sha.Finalize(out.data());
    return out;
}

namespace {

// Parses a single Bitcoin Script instruction (matching Bitcoin Core's GetScriptOp).
bool read_script_op(std::span<const uint8_t> script, size_t& pc, uint8_t& opcode_out) {
    opcode_out = 0xff; // OP_INVALIDOPCODE
    if (pc >= script.size()) {
        return false;
    }

    uint8_t opcode = script[pc++];
    if (opcode <= 0x4e) { // OP_PUSHDATA4
        uint32_t n_size = 0;
        if (opcode < 0x4c) { // Direct push 0x00..0x4b
            n_size = opcode;
        } else if (opcode == 0x4c) { // OP_PUSHDATA1
            if (script.size() - pc < 1) return false;
            n_size = script[pc++];
        } else if (opcode == 0x4d) { // OP_PUSHDATA2
            if (script.size() - pc < 2) return false;
            n_size = ReadLE16(script.data() + pc);
            pc += 2;
        } else { // OP_PUSHDATA4 (0x4e)
            if (script.size() - pc < 4) return false;
            n_size = ReadLE32(script.data() + pc);
            pc += 4;
        }
        if (script.size() - pc < static_cast<size_t>(n_size)) {
            return false;
        }
        pc += static_cast<size_t>(n_size);
    }

    opcode_out = opcode;
    return true;
}

} // namespace

bool is_push_only_script(std::span<const uint8_t> script) {
    size_t pc = 0;
    while (pc < script.size()) {
        uint8_t opcode = 0xff;
        if (!read_script_op(script, pc, opcode)) {
            return false;
        }
        if (opcode > 0x60) { // OP_16
            return false;
        }
    }
    return true;
}

uint32_t count_legacy_sigops(std::span<const uint8_t> script) {
    uint32_t n = 0;
    size_t pc = 0;
    while (pc < script.size()) {
        uint8_t opcode = 0xff;
        if (!read_script_op(script, pc, opcode)) {
            break;
        }
        if (opcode == 0xac || opcode == 0xad) { // OP_CHECKSIG, OP_CHECKSIGVERIFY
            n += 1;
        } else if (opcode == 0xae || opcode == 0xaf) { // OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
            n += 20; // MAX_PUBKEYS_PER_MULTISIG (fAccurate = false)
        }
    }
    return n;
}

std::optional<uint32_t> compute_coinbase_sigop_cost(std::span<const uint8_t> legacy_coinbase) {
    if (legacy_coinbase.size() < 10) {
        return std::nullopt;
    }

    size_t ofs = 4; // nVersion
    uint64_t vin_count = 0;
    size_t cs_len = 0;
    if (!read_compact_size(legacy_coinbase.subspan(ofs), vin_count, cs_len) || vin_count == 0) {
        return std::nullopt;
    }
    ofs += cs_len;

    uint64_t total_sigops = 0;
    for (uint64_t i = 0; i < vin_count; ++i) {
        if (legacy_coinbase.size() - ofs < 36) return std::nullopt;
        ofs += 36; // prevout

        uint64_t script_len = 0;
        if (!read_compact_size(legacy_coinbase.subspan(ofs), script_len, cs_len)) {
            return std::nullopt;
        }
        ofs += cs_len;
        if (script_len > legacy_coinbase.size() - ofs) {
            return std::nullopt;
        }
        total_sigops += count_legacy_sigops(legacy_coinbase.subspan(ofs, static_cast<size_t>(script_len)));
        ofs += static_cast<size_t>(script_len);

        if (legacy_coinbase.size() - ofs < 4) return std::nullopt;
        ofs += 4; // nSequence
    }

    uint64_t vout_count = 0;
    if (!read_compact_size(legacy_coinbase.subspan(ofs), vout_count, cs_len)) {
        return std::nullopt;
    }
    ofs += cs_len;

    for (uint64_t i = 0; i < vout_count; ++i) {
        if (legacy_coinbase.size() - ofs < 8) return std::nullopt;
        ofs += 8; // nValue

        uint64_t spk_len = 0;
        if (!read_compact_size(legacy_coinbase.subspan(ofs), spk_len, cs_len)) {
            return std::nullopt;
        }
        ofs += cs_len;
        if (spk_len > legacy_coinbase.size() - ofs) {
            return std::nullopt;
        }
        total_sigops += count_legacy_sigops(legacy_coinbase.subspan(ofs, static_cast<size_t>(spk_len)));
        ofs += static_cast<size_t>(spk_len);
    }

    if (legacy_coinbase.size() - ofs != 4) { // nLockTime
        return std::nullopt;
    }

    uint64_t cost = total_sigops * 4ULL; // WITNESS_SCALE_FACTOR = 4
    return (cost > UINT32_MAX) ? UINT32_MAX : static_cast<uint32_t>(cost);
}

bool is_standard_payout_script(
    std::span<const uint8_t> script,
    uint64_t sats_amount,
    std::string& reject_reason) {

    if (script.empty()) {
        reject_reason = "script0-prohibited";
        return false;
    }

    uint64_t dust_limit = 0;
    bool is_standard = false;

    // 1. P2WPKH: 0x00 0x14 <20-byte hash> (22 bytes)
    if (script.size() == 22 && script[0] == 0x00 && script[1] == 0x14) {
        dust_limit = 330;
        is_standard = true;
    }
    // 2. P2WSH: 0x00 0x20 <32-byte hash> (34 bytes)
    else if (script.size() == 34 && script[0] == 0x00 && script[1] == 0x20) {
        dust_limit = 330;
        is_standard = true;
    }
    // 3. P2TR: 0x51 0x20 <32-byte x-only pubkey> (34 bytes)
    else if (script.size() == 34 && script[0] == 0x51 && script[1] == 0x20) {
        dust_limit = 330;
        is_standard = true;
    }
    // 4. P2PKH: 0x76 0xa9 0x14 <20-byte hash> 0x88 0xac (25 bytes)
    else if (script.size() == 25 &&
             script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
             script[23] == 0x88 && script[24] == 0xac) {
        dust_limit = 546;
        is_standard = true;
    }
    // 5. P2SH: 0xa9 0x14 <20-byte hash> 0x87 (23 bytes)
    else if (script.size() == 23 &&
             script[0] == 0xa9 && script[1] == 0x14 &&
             script[22] == 0x87) {
        dust_limit = 546;
        is_standard = true;
    }
    // 6. OP_RETURN: 0x6a <push-only payload>, <= 83 bytes, 0 sats
    else if (script[0] == 0x6a && script.size() <= 83 && is_push_only_script(script.subspan(1))) {
        if (sats_amount != 0) {
            reject_reason = "dust-output";
            return false;
        }
        return true;
    }

    if (!is_standard) {
        reject_reason = "malformed-payout-script";
        return false;
    }

    if (sats_amount < dust_limit) {
        reject_reason = "dust-output";
        return false;
    }

    return true;
}

bool validate_miner_vouts(
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    uint64_t unallocated_sats,
    bool allow_unallocated,
    bool allow_non_standard_payouts,
    uint64_t& out_total_sats,
    std::string& out_reason,
    std::string& out_detail) {

    out_total_sats = 0;
    out_reason.clear();
    out_detail.clear();

    if (miner_vout_count == 0) {
        if (!miner_vouts.empty()) {
            out_reason = "unexpected-miner-vouts";
            out_detail = "minerVoutCount is 0 but minerVouts is non-empty";
            return false;
        }
        if (!allow_unallocated && unallocated_sats > 0) {
            out_reason = "unallocated-funds-prohibited";
            out_detail = "claimed=0 available=" + std::to_string(unallocated_sats) + " sats";
            return false;
        }
        return true;
    }

    if (miner_vouts.empty()) {
        out_reason = "unexpected-miner-vouts";
        out_detail = "minerVoutCount > 0 but minerVouts is empty";
        return false;
    }

    size_t offset = 0;
    for (uint16_t i = 0; i < miner_vout_count; ++i) {
        if (miner_vouts.size() - offset < 9) {
            out_reason = "malformed-payout-output";
            out_detail = "offset=" + std::to_string(offset) + " >= size=" + std::to_string(miner_vouts.size());
            return false;
        }

        uint64_t n_val = 0;
        for (size_t b = 0; b < 8; ++b) {
            n_val |= static_cast<uint64_t>(miner_vouts[offset + b]) << (8 * b);
        }
        if (n_val > UINT64_MAX - out_total_sats) {
            out_reason = "reward-overclaim";
            out_detail = "payout value sum overflows uint64_t";
            return false;
        }
        out_total_sats += n_val;
        offset += 8;

        uint64_t spk_len = 0;
        size_t cs_len = 0;
        if (!read_compact_size(miner_vouts.subspan(offset), spk_len, cs_len)) {
            out_reason = "malformed-payout-script";
            out_detail = "invalid compact size for scriptPubKey length";
            return false;
        }
        offset += cs_len;

        if (spk_len == 0) {
            out_reason = "script0-prohibited";
            out_detail = "zero-length scriptPubKey";
            return false;
        }

        if (spk_len > miner_vouts.size() - offset) {
            out_reason = "payout-output-size-mismatch";
            out_detail = "scriptPubKey length extends beyond buffer";
            return false;
        }

        auto spk = miner_vouts.subspan(offset, static_cast<size_t>(spk_len));
        if (!allow_non_standard_payouts) {
            std::string reason;
            if (!is_standard_payout_script(spk, n_val, reason)) {
                out_reason = (reason == "dust-output") ? "dust-output" : "malformed-payout-script";
                out_detail = "output #" + std::to_string(i) + " (" + std::to_string(n_val) + " sats): " + reason;
                return false;
            }
        } else {
            // Even if non-standard payouts are allowed, check script size limit (10,000 bytes)
            if (spk_len > 10000) {
                out_reason = "malformed-payout-script";
                out_detail = "scriptPubKey exceeds MAX_SCRIPT_SIZE";
                return false;
            }
        }

        offset += static_cast<size_t>(spk_len);
    }

    if (offset != miner_vouts.size()) {
        out_reason = "payout-output-size-mismatch";
        out_detail = "consumed=" + std::to_string(offset) + " total=" + std::to_string(miner_vouts.size());
        return false;
    }

    if (out_total_sats > unallocated_sats) {
        out_reason = "reward-overclaim";
        out_detail = "claimed=" + std::to_string(out_total_sats) + " available=" + std::to_string(unallocated_sats) + " sats";
        return false;
    }

    if (!allow_unallocated && out_total_sats < unallocated_sats) {
        out_reason = "unallocated-funds-prohibited";
        out_detail = "claimed=" + std::to_string(out_total_sats) + " available=" + std::to_string(unallocated_sats) + " sats";
        return false;
    }

    return true;
}

std::vector<uint8_t> encode_bip34_height(uint32_t height) {
    std::vector<uint8_t> height_bytes;
    uint32_t temp = height;
    while (temp > 0) {
        height_bytes.push_back(static_cast<uint8_t>(temp & 0xff));
        temp >>= 8;
    }

    if (height_bytes.empty()) {
        height_bytes.push_back(0x00);
    } else if (height_bytes.back() & 0x80) {
        height_bytes.push_back(0x00);
    }

    std::vector<uint8_t> result;
    result.push_back(static_cast<uint8_t>(height_bytes.size()));
    result.insert(result.end(), height_bytes.begin(), height_bytes.end());
    return result;
}

std::optional<uint32_t> decode_bip34_height(std::span<const uint8_t> script_sig) {
    if (script_sig.empty()) {
        return std::nullopt;
    }

    const uint8_t op = script_sig[0];
    if (op == 0x00) {
        return 0;
    }
    if (op >= 0x51 && op <= 0x60) {
        return static_cast<uint32_t>(op - 0x50);
    }

    // Direct push of a non-negative CScriptNum (1..4 bytes, or 5 bytes when bit 31
    // requires a trailing 0x00 sign byte).
    if (op >= 1 && op <= 4) {
        if (script_sig.size() < static_cast<size_t>(1 + op)) {
            return std::nullopt;
        }
        if ((script_sig[op] & 0x80) != 0) {
            return std::nullopt;
        }
        uint32_t height = 0;
        for (size_t i = 0; i < op; ++i) {
            height |= static_cast<uint32_t>(script_sig[1 + i]) << (8 * i);
        }
        return height;
    }
    if (op == 5) {
        if (script_sig.size() < 6 || script_sig[5] != 0x00) {
            return std::nullopt;
        }
        uint32_t height = 0;
        for (size_t i = 0; i < 4; ++i) {
            height |= static_cast<uint32_t>(script_sig[1 + i]) << (8 * i);
        }
        return height;
    }

    return std::nullopt;
}

bool check_target(const std::array<uint8_t, 32> &hash,
                  const std::array<uint8_t, 32> &target) {
    for (int i = 31; i >= 0; --i) {
        size_t idx = static_cast<size_t>(i);
        if (hash[idx] < target[idx]) return true;
        if (hash[idx] > target[idx]) return false;
    }
    return true;
}

// ==============================================================================
// 4. Hexadecimal Utility Helpers
// ==============================================================================

std::string to_hex(std::span<const uint8_t> bytes) {
    static constexpr char hex_digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(hex_digits[(b >> 4) & 0x0F]);
        out.push_back(hex_digits[b & 0x0F]);
    }
    return out;
}

std::string to_hex_u32(uint32_t val) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::setw(8) << val;
    return oss.str();
}

std::vector<uint8_t> from_hex(std::string_view hex) {
    std::vector<uint8_t> bytes;
    if (hex.length() % 2 != 0) return bytes;
    bytes.reserve(hex.length() / 2);

    for (size_t i = 0; i < hex.length(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return {};
        }
        bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return bytes;
}

std::optional<uint32_t> parse_uint32(std::string_view str, bool allow_decimal) {
    while (!str.empty() && std::isspace(static_cast<unsigned char>(str.front()))) {
        str.remove_prefix(1);
    }
    while (!str.empty() && std::isspace(static_cast<unsigned char>(str.back()))) {
        str.remove_suffix(1);
    }
    if (str.empty()) return std::nullopt;

    int base = allow_decimal ? 10 : 16;
    if (str.size() >= 2 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        str.remove_prefix(2);
        base = 16;
    }
    if (str.empty()) return std::nullopt;

    uint32_t value = 0;
    const char* end = str.data() + str.size();
    auto [ptr, ec] = std::from_chars(str.data(), end, value, base);
    if (ec != std::errc{} || ptr != end) return std::nullopt;
    return value;
}

// ==============================================================================
// 5. Bitcoin Core Style Logging Helpers
// ==============================================================================

std::string log_timestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf;
    gmtime_r(&time_t_now, &tm_buf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    return std::string(buf);
}

std::string format_difficulty(double diff) {
    if (std::isnan(diff) || std::isinf(diff) || diff <= 0.0) {
        return "0.00";
    }
    std::ostringstream ss;
    if (diff >= 1.0) {
        ss << std::fixed << std::setprecision(2) << diff;
    } else if (diff >= 0.00000001) {
        ss << std::fixed << std::setprecision(8) << diff;
        std::string s = ss.str();
        while (s.size() > 4 && s.back() == '0' && s[s.size() - 2] != '.') {
            s.pop_back();
        }
        return s;
    } else {
        ss << std::defaultfloat << diff;
    }
    return ss.str();
}

std::string format_hashrate(double hashrate_h_s) {
    if (std::isnan(hashrate_h_s) || std::isinf(hashrate_h_s) || hashrate_h_s <= 0.0) {
        return "0.00 H/s";
    }
    const char* units[] = {"H/s", "KH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"};
    int unit_idx = 0;
    double val = hashrate_h_s;
    while (val >= 1000.0 && unit_idx < 6) {
        val /= 1000.0;
        unit_idx++;
    }
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2) << val << " " << units[unit_idx];
    return ss.str();
}

bool parse_hashrate(std::string_view str, uint64_t& out_h_s, std::string& err_msg) {
    while (!str.empty() && std::isspace(static_cast<unsigned char>(str.front()))) {
        str.remove_prefix(1);
    }
    while (!str.empty() && std::isspace(static_cast<unsigned char>(str.back()))) {
        str.remove_suffix(1);
    }
    if (str.empty()) {
        err_msg = "empty hashrate string";
        return false;
    }

    std::string s(str);
    std::string lower_s;
    lower_s.reserve(s.size());
    for (char c : s) {
        lower_s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }

    // Strip optional "/s" or "ps" (e.g. "5th/s" -> "5th")
    if (lower_s.ends_with("/s")) {
        lower_s = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("ps")) {
        lower_s = lower_s.substr(0, lower_s.size() - 2);
    }

    double multiplier = 1.0;
    std::string num_part = lower_s;

    if (lower_s.ends_with("eh")) {
        multiplier = 1e18;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("ph")) {
        multiplier = 1e15;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("th")) {
        multiplier = 1e12;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("gh")) {
        multiplier = 1e9;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("mh")) {
        multiplier = 1e6;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("kh")) {
        multiplier = 1e3;
        num_part = lower_s.substr(0, lower_s.size() - 2);
    } else if (lower_s.ends_with("k")) {
        multiplier = 1e3;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("m")) {
        multiplier = 1e6;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("g")) {
        multiplier = 1e9;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("t")) {
        multiplier = 1e12;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("p")) {
        multiplier = 1e15;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("e")) {
        multiplier = 1e18;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    } else if (lower_s.ends_with("h")) {
        multiplier = 1.0;
        num_part = lower_s.substr(0, lower_s.size() - 1);
    }

    if (num_part.empty()) {
        err_msg = "missing numeric value before suffix";
        return false;
    }

    bool has_dot = false;
    for (char c : num_part) {
        if (c == '.') {
            if (has_dot) {
                err_msg = "multiple decimal points in hashrate: " + std::string(str);
                return false;
            }
            has_dot = true;
        } else if (!std::isdigit(static_cast<unsigned char>(c))) {
            err_msg = "invalid character in hashrate: " + std::string(str);
            return false;
        }
    }

    try {
        double val = std::stod(num_part);
        if (val < 0.0) {
            err_msg = "hashrate cannot be negative";
            return false;
        }
        double total_h_s = val * multiplier;
        out_h_s = static_cast<uint64_t>(std::round(total_h_s));
        return true;
    } catch (...) {
        err_msg = "invalid hashrate value: " + std::string(str);
        return false;
    }
}

std::string format_mining_ticker(
    size_t active_miners,
    size_t active_observers,
    double total_hashrate_h_s,
    double shares_per_sec,
    double reject_pct,
    uint32_t tip_height,
    std::string_view prefix) {

    std::ostringstream oss;
    oss << "[" << prefix << "] " << active_miners << (active_miners == 1 ? " miner" : " miners");
    if (active_observers > 0) {
        oss << " (" << active_observers << (active_observers == 1 ? " observer" : " observers") << ")";
    }
    oss << " online | "
        << format_hashrate(total_hashrate_h_s) << " | "
        << std::fixed << std::setprecision(1) << shares_per_sec << " shares/s ("
        << std::setprecision(2) << reject_pct << "% rejects)";
    if (tip_height > 0) {
        oss << " | tip=" << tip_height;
    }
    return oss.str();
}

size_t default_connection_cap() {
    struct rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY) {
        return 65536;
    }
    const size_t safe_cap = (rl.rlim_cur > 192) ? static_cast<size_t>(rl.rlim_cur - 128) : 64;
    return std::min<size_t>(safe_cap, 65536);
}

} // namespace stratum_local
