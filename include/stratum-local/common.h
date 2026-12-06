#pragma once

#include <atomic>
#include <cstdint>
#include <cstddef>
#include <span>
#include <array>
#include <vector>
#include <string>
#include <string_view>
#include <optional>
#include <list>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <chrono>

#include "stratum-local/job.h"
#include "stratum-local/logging.h"

namespace stratum_local {

// Single-segment Cap'n Proto framing constants (BIP Section 1.1, Appendix A.1, & Security Considerations)
constexpr size_t MAX_FRAME_SIZE = 1024 * 1024; // 1 MiB maximum binary frame and message ceiling
constexpr size_t MAX_WS_JSON_FRAME_SIZE = 4 * 1024 * 1024; // 4 MiB ceiling for hex-encoded JSON WebSocket frames

// Worst-case miner extranonce width (session prefix + ASIC counter). The job's
// graffitiBudget is a global, broadcast-identical bound computed from this width.
constexpr size_t MAX_MINER_EXTRANONCE_LEN = 16;

// Consensus coinbase scriptSig ceiling (2..100 bytes) and maximum operator
// graffiti length: every valid Open Mode coinbase scriptSig requires at least
// 1 byte of scriptSigHead (BIP 34 height push) and 1 byte of minerExtranonce.
constexpr size_t MAX_SCRIPTSIG_LEN = 100;
constexpr size_t MAX_GRAFFITI_LEN = MAX_SCRIPTSIG_LEN - 2;
// Coinbase weight reservation bounds accepted by the node's template request.
constexpr uint32_t MIN_BLOCK_RESERVED_WEIGHT = 2000;
constexpr uint32_t MAX_BLOCK_RESERVED_WEIGHT = 4000000;
// Reservation held while no downstream session reports a need.
constexpr uint32_t DEFAULT_BLOCK_RESERVED_WEIGHT = 8000;

// Bitcoin Core counts the reserved weight against the block header, the
// transaction-count CompactSize, and the coinbase transaction. The usable
// coinbase ceiling is therefore the reservation minus this envelope.
constexpr uint32_t kBlockHeaderWeightWu = 80 * 4;
constexpr uint32_t kMaxTxCountWeightWu = 12; // 3-byte CompactSize: 253..65,535 txs
constexpr uint32_t kCoinbaseEnvelopeWeightWu = kBlockHeaderWeightWu + kMaxTxCountWeightWu;

// Consensus block sigop cost limit (BIP 141) and default coinbase reservation
// matching Bitcoin Core's defaultCoinbaseOutputMaxAdditionalSigops.
constexpr uint32_t MAX_BLOCK_SIGOPS_COST = 80000;
constexpr uint32_t DEFAULT_COINBASE_SIGOPS_COST = 400;

// Scales coinbaseOutputMaxAdditionalSigops with blockReservedWeight so large
// coinbase reservations (e.g. PPLNS multi-payouts with P2PKH outputs at 136 WU
// and 4 sigop cost each) never exceed the template's reserved sigop allowance.
inline uint32_t derive_coinbase_sigops_reserve(uint32_t block_reserved_weight) {
    uint32_t max_cb_wu = (block_reserved_weight > kCoinbaseEnvelopeWeightWu)
        ? (block_reserved_weight - kCoinbaseEnvelopeWeightWu)
        : 0;
    uint64_t p2pkh_bound = (static_cast<uint64_t>(max_cb_wu) / 136ULL + 1ULL) * 4ULL;
    if (p2pkh_bound < DEFAULT_COINBASE_SIGOPS_COST) {
        return DEFAULT_COINBASE_SIGOPS_COST;
    }
    if (p2pkh_bound > MAX_BLOCK_SIGOPS_COST) {
        return MAX_BLOCK_SIGOPS_COST;
    }
    return static_cast<uint32_t>(p2pkh_bound);
}

constexpr size_t MAX_USER_IDENTITY_LEN = 64;
constexpr size_t MAX_SERVER_IDENTITY_LEN = 64;
constexpr size_t MAX_USER_AGENT_LEN = 128;
constexpr size_t MAX_SERVER_AGENT_LEN = 128;
constexpr size_t MAX_REJECT_REASON_LEN = 128;

// ==============================================================================
// 1. LEB128 (7-Bit Continuation Varint) Encoding & Decoding
// ==============================================================================

/**
 * Encodes a 64-bit unsigned integer into 7-bit continuation varint format (LEB128).
 * Consumes 1 byte for values 0..127, 2 bytes for 128..16383, etc.
 *
 * @param val The value to encode.
 * @param out Buffer with capacity of at least 10 bytes.
 * @return Number of bytes written.
 */
size_t encode_varint7(uint64_t val, uint8_t *out);

/**
 * Decodes a 7-bit continuation varint (LEB128) from a byte span.
 *
 * @param in Input byte slice.
 * @param val Output decoded value.
 * @param consumed Output number of bytes consumed from input.
 * @return True on successful decode, false on truncated buffer or integer overflow.
 */
bool decode_varint7(std::span<const uint8_t> in, uint64_t &val, size_t &consumed);

// ==============================================================================
// 2. Cryptographic Hashing (Double SHA-256)
// ==============================================================================

/**
 * Autodetects hardware acceleration features (SHA-NI, AVX2, ARMv8) and initializes
 * the fastest available SHA-256 implementation.
 * @return Diagnostic name of the active implementation.
 */
std::string init_crypto();

/**
 * Computes single SHA-256 hash.
 */
std::array<uint8_t, 32> sha256(std::span<const uint8_t> data);

/**
 * Computes double SHA-256 hash: SHA256(SHA256(data)).
 */
std::array<uint8_t, 32> sha256d(std::span<const uint8_t> data);

/**
 * Computes SHA256d over two concatenated 32-byte hashes (for Merkle trees).
 */
std::array<uint8_t, 32> sha256d_pair(const std::array<uint8_t, 32> &left,
                                     const std::array<uint8_t, 32> &right);

// ==============================================================================
// 3. Consensus Serialization Helpers
// ==============================================================================

/**
 * Encodes a 64-bit integer into Bitcoin CompactSize format.
 */
void write_compact_size(uint64_t val, std::vector<uint8_t>& out);

/**
 * Decodes a Bitcoin CompactSize from a byte span.
 */
bool read_compact_size(std::span<const uint8_t> in, uint64_t& val, size_t& consumed);

/**
 * Returns the encoded byte length of a Bitcoin CompactSize.
 */
inline size_t compact_size_len(uint64_t val) {
    if (val < 253) return 1;
    if (val <= 0xFFFF) return 3;
    if (val <= 0xFFFFFFFF) return 5;
    return 9;
}

/**
 * Returns the extra CompactSize byte length incurred when adding `added_vout_count`
 * outputs on top of `base_vout_count` outputs (e.g. +2 bytes / +8 WU when crossing 253).
 */
inline size_t vout_count_varint_delta_bytes(uint64_t base_vout_count, uint64_t added_vout_count) {
    return compact_size_len(base_vout_count + added_vout_count) - compact_size_len(base_vout_count);
}

/**
 * Computes exact BIP 141 transaction weight (in Weight Units) for a candidate coinbase.
 * Weight = legacy_cb_size * 4 + witness_size
 */
inline size_t compute_coinbase_weight(size_t legacy_cb_size, std::span<const uint8_t> witness_reserved) {
    size_t witness_bytes = 0;
    if (!witness_reserved.empty()) {
        witness_bytes = 2 /* marker + flag */ + 1 /* stack count */ + compact_size_len(witness_reserved.size()) + witness_reserved.size();
    }
    return (legacy_cb_size * 4) + witness_bytes;
}

/**
 * Converts compact nbits to 32-byte difficulty target (LE).
 */
std::array<uint8_t, 32> target_from_nbits(uint32_t nbits);

/**
 * Derives floating-point difficulty from a 32-byte target (LE).
 */
double difficulty_from_target(const std::array<uint8_t, 32>& target);

/**
 * Swaps endianness between legacy SV1 prevhash (8 32-bit big-endian words)
 * and consensus wire order (32 bytes little-endian).
 */
void sv1_prevhash_to_wire(std::span<const uint8_t, 32> sv1_in, std::span<uint8_t, 32> wire_out);
void wire_prevhash_to_sv1(std::span<const uint8_t, 32> wire_in, std::span<uint8_t, 32> sv1_out);

/**
 * Computes Merkle root by folding coinbase txid through intermediate Merkle branches.
 */
std::array<uint8_t, 32> fold_merkle_root(
    const std::array<uint8_t, 32>& cb_txid,
    const std::vector<std::array<uint8_t, 32>>& merkle_path);

/**
 * Serializes candidate legacy coinbase transaction (BIP Section 3.1).
 */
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
    uint32_t coinbase_sequence = 0xFFFFFFFF,
    uint32_t coinbase_lock_time = 0);

/**
 * Appends operator graffiti to a job's template graffiti on Open Mode jobs.
 *
 * The full tag is always kept rather than silently truncated or dropped; any
 * budget or scriptSig violation surfaces as a rejected share. `graffitiBudget`
 * clamps to the remaining worst-case 100-byte scriptSig headroom, and when
 * `appended` is non-null (intermediaries that fold the tag into upstream
 * `SubmitShare.minerGraffiti`), the tag length is also deducted from the
 * upstream `graffitiBudget` and copied into `*appended`. `coinbaseWeightBudget`
 * is reduced by `len(graffiti) * 4` WU.
 *
 * Returns the number of bytes appended.
 */
size_t append_open_mode_graffiti(
    MiningJobData& job,
    std::string_view graffiti,
    std::vector<uint8_t>* appended = nullptr);

/**
 * Reconstructs the complete miner extranonce from a received SubmitShare.minerExtranonce
 * and the session's allocated session_extranonce.
 * If minerExtranonce does not already start with session_extranonce, session_extranonce
 * is prepended.
 */
std::vector<uint8_t> reconstruct_miner_extranonce(
    std::span<const uint8_t> miner_en,
    std::span<const uint8_t> session_extranonce);

/**
 * Serializes extended BIP 141 witness coinbase transaction (BIP Section 3.2).
 */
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
    uint32_t coinbase_sequence = 0xFFFFFFFF,
    uint32_t coinbase_lock_time = 0);

/**
 * Assembles 80-byte candidate block header (BIP Section 3.4).
 */
std::array<uint8_t, 80> assemble_block_header(
    uint32_t version,
    const std::array<uint8_t, 32>& prev_hash,
    const std::array<uint8_t, 32>& merkle_root,
    uint32_t ntime,
    uint32_t nbits,
    uint32_t nonce);

/**
 * Result of Proof-of-Work evaluation pipeline for a share candidate.
 */
struct ValidatedSharePoW {
    std::vector<uint8_t> legacy_coinbase;
    std::array<uint8_t, 32> coinbase_txid{};
    std::array<uint8_t, 32> merkle_root{};
    std::array<uint8_t, 80> header{};
    std::array<uint8_t, 32> header_hash{};
    std::array<uint8_t, 32> net_target{};
    bool block_found{false};
    double share_diff{0.0};
};

/**
 * Parses raw concatenated 32-byte merkle path branches.
 */
std::vector<std::array<uint8_t, 32>> parse_merkle_branches(std::span<const uint8_t> merkle_path_bytes);

/**
 * Evaluates Proof-of-Work pipeline for a share candidate:
 * legacy coinbase assembly -> txid -> merkle root fold -> 80-byte header -> SHA-256d hash -> target check.
 */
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
    uint32_t nonce);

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
    uint32_t nonce);

/**
 * Assembles candidate serialized CBlock for consensus pre-validation.
 */
std::vector<uint8_t> assemble_raw_block(
    const std::array<uint8_t, 80>& header,
    uint64_t total_tx_count,
    const std::vector<uint8_t>& extended_coinbase,
    std::span<const uint8_t> raw_template_block,
    size_t vtx1_offset);

/**
 * Computes validation caching key: SHA256(jobId || sessionExtranonce || minerVouts) (BIP Section 5.1).
 */
std::array<uint8_t, 32> compute_validation_key(
    uint64_t job_id,
    std::span<const uint8_t> session_extranonce,
    std::span<const uint8_t> miner_vouts);

/**
 * Computes invariant payout script validation key: SHA256(scriptPubKeys...).
 * Only hashes the scriptPubKeys, ignoring variable amounts, session IDs, and job IDs.
 */
std::array<uint8_t, 32> compute_payout_script_key(
    std::span<const uint8_t> miner_vouts);

/**
 * Returns true if every instruction in `script` is a well-formed push opcode
 * (`<= OP_16` / `0x60`), matching Bitcoin Core's `CScript::IsPushOnly`.
 */
bool is_push_only_script(std::span<const uint8_t> script);

/**
 * Counts legacy Bitcoin Script sigops (CScript::GetSigOpCount(false)),
 * where OP_CHECKSIG[VERIFY] counts as 1 and OP_CHECKMULTISIG[VERIFY] counts as 20.
 */
uint32_t count_legacy_sigops(std::span<const uint8_t> script);

/**
 * Computes BIP 141 coinbase sigop cost (`GetLegacySigOpCount(coinbase) * 4`) over
 * `vin[0].scriptSig` and all `vout[i].scriptPubKey`s of a serialized legacy coinbase.
 * Returns `std::nullopt` if the serialized coinbase is truncated or malformed.
 */
std::optional<uint32_t> compute_coinbase_sigop_cost(std::span<const uint8_t> legacy_coinbase);

/**
 * Evaluates whether a scriptPubKey conforms to standard Bitcoin address templates
 * (P2WPKH, P2TR, P2WSH, P2PKH, P2SH, or push-only OP_RETURN) and satisfies consensus dust thresholds.
 */
bool is_standard_payout_script(
    std::span<const uint8_t> script,
    uint64_t sats_amount,
    std::string& reject_reason);

/**
 * Validates the serialized minerVouts buffer, checking bounds, individual output dust limits,
 * standard script formats (unless allow_non_standard_payouts is true), and unallocated sats allocation.
 */
bool validate_miner_vouts(
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    uint64_t unallocated_sats,
    bool allow_unallocated,
    bool allow_non_standard_payouts,
    uint64_t& out_total_sats,
    std::string& out_reason,
    std::string& out_detail);



enum class ScriptValidationStatus {
    VALID,
    INVALID,
    PROVISIONALLY_VALID
};

/**
 * Validation cache entry containing consensus validity status and diagnostic reason.
 */
struct ScriptValidationEntry {
    bool valid{true};
    std::string reason;
    ScriptValidationStatus status{ScriptValidationStatus::VALID};
};

/**
 * Classifies whether a validation failure is transient/inconclusive or definitive.
 */
inline bool is_inconclusive_error(const std::string& reason) {
    if (reason.empty()) return false;
    if (reason.find("inconclusive") != std::string::npos) return true;
    if (reason.find("ipc-exception") != std::string::npos) return true;
    if (reason == "not-connected" || reason == "validation-client-disconnected") return true;
    if (reason == "time-too-new") return true;
    return false;
}

/**
 * Thread-safe/caller-synchronized generic LRU cache.
 */
template <typename Key, typename Value>
class LruCache {
public:
    explicit LruCache(size_t capacity = 1000) : m_capacity(capacity) {}

    bool get(const Key& key, Value& value) {
        auto it = m_map.find(key);
        if (it == m_map.end()) return false;
        m_list.splice(m_list.begin(), m_list, it->second);
        value = it->second->second;
        return true;
    }

    bool contains(const Key& key) const {
        return m_map.find(key) != m_map.end();
    }

    void put(const Key& key, Value value) {
        if (m_capacity == 0) return;
        auto it = m_map.find(key);
        if (it != m_map.end()) {
            it->second->second = std::move(value);
            m_list.splice(m_list.begin(), m_list, it->second);
            return;
        }
        if (m_map.size() >= m_capacity) {
            auto last = m_list.end();
            --last;
            m_map.erase(last->first);
            m_list.pop_back();
        }
        m_list.emplace_front(key, std::move(value));
        m_map[key] = m_list.begin();
    }

    void remove(const Key& key) {
        auto it = m_map.find(key);
        if (it != m_map.end()) {
            m_list.erase(it->second);
            m_map.erase(it);
        }
    }

    void clear() {
        m_list.clear();
        m_map.clear();
    }

    size_t size() const { return m_map.size(); }
    size_t capacity() const { return m_capacity; }
    void setCapacity(size_t cap) {
        m_capacity = cap;
        while (m_map.size() > m_capacity && !m_list.empty()) {
            auto last = m_list.end();
            --last;
            m_map.erase(last->first);
            m_list.pop_back();
        }
    }

private:
    size_t m_capacity;
    std::list<std::pair<Key, Value>> m_list;
    std::unordered_map<Key, typename std::list<std::pair<Key, Value>>::iterator> m_map;
};

/**
 * Serializes a block height according to BIP 34 standard script format:
 * [op_push length] [little-endian height bytes]
 * (e.g. height 1 -> 0x01 0x01; height 500000 -> 0x03 0x20 0xa1 0x07)
 */
std::vector<uint8_t> encode_bip34_height(uint32_t height);

/**
 * Decodes the leading BIP 34 block height push from a coinbase scriptSig.
 * Supports OP_0, OP_1..OP_16, and non-negative 1..5 byte CScriptNum pushes.
 * Returns std::nullopt if the prefix is empty, truncated, negative, or not a
 * valid 32-bit BIP 34 height push.
 */
std::optional<uint32_t> decode_bip34_height(std::span<const uint8_t> script_sig);

/**
 * Verifies that a calculated 32-byte header hash meets the target boundary:
 * (hash <= target, both evaluated as 256-bit little-endian integers).
 */
bool check_target(const std::array<uint8_t, 32> &hash,
                  const std::array<uint8_t, 32> &target);

// ==============================================================================
// 4. Hexadecimal Utility Helpers
// ==============================================================================

std::string to_hex(std::span<const uint8_t> bytes);
std::string to_hex_u32(uint32_t val);
std::vector<uint8_t> from_hex(std::string_view hex);

/**
 * Parses an unsigned 32-bit integer from a trimmed string.
 * A "0x"/"0X" prefix forces hexadecimal; otherwise `allow_decimal` selects
 * decimal (true) or hexadecimal (false). Returns nullopt for empty input,
 * invalid digits, or values above 0xFFFFFFFF.
 */
std::optional<uint32_t> parse_uint32(std::string_view str, bool allow_decimal);

// ==============================================================================
// 5. Bitcoin Core Style Logging Helpers
// ==============================================================================

/**
 * Formats current UTC timestamp conforming to Bitcoin Core LogPrintf format:
 * YYYY-MM-DDTHH:MM:SSZ
 */
std::string log_timestamp();

/**
 * Formats difficulty in standard non-scientific fixed-point notation:
 * - For diff >= 1.0: formatted with 2 decimal places (e.g. "1681600.00", "4433.78").
 * - For 0.00000001 <= diff < 1.0: formatted up to 8 decimal places (e.g. "0.00001").
 * - For diff < 1e-8: fallback to default notation.
 */
std::string format_difficulty(double diff);

/**
 * Formats hashrate in standard metric units:
 * EH/s, PH/s, TH/s, GH/s, MH/s, KH/s, H/s
 * e.g. "508.40 GH/s", "1.25 TH/s"
 */
std::string format_hashrate(double hashrate_h_s);

/**
 * Parses hashrate strings with metric suffixes into raw hashes/sec:
 * e.g. "5TH", "500GH", "100MH/s", "50KH", "5000000000"
 */
bool parse_hashrate(std::string_view str, uint64_t& out_h_s, std::string& err_msg);

/**
 * Parses 4-byte network magic from a named preset ("mainnet", "testnet4",
 * "testnet5", "signet", "regtest"), hex ("0xD9B4BEF9", "0xdab5bffa", "fabfb5da"),
 * or decimal string ("3652501241"). Defaults to 0xD9B4BEF9 (Mainnet).
 */
inline bool parse_magic(const std::string& str, uint32_t& magic_out) {
    std::string s = str;
    while (!s.empty() && isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    if (s.empty()) return false;

    std::string lower = s;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "mainnet" || lower == "main") { magic_out = 0xD9B4BEF9; return true; }
    if (lower == "testnet4") { magic_out = 0x283F161C; return true; }
    if (lower == "testnet5") { magic_out = 0x45564946; return true; }
    if (lower == "signet")   { magic_out = 0x40CF030A; return true; }
    if (lower == "regtest")  { magic_out = 0xDAB5BFFA; return true; }

    if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) {
        char* end = nullptr;
        unsigned long val = std::strtoul(s.c_str(), &end, 16);
        if (end != s.c_str() && *end == '\0') {
            magic_out = static_cast<uint32_t>(val);
            return true;
        }
        return false;
    }

    if (s.size() == 8) {
        bool all_hex = true;
        for (char c : s) {
            if (!isxdigit(static_cast<unsigned char>(c))) { all_hex = false; break; }
        }
        if (all_hex) {
            char* end = nullptr;
            unsigned long val = std::strtoul(s.c_str(), &end, 16);
            if (end != s.c_str() && *end == '\0') {
                magic_out = static_cast<uint32_t>(val);
                return true;
            }
        }
    }

    char* end = nullptr;
    unsigned long val = std::strtoul(s.c_str(), &end, 10);
    if (end != s.c_str() && *end == '\0') {
        magic_out = static_cast<uint32_t>(val);
        return true;
    }

    return false;
}

/**
 * Formats a standardized mining telemetry log line:
 * "[MINING] 1 miner (1 observer) online | 1.00 TH/s | 1.0 shares/s (0.00% rejects) | tip=973406"
 */
std::string format_mining_ticker(
    size_t active_miners,
    size_t active_observers,
    double total_hashrate_h_s,
    double shares_per_sec,
    double reject_pct,
    uint32_t tip_height = 0,
    std::string_view prefix = "MINING");

/**
 * State tracker for periodic mining telemetry logging.
 * Any component receiving mining shares (sl-server, sl-pool, sl-router,
 * sl-sv1-listener, sl-sv1-upstream) uses this to emit
 * uniform mining status updates.
 */
class MiningTickerTracker {
public:
    explicit MiningTickerTracker(
        std::chrono::seconds interval = std::chrono::seconds(60),
        std::string prefix = "MINING")
        : m_interval(interval),
          m_prefix(std::move(prefix)),
          m_last_ticker(std::chrono::steady_clock::now()) {}

    void setInterval(std::chrono::seconds interval) { m_interval = interval; }
    void setPrefix(std::string prefix) { m_prefix = std::move(prefix); }

    bool maybeTick(
        size_t active_miners,
        size_t active_observers,
        double total_hashrate_h_s,
        uint64_t total_shares_accepted,
        uint64_t total_shares_rejected,
        uint32_t tip_height = 0,
        double total_difficulty_accepted = 0.0,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {

        if (now - m_last_ticker < m_interval) {
            return false;
        }

        double elapsed_s = std::chrono::duration<double>(now - m_last_ticker).count();
        m_last_ticker = now;

        uint64_t acc_delta = (total_shares_accepted >= m_last_shares_accepted)
            ? (total_shares_accepted - m_last_shares_accepted) : 0;
        uint64_t rej_delta = (total_shares_rejected >= m_last_shares_rejected)
            ? (total_shares_rejected - m_last_shares_rejected) : 0;
        m_last_shares_accepted = total_shares_accepted;
        m_last_shares_rejected = total_shares_rejected;

        (void)total_difficulty_accepted;

        // Skip ticker line entirely if idle (no hashrate and no active share submissions)
        if (total_hashrate_h_s <= 0.0 && acc_delta == 0 && rej_delta == 0) {
            return false;
        }

        double shares_per_sec = static_cast<double>(acc_delta) / (elapsed_s > 0.0 ? elapsed_s : 1.0);
        uint64_t total_delta = acc_delta + rej_delta;
        double rej_pct = (total_delta > 0)
            ? (static_cast<double>(rej_delta) * 100.0 / static_cast<double>(total_delta))
            : 0.0;

        std::string line = format_mining_ticker(
            active_miners, active_observers, total_hashrate_h_s,
            shares_per_sec, rej_pct, tip_height, m_prefix);
        SL_LOG_INFO(line);
        return true;
    }

private:
    std::chrono::seconds m_interval{60};
    std::string m_prefix{"MINING"};
    std::chrono::steady_clock::time_point m_last_ticker;
    uint64_t m_last_shares_accepted{0};
    uint64_t m_last_shares_rejected{0};
    double m_last_difficulty_accepted{0.0};
};

// Connection cap that stays below the soft RLIMIT_NOFILE (rlim_cur - 128, at most 65536).
size_t default_connection_cap();

// Returns true at most once per `interval_sec` seconds (always true on first call when initialized to -1).
inline bool should_log_rate_limited(std::atomic<int64_t>& last_warn_sec, int64_t interval_sec = 5) {
    auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    int64_t prev = last_warn_sec.load(std::memory_order_relaxed);
    return (prev < 0 || now_sec - prev >= interval_sec) &&
           last_warn_sec.compare_exchange_strong(prev, now_sec);
}

/**
 * Duplicate share detector keyed by 32-byte block header hash. The header
 * commits to the previous block, so entries never collide across tips and the
 * filter needs no reset that a submitted share could trigger. Uses a
 * two-generation bounded set so memory stays capped without a full-clear
 * replay window.
 */
class DuplicateShareFilter {
public:
    // 65,536 entries per generation covers the 120s job-retention window up to
    // ~546 shares/s (~5,000 miners at 10s vardiff) while bounding memory.
    explicit DuplicateShareFilter(size_t max_entries_per_gen = 65536)
        : m_max_entries_per_gen(max_entries_per_gen) {}

    // Returns true if inserted (new share), false if duplicate.
    bool checkAndInsert(const std::array<uint8_t, 32>& header_hash) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_current.contains(header_hash) || m_previous.contains(header_hash)) {
            return false;
        }
        if (m_current.size() >= m_max_entries_per_gen) {
            m_previous = std::move(m_current);
            m_current.clear();
        }
        m_current.insert(header_hash);
        return true;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_current.clear();
        m_previous.clear();
    }

private:
    struct HeaderHashHasher {
        size_t operator()(const std::array<uint8_t, 32>& hash) const noexcept {
            return std::hash<std::string_view>{}(
                std::string_view(reinterpret_cast<const char*>(hash.data()), hash.size()));
        }
    };

    size_t m_max_entries_per_gen;
    std::mutex m_mutex;
    std::unordered_set<std::array<uint8_t, 32>, HeaderHashHasher> m_current;
    std::unordered_set<std::array<uint8_t, 32>, HeaderHashHasher> m_previous;
};

} // namespace stratum_local

