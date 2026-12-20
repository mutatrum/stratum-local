#pragma once

#include "stratum-local/common.h"
#include "stratum-local/job.h"
#include "stratum-local/vardiff.h"
#include "proto/stratum.capnp.h"

#include <atomic>
#include <mutex>
#include <map>
#include <unordered_set>
#include <string>
#include <array>
#include <vector>
#include <memory>
#include <optional>
#include <chrono>
#include <functional>

namespace stratum_local {

struct ClientSession;

struct ValidatedShare {
    stratum::capnp::ShareStatus status{stratum::capnp::ShareStatus::ACCEPTED};
    std::string reason{""};
    std::string detail;
    MiningJobData job;
    std::array<uint8_t, 80> header{};
    std::array<uint8_t, 32> header_hash{};
    std::array<uint8_t, 32> net_target{};
    std::vector<uint8_t> extended_cb;
    bool meets_network{false};
    double share_diff{0.0};
    double target_diff{0.0};
    uint64_t payout_total_sats{0};
    // Absolute BIP 141 weight of the assembled coinbase, present on every share
    // that reaches coinbase assembly, including weight or PoW rejections.
    uint32_t coinbase_weight{0};
};

// Shared protocol-level share validation options used by both StratumValidator
// (root server) and evaluate_intermediary_share (sl-router, sl-pool, sl-tag).
struct CoreShareValidationOptions {
    bool allow_unallocated{false};
    bool allow_non_standard_payouts{false};
    // Root servers enforce root_context->max_coinbase_weight (or DEFAULT_BLOCK_RESERVED_WEIGHT - 332 WU).
    // Intermediaries do not receive blockReservedWeight over the wire (root_context is nullopt)
    // and enforce coinbaseWeightBudget (plus root_context->max_coinbase_weight only if explicitly populated).
    bool enforce_default_max_cb_weight{true};
};

struct CoreShareValidationResult {
    bool valid{false};
    std::string reason;
    std::string detail;
    uint32_t resolved_version{0};
    uint32_t resolved_ntime{0};
    std::vector<uint8_t> miner_extranonce;
    uint64_t payout_total_sats{0};
    uint32_t coinbase_weight{0};
    ValidatedSharePoW pow;
};

// Validates share structure, sessionExtranonce prefix, scriptSig/graffiti budgets,
// versionRollingMask, ntime bounds, minerVouts (with per-session caching),
// candidate coinbase & Merkle root PoW, BIP 141 weight budget, and coinbase sigops.
CoreShareValidationResult validate_share_core(
    const stratum::capnp::SubmitShare::Reader& share,
    const MiningJobData& job,
    std::span<const uint8_t> session_extranonce,
    ClientSession* session,
    const CoreShareValidationOptions& opts);

// Thread-safe 6-layer protocol share validator & active job registry (BIP Sections 3 & 5)
class StratumValidator {
public:
    StratumValidator() = default;

    void setEnabled(bool enabled) { m_enabled.store(enabled, std::memory_order_relaxed); }
    bool isEnabled() const { return m_enabled.load(std::memory_order_relaxed); }

    void setAllowUnallocated(bool allow) { m_allow_unallocated = allow; }
    bool getAllowUnallocated() const { return m_allow_unallocated; }

    void setAllowNonStandardPayouts(bool allow) { m_allow_non_standard_payouts = allow; }
    bool getAllowNonStandardPayouts() const { return m_allow_non_standard_payouts; }

    // Deprecated alias for setAllowNonStandardPayouts
    void setAllowCustomPayouts(bool allow) { setAllowNonStandardPayouts(allow); }
    bool getAllowCustomPayouts() const { return getAllowNonStandardPayouts(); }

    void setMinDifficulty(double min_diff) { m_min_difficulty = min_diff; }
    double getMinDifficulty() const { return m_min_difficulty; }

    void setMaxHashrate(uint64_t max_hashrate) { m_max_hashrate = max_hashrate; }
    uint64_t getMaxHashrate() const { return m_max_hashrate; }

    // Hard maximum age for accepting shares on any job, including the latest job.
    // Prevents accepting stale work indefinitely if the template source stalls.
    // Set to 0s to disable.
    void setMaxJobAge(std::chrono::seconds max_age) { m_max_job_age = max_age; }
    std::chrono::seconds getMaxJobAge() const { return m_max_job_age; }

    // Reports the measured coinbase weight of every share that reaches coinbase
    // assembly. The server uses it as a per-session floor on the block
    // reservation so an under-reported need cannot shrink the reservation below
    // the coinbase a session actually builds.
    using ObservedCoinbaseWeightCallback =
        std::function<void(uint32_t session_id, uint32_t coinbase_weight)>;
    void setObservedCoinbaseWeightCallback(ObservedCoinbaseWeightCallback cb) {
        m_observed_coinbase_weight_cb = std::move(cb);
    }

    // Register or update an active job and prune expired/old-tip jobs.
    // Clears the per-tip duplicate share set whenever prev_hash advances.
    std::unordered_set<uint32_t> upsertAndPruneJobs(
        const MiningJobData& job,
        std::chrono::seconds expiry_dur = std::chrono::seconds(180));

    void clearJobs();
    std::optional<MiningJobData> getJob(uint32_t job_id) const;

    // Execute the 6-layer protocol share validation pipeline:
    //   1. Job Lookup & Tip Freshness
    //   2. Header & Bounds (minerExtranonce prefix & scriptSig bounds, minerGraffiti budget, BIP 323 mask, nTime)
    //   3. Payout Structural & Budget Checks
    //   4. Coinbase & Merkle Root Reconstruction + BIP 141 Weight Checks
    //   5. 80-Byte Block Header & SHA-256d Target Check (+ Pool Hashrate Cap)
    //   6. Per-Tip Duplicate Share Detection
    ValidatedShare validateShare(
        const stratum::capnp::SubmitShare::Reader& share,
        std::span<const uint8_t> session_extranonce,
        const std::array<uint8_t, 32>& session_target,
        VardiffSessionState* vardiff_state,
        const std::shared_ptr<VardiffEngine>& vardiff,
        uint64_t max_hashrate_override = 0,
        ClientSession* session = nullptr);


    void recordAcceptedShare() { m_total_shares_accepted.fetch_add(1, std::memory_order_relaxed); }
    void recordRejectedShare() { m_total_shares_rejected.fetch_add(1, std::memory_order_relaxed); }
    uint64_t totalSharesAccepted() const { return m_total_shares_accepted.load(std::memory_order_relaxed); }
    uint64_t totalSharesRejected() const { return m_total_shares_rejected.load(std::memory_order_relaxed); }

    static void logShareReject(
        uint32_t share_id,
        const std::string& user_identity,
        const std::string& reason,
        const std::string& detail = "");

private:
    std::atomic<bool> m_enabled{false};
    bool m_allow_unallocated{false};
    bool m_allow_non_standard_payouts{false};
    double m_min_difficulty{1.0};
    uint64_t m_max_hashrate{0};
    std::chrono::seconds m_max_job_age{std::chrono::seconds(180)};

    mutable std::mutex m_mutex;
    std::map<uint32_t, MiningJobData> m_active_jobs;
    std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> m_superseded_at;
    std::optional<uint32_t> m_latest_job_id;
    std::unordered_set<uint32_t> m_stale_tip_job_ids;
    std::array<uint8_t, 32> m_active_tip_prev_hash{};
    DuplicateShareFilter m_duplicate_shares;

    std::atomic<uint64_t> m_total_shares_accepted{0};
    std::atomic<uint64_t> m_total_shares_rejected{0};
    ObservedCoinbaseWeightCallback m_observed_coinbase_weight_cb;
};

} // namespace stratum_local
