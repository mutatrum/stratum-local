#include "stratum-local/validator.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/common.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/logging.h"

#include <sstream>
#include <iomanip>
#include <ctime>

namespace stratum_local {

std::unordered_set<uint32_t> StratumValidator::upsertAndPruneJobs(
    const MiningJobData& job,
    std::chrono::seconds expiry_dur) {

    std::lock_guard<std::mutex> lock(m_mutex);
    auto now_prune = std::chrono::steady_clock::now();
    m_enabled.store(true, std::memory_order_relaxed);
    if (job.prev_hash != m_active_tip_prev_hash) {
        m_stale_tip_job_ids.clear();
        m_superseded_at.clear();
        m_latest_job_id.reset();
        for (const auto& [jid, existing] : m_active_jobs) {
            if (existing.prev_hash != job.prev_hash) {
                m_stale_tip_job_ids.insert(jid);
            }
        }
        m_active_tip_prev_hash = job.prev_hash;
        m_duplicate_shares.clear();
    }
    if (m_latest_job_id.has_value() && *m_latest_job_id != job.job_id) {
        m_superseded_at.try_emplace(*m_latest_job_id, now_prune);
    }
    m_latest_job_id = job.job_id;
    m_superseded_at.erase(job.job_id);
    m_stale_tip_job_ids.erase(job.job_id);
    m_active_jobs[job.job_id] = job;

    for (auto it = m_active_jobs.begin(); it != m_active_jobs.end();) {
        bool is_old_tip = (it->second.prev_hash != m_active_tip_prev_hash);
        auto sup_it = m_superseded_at.find(it->first);
        bool is_expired =
            (sup_it != m_superseded_at.end()) && (now_prune - sup_it->second > expiry_dur);
        bool is_latest  = (it->first == job.job_id);

        if (is_old_tip || (is_expired && !is_latest)) {
            m_superseded_at.erase(it->first);
            it = m_active_jobs.erase(it);
        } else {
            ++it;
        }
    }

    std::unordered_set<uint32_t> keep_ids;
    for (const auto& [jid, _] : m_active_jobs) {
        keep_ids.insert(jid);
    }
    return keep_ids;
}

void StratumValidator::clearJobs() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_active_jobs.clear();
    m_superseded_at.clear();
    m_latest_job_id.reset();
    m_stale_tip_job_ids.clear();
    m_duplicate_shares.clear();
}

std::optional<MiningJobData> StratumValidator::getJob(uint32_t job_id) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_active_jobs.find(job_id);
    if (it == m_active_jobs.end()) {
        return std::nullopt;
    }
    return it->second;
}

void StratumValidator::logShareReject(
    uint32_t share_id,
    const std::string& user_identity,
    const std::string& reason,
    const std::string& detail) {

    static thread_local uint32_t s_thread_reject_count = 0;
    static thread_local auto s_last_reject_log = std::chrono::steady_clock::time_point{};
    auto r_now = std::chrono::steady_clock::now();
    s_thread_reject_count++;
    bool should_warn = true;
    if (s_last_reject_log != std::chrono::steady_clock::time_point{}) {
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(r_now - s_last_reject_log).count();
        if (elapsed_ms < 200 && s_thread_reject_count > 5) {
            should_warn = false;
        } else if (elapsed_ms >= 1000) {
            s_thread_reject_count = 0;
            s_last_reject_log = r_now;
        }
    } else {
        s_last_reject_log = r_now;
    }

    std::ostringstream ss;
    ss << "[SHARE REJECT] share=" << static_cast<unsigned int>(share_id)
       << " worker=" << sanitize_log_field(user_identity)
       << " reason=" << reason;
    if (!detail.empty()) {
        ss << " (" << detail << ")";
    }
    if (should_warn) {
        SL_LOG_WARN(ss.str());
    } else {
        SL_LOG_DEBUG(ss.str() << " (suppressed flood)");
    }
}

CoreShareValidationResult validate_share_core(
    const stratum::capnp::SubmitShare::Reader& share,
    const MiningJobData& job,
    std::span<const uint8_t> session_extranonce,
    ClientSession* session,
    const CoreShareValidationOptions& opts) {

    CoreShareValidationResult out;
    auto reject = [&](const std::string& reason, const std::string& detail = "") -> CoreShareValidationResult {
        out.valid = false;
        out.reason = reason;
        out.detail = detail;
        return out;
    };

    // A job must declare 0 (Open Mode) or a consensus-valid exact length (2..100).
    if (job.script_sig_len == 1 || job.script_sig_len > 100) {
        return reject("invalid-scriptsig-length",
                      "job.scriptSigLen=" + std::to_string(job.script_sig_len) + " (must be 0 or 2..100)");
    }

    // 1. Miner Extranonce & Session Prefix
    auto en_capnp = share.getMinerExtranonce();
    std::span<const uint8_t> miner_extranonce(
        reinterpret_cast<const uint8_t*>(en_capnp.begin()), en_capnp.size());

    if (miner_extranonce.empty() || miner_extranonce.size() > MAX_MINER_EXTRANONCE_LEN) {
        return reject("invalid-extranonce-prefix",
                      "len=" + std::to_string(miner_extranonce.size()) + " (must be 1..16)");
    }

    if (!session_extranonce.empty()) {
        if (miner_extranonce.size() < session_extranonce.size() ||
            !std::equal(session_extranonce.begin(), session_extranonce.end(), miner_extranonce.begin())) {
            return reject("invalid-extranonce-prefix");
        }
    }
    out.miner_extranonce.assign(miner_extranonce.begin(), miner_extranonce.end());

    // 2. Miner Graffiti & ScriptSig Length
    auto graffiti_capnp = share.getMinerGraffiti();
    std::span<const uint8_t> miner_graffiti(
        reinterpret_cast<const uint8_t*>(graffiti_capnp.begin()), graffiti_capnp.size());
    const uint8_t effective_graffiti_budget = (job.script_sig_len == 0) ? job.graffiti_budget : 0;
    if (miner_graffiti.size() > effective_graffiti_budget) {
        return reject("graffiti-budget-exceeded",
                      "len=" + std::to_string(miner_graffiti.size()) +
                      " budget=" + std::to_string(effective_graffiti_budget));
    }

    const size_t script_sig_len = job.script_sig_head.size()
                                + miner_extranonce.size()
                                + job.template_graffiti.size()
                                + miner_graffiti.size()
                                + job.script_sig_tail.size();

    if (job.script_sig_len == 0) {
        if (script_sig_len < 2 || script_sig_len > 100) {
            return reject("invalid-scriptsig-length",
                          "len=" + std::to_string(script_sig_len) + " (must be 2..100)");
        }
    } else if (script_sig_len != job.script_sig_len) {
        return reject("invalid-scriptsig-length",
                      "len=" + std::to_string(script_sig_len) +
                      " expected=" + std::to_string(job.script_sig_len));
    }

    // 3. Version Rolling Mask & Timestamp Policy (BIP Sections 2.2 & 2.4)
    out.resolved_version = share.getVersion();
    if (((out.resolved_version ^ job.version) & ~job.version_rolling_mask) != 0) {
        return reject("invalid-version-mask");
    }

    out.resolved_ntime = share.getNtime();
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    if (out.resolved_ntime < job.ntime) {
        return reject("time-too-old",
                      "ntime=" + std::to_string(out.resolved_ntime) +
                      " min=" + std::to_string(job.ntime));
    }
    if (out.resolved_ntime > now + 7200) {
        return reject("time-too-new",
                      "ntime=" + std::to_string(out.resolved_ntime) +
                      " max=" + std::to_string(now + 7200));
    }
    if (job.max_ntime != 0 && out.resolved_ntime > job.max_ntime) {
        return reject("time-too-new",
                      "ntime=" + std::to_string(out.resolved_ntime) +
                      " max_for_bits=" + std::to_string(job.max_ntime));
    }

    // 4. Miner Payout Outputs (with per-session SHA-256 caching)
    const uint16_t miner_vout_count = share.getMinerVoutCount();
    auto miner_vouts_capnp = share.getMinerVouts();
    std::span<const uint8_t> miner_vouts(
        reinterpret_cast<const uint8_t*>(miner_vouts_capnp.begin()), miner_vouts_capnp.size());
    if (miner_vout_count == 0 && miner_vouts.empty() && job.template_vout_count == 0) {
        return reject("empty-coinbase-vouts",
                      "templateVoutCount + minerVoutCount must be at least 1");
    }
    const uint64_t unallocated_reward = job.unallocated_sats;

    bool payout_cached = false;
    uint64_t payout_total_sats = 0;
    std::array<uint8_t, 32> current_payout_hash{};
    if (session != nullptr) {
        current_payout_hash = sha256(miner_vouts);
        if (session->lookupCachedPayout(current_payout_hash, miner_vout_count, payout_total_sats)) {
            if (payout_total_sats > unallocated_reward) {
                return reject("reward-overclaim",
                              "claimed=" + std::to_string(payout_total_sats) +
                              " available=" + std::to_string(unallocated_reward) + " sats");
            }
            if (!opts.allow_unallocated && payout_total_sats < unallocated_reward) {
                return reject("unallocated-funds-prohibited",
                              "claimed=" + std::to_string(payout_total_sats) +
                              " available=" + std::to_string(unallocated_reward) + " sats");
            }
            payout_cached = true;
        }
    }

    if (!payout_cached) {
        std::string err_reason;
        std::string err_detail;
        if (!validate_miner_vouts(miner_vouts, miner_vout_count, unallocated_reward,
                                  opts.allow_unallocated, opts.allow_non_standard_payouts,
                                  payout_total_sats, err_reason, err_detail)) {
            return reject(err_reason, err_detail);
        }
        if (session != nullptr) {
            session->recordCachedPayout(current_payout_hash, miner_vout_count, payout_total_sats);
        }
    }
    out.payout_total_sats = payout_total_sats;

    // 5. Candidate Legacy Coinbase, Merkle Root, Header & PoW
    out.pow = evaluate_share_pow(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        miner_extranonce,
        job.template_graffiti,
        miner_graffiti,
        miner_vouts,
        miner_vout_count,
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time,
        job.merkle_path,
        out.resolved_version,
        job.prev_hash,
        out.resolved_ntime,
        job.nbits,
        share.getNonce()
    );

    // 6. BIP 141 Coinbase Weight Budget & Ceiling (BIP Section 4.3)
    const std::span<const uint8_t> witness_reserved = job.root_context.has_value()
        ? std::span<const uint8_t>(job.root_context->witness_reserved)
        : std::span<const uint8_t>{};
    const size_t cb_weight = compute_coinbase_weight(out.pow.legacy_coinbase.size(), witness_reserved);
    out.coinbase_weight = static_cast<uint32_t>(cb_weight);

    const size_t vout_varint_delta = vout_count_varint_delta_bytes(job.template_vout_count, miner_vout_count);
    const size_t miner_additions_bytes =
        miner_extranonce.size() + miner_graffiti.size() + miner_vouts.size() + vout_varint_delta;
    const size_t miner_additions_wu = miner_additions_bytes * 4;
    if (miner_additions_wu > job.coinbase_weight_budget) {
        return reject("coinbase-weight-exceeded",
                      "additions_weight=" + std::to_string(miner_additions_wu) +
                      " budget=" + std::to_string(job.coinbase_weight_budget));
    }

    if (opts.enforce_default_max_cb_weight) {
        const uint32_t effective_max_cb_weight =
            (job.root_context.has_value() && job.root_context->max_coinbase_weight > 0)
                ? job.root_context->max_coinbase_weight
                : DEFAULT_BLOCK_RESERVED_WEIGHT - kCoinbaseEnvelopeWeightWu;
        if (cb_weight > effective_max_cb_weight) {
            return reject("coinbase-weight-exceeded",
                          "weight=" + std::to_string(cb_weight) +
                          " max=" + std::to_string(effective_max_cb_weight));
        }
    }

    // 7. Legacy Coinbase Sigop Reserve (Security Considerations Section 3)
    auto cb_sigops_cost = compute_coinbase_sigop_cost(out.pow.legacy_coinbase);
    if (!cb_sigops_cost.has_value()) {
        return reject("malformed-payout-output", "malformed candidate coinbase serialization");
    }
    uint32_t effective_max_sigops_cost = DEFAULT_COINBASE_SIGOPS_COST;
    if (job.root_context.has_value() && job.root_context->max_coinbase_sigops_cost > 0) {
        effective_max_sigops_cost = job.root_context->max_coinbase_sigops_cost;
    } else if (job.root_context.has_value() && job.root_context->max_coinbase_weight > 0) {
        effective_max_sigops_cost = derive_coinbase_sigops_reserve(
            job.root_context->max_coinbase_weight + kCoinbaseEnvelopeWeightWu);
    } else {
        // Unpacked wire job (no root_context): derive the implied node reservation
        // from base coinbase weight + remaining coinbaseWeightBudget + block envelope.
        const uint64_t base_cb_wu = (cb_weight > miner_additions_wu)
            ? (cb_weight - miner_additions_wu) : 0;
        const uint64_t implied_reserve =
            base_cb_wu + 36ULL + job.coinbase_weight_budget + kCoinbaseEnvelopeWeightWu;
        const uint32_t clamped_reserve = (implied_reserve > MAX_BLOCK_RESERVED_WEIGHT)
            ? MAX_BLOCK_RESERVED_WEIGHT
            : static_cast<uint32_t>(implied_reserve);
        effective_max_sigops_cost = derive_coinbase_sigops_reserve(clamped_reserve);
    }
    if (*cb_sigops_cost > effective_max_sigops_cost) {
        return reject("coinbase-sigops-exceeded",
                      "sigops_cost=" + std::to_string(*cb_sigops_cost) +
                      " max=" + std::to_string(effective_max_sigops_cost));
    }

    out.valid = true;
    return out;
}

ValidatedShare StratumValidator::validateShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::span<const uint8_t> session_extranonce,
    const std::array<uint8_t, 32>& session_target,
    VardiffSessionState* vardiff_state,
    const std::shared_ptr<VardiffEngine>& vardiff,
    uint64_t max_hashrate_override,
    ClientSession* session) {

    ValidatedShare out;
    auto reject = [&](stratum::capnp::ShareStatus status, const std::string& reason, const std::string& detail = "") -> ValidatedShare {
        out.status = status;
        out.reason = reason;
        out.detail = detail;
        return out;
    };

    // 1. Job Lookup & Tip Freshness
    uint32_t job_id = share.getJobId();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_active_jobs.find(job_id);
        if (it == m_active_jobs.end()) {
            const char* stale_reason = m_stale_tip_job_ids.contains(job_id)
                ? "stale-prevhash"
                : "stale-job";
            return reject(stratum::capnp::ShareStatus::STALE, stale_reason, "job=" + std::to_string(job_id));
        }
        if (it->second.prev_hash != m_active_tip_prev_hash) {
            return reject(stratum::capnp::ShareStatus::STALE, "stale-prevhash", "job=" + std::to_string(job_id));
        }
        if (m_max_job_age.count() > 0 && it->second.created_at != std::chrono::steady_clock::time_point{}) {
            auto age = std::chrono::steady_clock::now() - it->second.created_at;
            if (age > m_max_job_age) {
                return reject(stratum::capnp::ShareStatus::STALE, "stale-job",
                              "job=" + std::to_string(job_id) + " expired");
            }
        }
        out.job = it->second;
    }
    const auto& job = out.job;

    // 2-4. Shared Core Share Validation (Extranonce, Graffiti, Mask, nTime, Payouts, PoW, Weight, Sigops)
    CoreShareValidationOptions core_opts;
    core_opts.allow_unallocated = m_allow_unallocated;
    core_opts.allow_non_standard_payouts = m_allow_non_standard_payouts;
    core_opts.enforce_default_max_cb_weight = true;

    auto core = validate_share_core(share, job, session_extranonce, session, core_opts);
    out.payout_total_sats = core.payout_total_sats;
    out.coinbase_weight = core.coinbase_weight;

    auto evaluate_pow_target = [&](const std::array<uint8_t, 32>& header_hash,
                                   const std::array<uint8_t, 32>& net_target,
                                   double& effective_target_diff,
                                   bool& stale_target) -> bool {
        stale_target = false;
        if (vardiff && vardiff_state) {
            auto res = VardiffEngine::resolveShareTarget(
                *vardiff_state, share.getTargetId(), header_hash, net_target);
            if (res.status == ShareTargetStatus::STALE_TARGET) {
                stale_target = true;
                return false;
            }
            effective_target_diff = res.target_diff;
            return res.status == ShareTargetStatus::ACCEPTED;
        }
        effective_target_diff = difficulty_from_target(session_target);
        return check_target(header_hash, session_target) || check_target(header_hash, net_target);
    };

    if (!core.valid) {
        if (core.reason == "coinbase-weight-exceeded" &&
            session != nullptr && m_observed_coinbase_weight_cb && core.coinbase_weight > 0) {
            double ignored_diff = 1.0;
            bool ignored_stale = false;
            if (evaluate_pow_target(core.pow.header_hash, core.pow.net_target, ignored_diff, ignored_stale) ||
                check_target(core.pow.header_hash, core.pow.net_target)) {
                m_observed_coinbase_weight_cb(session->session_id, core.coinbase_weight);
            }
        }
        return reject(stratum::capnp::ShareStatus::REJECTED, core.reason, core.detail);
    }

    auto graffiti_capnp = share.getMinerGraffiti();
    std::span<const uint8_t> miner_graffiti(
        reinterpret_cast<const uint8_t*>(graffiti_capnp.begin()), graffiti_capnp.size());
    uint16_t miner_vout_count = share.getMinerVoutCount();
    auto miner_vouts_capnp = share.getMinerVouts();
    std::span<const uint8_t> miner_vouts(
        reinterpret_cast<const uint8_t*>(miner_vouts_capnp.begin()), miner_vouts_capnp.size());
    std::span<const uint8_t> miner_extranonce(core.miner_extranonce);

    // 5. Assemble 80-Byte Block Header and Verify SHA-256d Proof-of-Work
    out.header = core.pow.header;
    out.header_hash = core.pow.header_hash;
    out.net_target = core.pow.net_target;

    double effective_target_diff = 1.0;
    bool stale_target = false;
    bool meets_worker = evaluate_pow_target(out.header_hash, out.net_target, effective_target_diff, stale_target);
    if (stale_target) {
        return reject(stratum::capnp::ShareStatus::STALE, "stale-target",
                      "targetId=" + std::to_string(static_cast<unsigned int>(share.getTargetId())));
    }
    out.meets_network = check_target(out.header_hash, out.net_target);
    out.share_diff = difficulty_from_target(out.header_hash);
    out.target_diff = effective_target_diff;

    if (!meets_worker && !out.meets_network) {
        double net_diff = difficulty_from_target(out.net_target);
        double pow_cutoff = (net_diff < 1.0 && net_diff > 0.0)
            ? std::min(m_min_difficulty, net_diff * 0.1)
            : m_min_difficulty;
        if (out.share_diff < pow_cutoff) {
            return reject(stratum::capnp::ShareStatus::REJECTED, "pow-failure",
                          "share_diff=" + format_difficulty(out.share_diff) + " < " + format_difficulty(pow_cutoff) + " cut-off");
        }
        return reject(stratum::capnp::ShareStatus::REJECTED, "low-difficulty",
                      "share_diff=" + format_difficulty(out.share_diff) + " < target=" + format_difficulty(out.target_diff));
    }

    if (session != nullptr && m_observed_coinbase_weight_cb && out.coinbase_weight > 0) {
        m_observed_coinbase_weight_cb(session->session_id, out.coinbase_weight);
    }

    uint64_t effective_max_hashrate = (max_hashrate_override > 0) ? max_hashrate_override : m_max_hashrate;
    if (effective_max_hashrate > 0 && vardiff && vardiff_state) {
        double current_rate = vardiff->getEstimatedHashrate(*vardiff_state);
        if (current_rate > static_cast<double>(effective_max_hashrate) * 1.30 && vardiff_state->total_shares_accepted >= 4) {
            return reject(stratum::capnp::ShareStatus::REJECTED, "hashrate-exceeds-pool-cap",
                          "estimated_rate=" + format_hashrate(current_rate) +
                          " > cap=" + format_hashrate(static_cast<double>(effective_max_hashrate)));
        }
    }

    // 6. Per-Tip Duplicate Share Detection
    {
        bool on_active_tip = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            on_active_tip = (job.prev_hash == m_active_tip_prev_hash);
        }
        if (on_active_tip && !m_duplicate_shares.checkAndInsert(out.header_hash)) {
            return reject(stratum::capnp::ShareStatus::REJECTED, "duplicate", "duplicate header hash");
        }
    }

    const std::span<const uint8_t> witness_reserved = job.root_context.has_value()
        ? std::span<const uint8_t>(job.root_context->witness_reserved)
        : std::span<const uint8_t>{};
    out.extended_cb = assemble_extended_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        miner_extranonce,
        job.template_graffiti,
        miner_graffiti,
        miner_vouts,
        miner_vout_count,
        job.template_vouts,
        job.template_vout_count,
        witness_reserved,
        job.coinbase_sequence,
        job.coinbase_lock_time
    );

    out.status = stratum::capnp::ShareStatus::ACCEPTED;
    out.reason = "";
    return out;
}


} // namespace stratum_local
