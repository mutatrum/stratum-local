#pragma once

#include "stratum-local/common.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/framing.h"
#include "stratum-local/job.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/upstream_connection.h"
#include "stratum-local/upstream_share_tracker.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <kj/async-io.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace stratum_local {

/**
 * Shared downstream server callback bundle for Stratum-Local intermediaries
 * (e.g., StratumRouter and StratumPool).
 */
struct IntermediaryDownstreamCallbacks {
    StratumServer::RegisterCallback on_register;
    StratumServer::CustomJobProvider on_get_job;
    StratumServer::DisconnectCallback on_disconnect;
    StratumServer::AsyncShareCallback on_share;
};

/**
 * Allocates, initializes, and wires callbacks on a downstream StratumTcpServer.
 */
std::unique_ptr<StratumTcpServer> create_intermediary_downstream_server(
    uint16_t port,
    const ServerInitOptions& init_opts,
    IntermediaryDownstreamCallbacks callbacks);

/**
 * Binds all endpoints in `listen_endpoints`, appends their ConnectionReceivers to
 * `receiver_slots`, logs `[NET] Listening` for each, and runs `runServerAcceptLoop`
 * concurrently across all bound listeners.
 */
kj::Promise<void> listen_intermediary_downstreams(
    kj::AsyncIoContext& context,
    const std::vector<Endpoint>& listen_endpoints,
    std::vector<kj::Own<kj::ConnectionReceiver>>& receiver_slots,
    StratumTcpServer& server,
    kj::TaskSet* tasks = nullptr,
    bool reuse_port = false);

/**
 * Common per-upstream session state shared by StratumRouter and StratumPool.
 */
struct IntermediaryUpstreamPeer {
    std::unique_ptr<UpstreamConnection> connection;
    std::string server_identity;
    std::string server_agent;
    uint32_t network_magic{0};
    std::vector<uint8_t> session_extranonce;
    std::array<uint8_t, 32> upstream_target{target_from_difficulty(1.0)};
    uint8_t upstream_target_id{0};
    bool has_upstream_target{false};

    bool isConnected() const { return connection && connection->isConnected(); }
    bool isStreamOpen() const { return connection && connection->isStreamOpen(); }

    std::string displayName(std::string_view fallback) const {
        return !server_identity.empty() ? server_identity : std::string(fallback);
    }

    void resetBeforeConnect() {
        has_upstream_target = false;
        upstream_target = target_from_difficulty(1.0);
        upstream_target_id = 0;
    }

    void applyRegistration(UpstreamSessionInfo info) {
        server_identity = std::move(info.server_identity);
        server_agent = std::move(info.server_agent);
        network_magic = info.network_magic;
        session_extranonce = std::move(info.session_extranonce);
    }

    void applySetTarget(const stratum::capnp::SetTarget::Reader& st, std::string_view peer_name);

    void resetOnDisconnect() {
        session_extranonce.clear();
        has_upstream_target = false;
        upstream_target_id = 0;
    }

    kj::Promise<void> runMessageLoop(
        kj::AsyncIoStream& stream,
        std::string_view peer_name,
        const std::atomic<bool>& running,
        std::function<void(const stratum::capnp::StratumMessage::Reader&)> on_message) const;
};

/**
 * Thread-safe FIFO-bounded job lookup cache supporting optional per-group eviction windows
 * (e.g., 64 jobs per upstream in StratumRouter, or 64 jobs in group 0 in StratumPool).
 */
template <typename Entry>
class BoundedJobCache {
public:
    static constexpr size_t kDefaultMaxPerGroup = 64;

    explicit BoundedJobCache(size_t max_per_group = kDefaultMaxPerGroup)
        : m_max_per_group(max_per_group > 0 ? max_per_group : 1) {}

    uint32_t allocateJobId() {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint32_t id = m_next_job_id++;
        if (m_next_job_id == 0) {
            m_next_job_id = 1;
        }
        return id;
    }

    void insert(uint32_t job_id, Entry entry, size_t group = 0) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stale_tip_job_ids.erase(job_id);
        if (m_entries.contains(job_id)) {
            for (auto& [grp, hist] : m_group_history) {
                (void)grp;
                hist.erase(std::remove(hist.begin(), hist.end(), job_id), hist.end());
            }
        }
        m_entries[job_id] = std::move(entry);
        auto& history = m_group_history[group];
        history.push_back(job_id);
        while (history.size() > m_max_per_group) {
            uint32_t expired = history.front();
            history.pop_front();
            m_entries.erase(expired);
        }
    }

    // Tracks the active chain tip per group. When prev_hash changes for group,
    // evicts all prior-tip entries in that group and marks them stale-prevhash.
    void updateTip(const std::array<uint8_t, 32>& prev_hash, size_t group = 0) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto tip_it = m_group_tip.find(group);
        if (tip_it != m_group_tip.end() && tip_it->second != prev_hash) {
            auto hit = m_group_history.find(group);
            if (hit != m_group_history.end()) {
                for (uint32_t old_id : hit->second) {
                    m_entries.erase(old_id);
                    if (m_stale_tip_job_ids.insert(old_id).second) {
                        m_stale_tip_order.push_back(old_id);
                        while (m_stale_tip_order.size() > kMaxStaleTipIds) {
                            uint32_t drop_id = m_stale_tip_order.front();
                            m_stale_tip_order.pop_front();
                            m_stale_tip_job_ids.erase(drop_id);
                        }
                    }
                }
                hit->second.clear();
            }
        }
        m_group_tip[group] = prev_hash;
    }

    bool isStaleTip(uint32_t job_id) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_stale_tip_job_ids.contains(job_id);
    }

    std::optional<Entry> find(uint32_t job_id) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_entries.find(job_id);
        if (it == m_entries.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    void clearGroup(size_t group) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto hit = m_group_history.find(group);
        if (hit != m_group_history.end()) {
            for (uint32_t id : hit->second) {
                m_entries.erase(id);
            }
            hit->second.clear();
        }
        m_group_tip.erase(group);
    }

    template <typename Pred>
    void eraseIf(Pred&& pred) {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_entries.begin(); it != m_entries.end();) {
            if (pred(it->second)) {
                it = m_entries.erase(it);
            } else {
                ++it;
            }
        }
        for (auto& [group, history] : m_group_history) {
            (void)group;
            history.erase(
                std::remove_if(history.begin(), history.end(),
                               [this](uint32_t id) { return !m_entries.contains(id); }),
                history.end());
        }
    }

    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_entries.clear();
        m_group_history.clear();
        m_group_tip.clear();
        m_stale_tip_job_ids.clear();
        m_stale_tip_order.clear();
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_entries.size();
    }

private:
    static constexpr size_t kMaxStaleTipIds = 256;

    size_t m_max_per_group;
    mutable std::mutex m_mutex;
    uint32_t m_next_job_id{1};
    std::unordered_map<uint32_t, Entry> m_entries;
    std::unordered_map<size_t, std::deque<uint32_t>> m_group_history;
    std::unordered_map<size_t, std::array<uint8_t, 32>> m_group_tip;
    std::unordered_set<uint32_t> m_stale_tip_job_ids;
    std::deque<uint32_t> m_stale_tip_order;
};

/**
 * Bakes an upstream sessionExtranonce prefix into a downstream MiningJobData's scriptSigHead
 * so downstream sessions remain decoupled from upstream extranonce rotation or failover,
 * deducting its weight and scriptSig byte headroom from the downstream budgets (BIP §6.2).
 */
inline void append_upstream_extranonce_to_job(
    MiningJobData& job,
    std::span<const uint8_t> upstream_session_extranonce) {
    if (!upstream_session_extranonce.empty()) {
        job.script_sig_head.insert(job.script_sig_head.end(),
                                   upstream_session_extranonce.begin(),
                                   upstream_session_extranonce.end());
        const uint32_t added_wu = static_cast<uint32_t>(upstream_session_extranonce.size() * 4);
        job.coinbase_weight_budget = (job.coinbase_weight_budget > added_wu)
            ? (job.coinbase_weight_budget - added_wu)
            : 0;
        if (job.script_sig_len == 0) {
            const size_t fixed_len = job.script_sig_head.size()
                                   + MAX_MINER_EXTRANONCE_LEN
                                   + job.template_graffiti.size()
                                   + job.script_sig_tail.size();
            const uint8_t max_from_scriptsig = (fixed_len < MAX_SCRIPTSIG_LEN)
                ? static_cast<uint8_t>(MAX_SCRIPTSIG_LEN - fixed_len)
                : 0;
            job.graffiti_budget = std::min(job.graffiti_budget, max_from_scriptsig);
        } else {
            job.graffiti_budget = 0;
        }
    }
}

// Minimum downstream minerExtranonce headroom in Open Mode (4-byte rolling counter floor).
inline constexpr size_t kMinDownstreamExtranonceBytes = 4;

/**
 * Returns true if the downstream MiningJobData's static scriptSig parts fit
 * within Bitcoin's 100-byte consensus limit while preserving room for a
 * downstream minerExtranonce (at least 4 bytes in Open Mode, at least 1 byte
 * within scriptSigLen in Closed Mode).
 */
inline bool has_valid_downstream_scriptsig(const MiningJobData& job) {
    const size_t static_len = job.script_sig_head.size()
                            + job.template_graffiti.size()
                            + job.script_sig_tail.size();
    if (job.script_sig_len != 0) {
        return job.script_sig_len <= MAX_SCRIPTSIG_LEN &&
               static_len < job.script_sig_len;
    }
    return static_len + kMinDownstreamExtranonceBytes <= MAX_SCRIPTSIG_LEN;
}

enum class IntermediaryShareDecision {
    REJECT,
    ABSORB_LOCALLY,
    FORWARD_UPSTREAM,
};

struct IntermediaryShareEvalOptions {
    bool allow_unallocated{true};
    bool allow_non_standard_payouts{false};
    bool has_upstream_target{false};
    std::array<uint8_t, 32> upstream_target{target_from_difficulty(1.0)};
    // Optional per-tip duplicate share filter (checked after PoW passes, before absorb/forward).
    DuplicateShareFilter* duplicate_filter{nullptr};
    // Length of the upstream sessionExtranonce prefix that will be prepended on forward.
    // Downstream minerExtranonce is capped at MAX_MINER_EXTRANONCE_LEN - upstream_extranonce_len
    // so forwarded shares never exceed the 16-byte wire bound upstream.
    size_t upstream_extranonce_len{0};
};

struct IntermediaryShareEvaluation {
    IntermediaryShareDecision decision{IntermediaryShareDecision::REJECT};
    StratumServer::ShareResult immediate_result;
    ValidatedSharePoW pow;
    double effective_target_diff{1.0};
    uint32_t resolved_version{0};
    uint32_t resolved_ntime{0};
    std::vector<uint8_t> full_miner_extranonce;
};

/**
 * Validates miner payout outputs (with per-session SHA-256 caching), reconstructs
 * the full downstream miner extranonce, evaluates share SHA-256d PoW against
 * `downstream_job`, and determines whether to reject, absorb locally, or forward upstream.
 */
IntermediaryShareEvaluation evaluate_intermediary_share(
    const stratum::capnp::SubmitShare::Reader& share,
    const MiningJobData& downstream_job,
    ClientSession* session,
    const IntermediaryShareEvalOptions& opts);

/**
 * Populates an upstream SubmitShare message, chaining `upstream_session_extranonce || full_miner_extranonce`
 * and optionally appending associative intermediary payout outputs (`V_miner || V_extra`).
 */
void populate_forwarded_submit_share(
    capnp::MallocMessageBuilder& out_msg,
    uint8_t upstream_share_id,
    uint32_t upstream_job_id,
    uint8_t upstream_target_id,
    const stratum::capnp::SubmitShare::Reader& downstream_share,
    uint32_t ntime,
    uint32_t version,
    std::span<const uint8_t> upstream_session_extranonce,
    std::span<const uint8_t> full_miner_extranonce,
    std::span<const uint8_t> extra_appended_vouts = {},
    uint16_t extra_appended_vout_count = 0,
    std::span<const uint8_t> extra_miner_graffiti = {},
    uint32_t coinbase_weight_need = 0);

/**
 * Tracks a pending upstream share in `share_tracker`, serializes and enqueues the
 * forwarded SubmitShare onto `upstream_peer.connection`, and returns a promise resolving
 * to the correlated ShareResult with `validated_diff` populated on acceptance.
 */
kj::Promise<StratumServer::ShareResult> forward_intermediary_share_upstream(
    IntermediaryUpstreamPeer& upstream_peer,
    UpstreamShareTracker& share_tracker,
    size_t upstream_idx,
    uint32_t upstream_job_id,
    const stratum::capnp::SubmitShare::Reader& downstream_share,
    const ClientSession* session,
    const IntermediaryShareEvaluation& eval,
    std::span<const uint8_t> extra_appended_vouts = {},
    uint16_t extra_appended_vout_count = 0,
    std::span<const uint8_t> extra_miner_graffiti = {},
    uint32_t coinbase_weight_need = 0);

} // namespace stratum_local
