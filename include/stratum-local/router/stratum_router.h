#pragma once

#include "stratum-local/config.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/framing.h"
#include "stratum-local/job.h"
#include "stratum-local/job_buffer.h"
#include "stratum-local/logging.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/stratum_intermediary.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/upstream_connection.h"
#include "stratum-local/upstream_share_tracker.h"
#include "stratum-local/vardiff.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>
#include <kj/vector.h>

#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace stratum_local {

/**
 * Unified multi-upstream Stratum Local router.
 *
 * Priority and highest-reward selection each keep every upstream connected and
 * choose one active upstream for all sessions. Weighted mode also keeps every
 * session on one active upstream, but rotates that upstream as share work is
 * delivered. A per-upstream deficit ledger records how far each upstream is
 * behind its configured share of delivered work; the router switches to an
 * upstream when its deficit exceeds the active upstream's, either right after
 * that upstream delivers a new job or when a share lands and the owed upstream
 * holds a fresh (not yet published) job. There is no rotation timer. Every
 * connected client therefore receives the same job at any instant, which keeps
 * job delivery multicast-identical.
 *
 * All downstream jobs carry a router-local virtual job ID. The mapping keeps a
 * snapshot of the issuing template so delayed shares are reconstructed against
 * the job they were mined on, even after the active upstream changes.
 */
class StratumRouter : public kj::AsyncObject {
public:
    StratumRouter(kj::AsyncIoContext& context, RouterConfig config);
    ~StratumRouter();

    kj::Promise<void> start();
    void stop();

    size_t activeUpstreamIndex() const { return m_active_upstream_idx.load(); }
    bool isUpstreamConnected(size_t idx) const;
    size_t activeWorkersOnUpstream(size_t idx) const;
    uint64_t allocatedHashrateOnUpstream(size_t idx) const;
    RouterMode mode() const { return m_config.mode; }

    // Effective vardiff configuration used for downstream sessions.
    VardiffConfig vardiffConfig() const;

    // Force one weighted rotation to the upstream with the largest deficit,
    // ignoring job freshness. Public so tests can drive the sequence
    // deterministically.
    void rotateWeighted();

    // Account for accepted share work (in difficulty units) delivered to an
    // upstream, then rotate if an owed upstream holds a fresh job. Public so
    // tests can drive work-based rotation without mining real shares; the
    // explicit timestamp lets them drive the catch-up cap without sleeping.
    void recordWeightedWork(double work, size_t upstream_idx,
                            std::chrono::steady_clock::time_point at =
                                std::chrono::steady_clock::now());

    // How far an upstream is behind its configured share of delivered work.
    // Positive means it is owed work.
    double upstreamDeficit(size_t idx) const;

    // Number of incoming upstream jobs dropped due to topology loop detection.
    uint64_t loopedJobsRejected() const { return m_looped_jobs_rejected.load(); }

    struct UpstreamState : IntermediaryUpstreamPeer {
        size_t index{0};
        RouterUpstreamConfig config;

        // The peer's advertised identity is not unique in practice: a bridge
        // relays its own configured identity, and deployments often share it
        // across upstreams. The config position is always unique, so it leads
        // and the identity only annotates it.
        std::string name() const {
            std::string label = "Upstream[" + std::to_string(index) + "]";
            if (!server_identity.empty() && server_identity != "-") {
                label += " (" + server_identity + ")";
            }
            return label;
        }

        std::array<uint8_t, 32> last_prev_hash{};
        uint32_t last_height{0};
        uint64_t last_reward_sats{0};

        bool has_job{false};
        // True until the cached job has been published downstream. Only fresh
        // jobs may trigger a rotation, so a switch never rebroadcasts work the
        // fleet has already seen.
        bool job_fresh{false};
        MiningJobData cached_job;
        JobBuffer downstream_job;

        uint64_t allocated_hashrate{0};
        size_t worker_count{0};
        DuplicateShareFilter duplicate_shares;
    };

private:
    struct VirtualJobMapping {
        size_t upstream_idx{0};
        uint32_t real_job_id{0};
        std::shared_ptr<const MiningJobData> downstream_job;
        std::vector<uint8_t> router_graffiti;
        // Largest absolute coinbase need reported by any session on this job.
        std::shared_ptr<std::atomic<uint32_t>> max_need_wu;
    };

    struct SessionRoute {
        size_t upstream_idx{0};
        uint64_t nominal_hashrate{0};
    };

    struct RerouteMove {
        uint32_t session_id{0};
        size_t new_upstream_idx{0};
    };

    kj::AsyncIoContext& m_context;
    RouterConfig m_config;
    std::atomic<bool> m_running{true};

    std::vector<std::unique_ptr<UpstreamState>> m_upstreams;
    std::atomic<size_t> m_active_upstream_idx{0};
    uint32_t m_active_height{0};
    std::array<uint8_t, 32> m_active_prev_hash{};
    uint64_t m_active_reward_sats{0};

    // Virtual job mapping: virtual_job_id -> (issuing upstream, real job, downstream template snapshot)
    BoundedJobCache<VirtualJobMapping> m_virtual_jobs;

    struct BroadcastFingerprint {
        std::array<uint8_t, 32> prev_hash{};
        std::vector<std::array<uint8_t, 32>> merkle_path;
        uint64_t total_sats{0};
        std::vector<uint8_t> script_sig_tail;
        std::vector<uint8_t> script_sig_head;
    };
    static constexpr size_t kMaxBroadcastFingerprints = 64;
    std::deque<BroadcastFingerprint> m_recent_broadcasts;
    std::atomic<uint64_t> m_looped_jobs_rejected{0};

    // Session routes and per-upstream allocation counters
    mutable std::mutex m_routes_mutex;
    std::unordered_map<uint32_t, SessionRoute> m_session_routes;
    // Delivered work per upstream and in total, both in difficulty units. The
    // deficit of an upstream is its weighted share of the total minus what it
    // actually received.
    std::vector<double> m_work_delivered;
    double m_work_total{0.0};
    // First and most recent accounting time, used to bound catch-up after an
    // outage to a fixed stretch of the mean fleet rate.
    std::chrono::steady_clock::time_point m_work_epoch{};
    std::chrono::steady_clock::time_point m_work_now{};

    UpstreamShareTracker m_share_tracker;

    // Easiest currently announced upstream difficulty; 0 until one is known.
    // Applied as a one-way downstream vardiff ceiling (D_down <= D_up).
    double m_downstream_ceiling_diff = 0.0;

    std::unique_ptr<StratumTcpServer> m_downstream_server;
    std::vector<kj::Own<kj::ConnectionReceiver>> m_downstream_receivers;

    // Upstream lifecycle
    kj::Promise<void> onUpstreamConnect(size_t idx, kj::AsyncIoStream& stream);
    kj::Promise<void> upstreamReadLoop(size_t idx, kj::AsyncIoStream& stream);
    void handleUpstreamMessage(size_t idx, const stratum::capnp::StratumMessage::Reader& msg);
    void onUpstreamDisconnect(size_t idx, bool was_connected);

    // Routing and arbitration
    // Caller must hold m_routes_mutex.
    size_t selectUpstreamLocked();
    double totalBudgetWeightLocked() const;
    double deficitLocked(size_t idx, double total_weight) const;
    // Largest deficit magnitude the ledger grants in one go. Time spent down
    // is worth at most a fixed stretch of the mean fleet work rate, so an
    // upstream that was gone for days cannot hold the fleet for days.
    double deficitCapLocked() const;
    // Switch to an owed upstream with a fresh job. With require_fresh false,
    // cached jobs qualify too, which the manual test hook uses.
    void maybeRotateForDeficit(bool require_fresh);
    size_t selectFleetFailover();
    void setActiveUpstream(size_t idx);
    // Scale the share interval to the smallest upstream's share of the split so
    // every upstream keeps receiving a steady supply of locally accepted shares.
    void applyVardiffForFleet();
    // Enforce the easiest connected upstream difficulty as a one-way ceiling
    // (D_down <= D_up, BIP §6.1), clamping harder sessions down without
    // forcing easier sessions upward.
    void refreshDownstreamCeiling();
    void moveRouteLocked(SessionRoute& route, size_t new_idx);
    void reassignOrphans(size_t publishing_idx);

    // Job caching and publication
    bool isLoopedJob(const MiningJobData& incoming) const;
    void recordBroadcastFingerprint(const MiningJobData& job);
    void cacheJob(size_t idx, MiningJobData job);
    bool evaluateSwitchOnJob(size_t idx);
    void publishJob(size_t idx);
    void broadcastToUpstreamSessions(size_t idx, JobBuffer payload);
    void broadcastToSessionIds(JobBuffer payload,
                               const std::vector<uint32_t>& session_ids);

    // Downstream callbacks
    void onClientRegister(std::shared_ptr<ClientSession> session,
                          const stratum::capnp::RegisterRequest::Reader& req);
    JobBuffer onClientGetJob(const ClientSession& session);
    void onClientDisconnect(uint32_t session_id);

    kj::Promise<StratumTcpServer::ShareResult> handleDownstreamShare(
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<ClientSession> session);

    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
