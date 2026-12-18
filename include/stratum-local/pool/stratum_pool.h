#pragma once

#include "stratum-local/config.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/framing.h"
#include "stratum-local/job.h"
#include "stratum-local/logging.h"
#include "stratum-local/pool/pplns_ledger.h"
#include "stratum-local/stratum_intermediary.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/upstream_connection.h"
#include "stratum-local/upstream_share_tracker.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace stratum_local {

/**
 * @brief Refuses to start on a state file the configured run cannot adopt.
 *
 * A file written by another accounting mode has weights or a window that mean
 * something else, so loading it would silently skew payouts. A corrupt file is
 * refused for the same reason: it means somebody is working on it.
 * `--reset-state` renames the file aside and lets the pool start empty.
 */
bool gate_state_file(const PoolConfig& config);

class StratumPool : public kj::AsyncObject {
public:
    StratumPool(kj::AsyncIoContext& context, PoolConfig config);
    ~StratumPool();

    kj::Promise<void> start();
    void stop();

    bool isUpstreamConnected() const { return m_upstream.isConnected(); }
    uint64_t rejectedUpstreamJobs() const { return m_rejected_upstream_jobs.load(); }
    const PplnsLedger& ledger() const { return m_ledger; }
    PplnsLedger& ledger() { return m_ledger; }

private:
    struct CachedPoolJob {
        uint32_t upstream_job_id{0};
        MiningJobData downstream_job;
        std::vector<uint8_t> pool_vouts;
        uint16_t pool_vout_count{0};
        std::vector<uint8_t> pool_graffiti;
        // Coinbase weight the job needs to fit every payout before folding, and
        // the weight the fold removed; both include the mandatory coinbase witness.
        uint32_t pool_full_wu{0};
        uint32_t fold_wu{0};
        // Largest absolute coinbase need reported by any miner on this job.
        std::shared_ptr<std::atomic<uint32_t>> max_miner_need_wu;
    };

    kj::AsyncIoContext& m_context;
    PoolConfig m_config;
    std::atomic<bool> m_running{true};

    // PPLNS Reward Engine
    PplnsLedger m_ledger;
    uint64_t m_last_saved_shares{0};
    void schedulePeriodicStateSave();

    // Upstream Bitcoin node / template provider connection & share tracker
    IntermediaryUpstreamPeer m_upstream;
    UpstreamShareTracker m_share_tracker;
    std::string upstream_name() const { return m_upstream.displayName("Upstream"); }

    // Bounded history of synthesized PPLNS templates for in-flight share lookup
    BoundedJobCache<std::shared_ptr<const CachedPoolJob>> m_jobs;
    std::mutex m_template_mutex;
    JobBuffer m_latest_broadcast_job;
    std::atomic<uint64_t> m_rejected_upstream_jobs{0};
    DuplicateShareFilter m_duplicate_shares;

    // Downstream miner server
    std::unique_ptr<StratumTcpServer> m_downstream_server;
    std::vector<kj::Own<kj::ConnectionReceiver>> m_downstream_receivers;

    // Upstream lifecycle
    kj::Promise<void> onUpstreamConnect(kj::AsyncIoStream& stream);
    kj::Promise<void> upstreamReadLoop(kj::AsyncIoStream& stream);
    void handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg);
    void onUpstreamDisconnect(bool was_connected);

    // Dynamic PPLNS job synthesis
    void synthesizeAndBroadcastJob(const stratum::capnp::MiningJob::Reader& base_job);
    void recordWinningBlock(
        const MiningJobData& job_snapshot,
        const std::array<uint8_t, 32>& header_hash,
        std::span<const uint8_t> miner_vouts,
        uint16_t miner_vout_count,
        const std::string& fallback_identity);

    // Downstream event hooks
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
