#pragma once

#include "stratum-local/job.h"
#include "stratum-local/common.h"
#include "proto/bitcoin/mining.capnp.h"
#include "proto/bitcoin/init.capnp.h"
#include "proto/mp/proxy.capnp.h"

#include <capnp/ez-rpc.h>
#include <kj/async-io.h>

#include <string>
#include <vector>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <unordered_set>

namespace stratum_local {

enum class SubmitStatus {
    ACCEPTED,
    DUPLICATE,
    INCONCLUSIVE,
    REJECTED,
    IPC_ERROR
};

struct SubmitSolutionResult {
    SubmitStatus status{SubmitStatus::INCONCLUSIVE};
    std::string reason;
    std::string debug;
};

struct ChainTip {
    std::array<uint8_t, 32> hash{};
    int32_t height{0};
};

// Maps a BlockTemplate.submitSolution @10 result to a queue-friendly status.
SubmitSolutionResult classify_submit_response(bool accepted, std::string reason, std::string debug);

class MiningClient {
public:
    explicit MiningClient(std::string socket_path = "/run/bitcoind/mining.sock");
    virtual ~MiningClient();

    // Transport and handshake management
    bool connect();
    void disconnect();
    bool isConnected() const;

    // Node state inquiry
    // Lightweight tip inquiry (no block assembly or mempool lock).
    // Returns std::nullopt on IPC error (disconnecting) or if the node has no tip yet.
    std::optional<ChainTip> getTip();

    // Template generation and streaming
    std::optional<MiningJobData> createNewBlock();
    std::optional<MiningJobData> waitNext(double timeout_seconds = 25.0, int64_t fee_threshold = 50000);
    // Allocates a fresh job_id aliasing the latest retained BlockTemplate handle
    // for lightweight quiet-mempool ntime refreshes (returns 0 if no template is retained).
    uint32_t cloneLatestTemplateJobId();
    void interruptWait();

    // Solution verification and submission
    CheckBlockResult checkBlock(const std::vector<uint8_t>& raw_block, bool check_pow = false);
    CheckBlockResult checkSolution(uint32_t job_id, uint32_t version, uint32_t timestamp, uint32_t nonce, const std::vector<uint8_t>& coinbase_tx, bool check_pow = false);
    // Dispatches BlockTemplate::checkSolution asynchronously on a dedicated server-side
    // mp::Thread ("bitcoin-validation") so an active waitNext() call is never interrupted.
    // Must be called on the thread owning this MiningClient's KJ event loop.
    // Returns false if a check is already in flight.
    bool startCheckSolution(
        uint32_t job_id,
        uint32_t version,
        uint32_t timestamp,
        uint32_t nonce,
        std::vector<uint8_t> coinbase_tx,
        bool check_pow,
        std::function<void(CheckBlockResult)> on_complete);
    bool hasInFlightCheckSolution() const { return m_check_in_flight; }
    bool hasTemplate(uint32_t job_id) const { return m_templates.find(job_id) != m_templates.end(); }
    SubmitSolutionResult submitSolution(uint32_t job_id, uint32_t version, uint32_t timestamp, uint32_t nonce, const std::vector<uint8_t>& coinbase_tx);
    void retainTemplates(const std::unordered_set<uint32_t>& keep_job_ids);

    void setBlockReservedWeight(uint32_t weight) { m_block_reserved_weight = weight; }
    uint32_t getBlockReservedWeight() const { return m_block_reserved_weight; }
    // Reservation the retained template was built with. waitNext() rebuilds with
    // the template's captured options, so a changed reservation needs createNewBlock().
    uint32_t getTemplateReserve() const { return m_template_reserve; }
    uint32_t getTemplateSigopsReserve() const { return m_template_sigops_reserve; }

    // True once a Bitcoin Core 31.x node rejected submitSolution @10 and the client
    // switched to the legacy @7 method for this connection.
    bool usesLegacySubmit() const { return m_legacy_submit; }

    // True once a node rejected BlockTemplate::checkSolution @11 and the client
    // switched to the legacy getBlock() + Mining::checkBlock() fallback for this connection.
    bool usesLegacyCheckSolution() const { return m_legacy_check_solution; }

private:
    std::string m_socket_path;
    uint32_t m_block_reserved_weight{DEFAULT_BLOCK_RESERVED_WEIGHT};
    uint32_t m_template_reserve{DEFAULT_BLOCK_RESERVED_WEIGHT};
    uint32_t m_template_sigops_reserve{DEFAULT_COINBASE_SIGOPS_COST};
    std::atomic<bool> m_connected{false};
    std::atomic<bool> m_have_mining{false};
    std::atomic<bool> m_has_template{false};
    std::atomic<bool> m_was_reconnected{false};
    std::atomic<uint32_t> m_next_job_id{1};
    bool m_legacy_submit{false}; // Bitcoin Core 31.x implements submitSolution @7 only
    bool m_legacy_check_solution{false}; // Nodes without BlockTemplate::checkSolution @11
    // Latched true if <socket_dir>/.cookie existed during a successful connect().
    // When true, reconnects wait for .cookie to reappear so sl-server does not
    // reconnect to a shutting-down bitcoin-node and block its IPC server drain.
    bool m_cookie_observed{false};

    std::unique_ptr<capnp::EzRpcClient> m_rpc_client;
    mp::ThreadMap::Client m_our_threadmap{nullptr};
    mp::ThreadMap::Client m_server_threadmap{nullptr};
    mp::Thread::Client m_callback_thread{nullptr};
    mp::Thread::Client m_exec_thread{nullptr};
    mp::Thread::Client m_val_exec_thread{nullptr};

    ipc::capnp::messages::Mining::Client m_mining{nullptr};
    std::map<uint32_t, ipc::capnp::messages::BlockTemplate::Client> m_templates;
    uint32_t m_latest_job_id{0};

    // Single in-flight async checkSolution() task owned by this client so
    // disconnect() can cancel it cleanly before tearing down m_rpc_client.
    std::unique_ptr<kj::TaskSet::ErrorHandler> m_validation_error_handler;
    std::unique_ptr<kj::TaskSet> m_validation_tasks;
    bool m_check_in_flight{false};
    std::function<void(CheckBlockResult)> m_in_flight_check_cb;

    template <typename CtxBuilder>
    void fillContext(CtxBuilder ctx) {
        ctx.setThread(m_exec_thread);
        ctx.setCallbackThread(m_callback_thread);
    }

    template <typename CtxBuilder>
    void fillValidationContext(CtxBuilder ctx) {
        ctx.setThread(m_val_exec_thread);
        ctx.setCallbackThread(m_callback_thread);
    }

    kj::Promise<CheckBlockResult> runCheckSolutionAsync(
        ipc::capnp::messages::BlockTemplate::Client tpl,
        uint32_t version,
        uint32_t timestamp,
        uint32_t nonce,
        std::vector<uint8_t> coinbase_tx,
        bool check_pow);

    kj::Promise<CheckBlockResult> runLegacyCheckSolutionAsync(
        ipc::capnp::messages::BlockTemplate::Client tpl,
        uint32_t version,
        uint32_t timestamp,
        uint32_t nonce,
        std::vector<uint8_t> coinbase_tx,
        bool check_pow);

    bool obtainMining();
    MiningJobData extractJobData(ipc::capnp::messages::BlockTemplate::Client& block_template, uint32_t job_id);
};

} // namespace stratum_local
