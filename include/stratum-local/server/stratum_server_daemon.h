#pragma once

#include "stratum-local/config.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/validator.h"
#include "stratum-local/multicast.h"
#include "stratum-local/framing.h"

#include <kj/async-io.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace stratum_local {

class MiningClient;

/**
 * Reusable Bitcoin Core IPC mining server daemon (`sl-server` engine).
 *
 * Supports both standalone multi-worker SO_REUSEPORT execution (`sl-server`)
 * and single-event-loop host execution (`sld` with `inproc://` KJ TwoWayPipe
 * listeners).
 */
class StratumServerDaemon {
public:
    StratumServerDaemon(
        kj::AsyncIoContext& context,
        ServerConfig config,
        bool use_host_io_context = false);
    ~StratumServerDaemon();

    StratumServerDaemon(const StratumServerDaemon&) = delete;
    StratumServerDaemon& operator=(const StratumServerDaemon&) = delete;

    // Starts listeners, consensus pre-validation thread, and Bitcoin Core IPC template thread.
    // Throws kj::Exception or std::runtime_error if listener binding fails.
    kj::Promise<void> start();

    // Stops all background threads, cancels accept loops, and releases sockets cleanly.
    void stop();

    bool isRunning() const { return m_running.load(std::memory_order_relaxed); }
    uint32_t lastTipHeight() const { return m_last_tip_height.load(std::memory_order_relaxed); }

    // Log startup banner for standalone `sl-server`.
    static void logStartupBanner(const ServerConfig& config, const std::string& sha_impl);

private:
    struct ValidationTask {
        std::string val_key_hex;
        uint32_t job_id{0};
        std::array<uint8_t, 80> header{};
        std::vector<uint8_t> extended_cb;
    };

    struct PendingShareFulfillment {
        std::mutex mutex;
        kj::Maybe<kj::Own<const kj::Executor>> executor{nullptr};
        kj::Maybe<kj::Own<kj::PromiseFulfiller<StratumServer::ShareResult>>> fulfiller{nullptr};
        StratumServer::ShareResult base_result;
        bool resolved{false};
    };

    struct SubmissionTask {
        uint32_t job_id{0};
        uint32_t height{0};
        uint32_t version{0};
        uint32_t timestamp{0};
        uint32_t nonce{0};
        std::vector<uint8_t> coinbase;
        std::shared_ptr<PendingShareFulfillment> fulfillment;
        uint32_t attempts{0};
        std::string last_reason;
        std::string last_debug;
        std::chrono::steady_clock::time_point first_attempt{};
        std::chrono::steady_clock::time_point next_attempt{};
    };

    struct WorkerReactor {
        uint32_t id{0};
        std::shared_ptr<StratumServer> server;
        kj::Maybe<kj::Own<const kj::Executor>> executor{nullptr};
        std::thread thread;
    };

    struct WeightReserveState {
        std::mutex mutex;
        uint32_t reserve{DEFAULT_BLOCK_RESERVED_WEIGHT};
        std::unordered_map<uint32_t, uint32_t> need_by_session;
        bool raise_pending{false};
        bool cap_warned{false};
        std::chrono::steady_clock::time_point last_cap_warn{};
    };

    struct TemplateThreadHandle {
        std::mutex mutex;
        kj::Maybe<kj::Own<const kj::Executor>> executor{nullptr};
        MiningClient* client{nullptr};
    };

    kj::AsyncIoContext& m_context;
    ServerConfig m_config;
    bool m_use_host_io_context{false};
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_producers_stopped{false};
    std::atomic<uint32_t> m_last_tip_height{0};

    std::shared_ptr<VardiffEngine> m_vardiff;
    std::shared_ptr<StratumValidator> m_validator;
    std::shared_ptr<PrefixSlicer> m_slicer;
    MulticastBroadcaster m_mcast;

    WeightReserveState m_weight_reserve;
    uint64_t m_configured_payout_floor_need{0};

    std::mutex m_val_task_mutex;
    std::condition_variable m_val_cv;
    std::vector<ValidationTask> m_pending_validations;

    std::mutex m_val_mutex;
    LruCache<std::string, ScriptValidationEntry> m_val_cache;
    std::unordered_set<std::string> m_in_flight_keys;

    std::mutex m_sub_mutex;
    std::vector<SubmissionTask> m_pending_submissions;
    std::shared_ptr<TemplateThreadHandle> m_template_handle;

    std::vector<std::unique_ptr<WorkerReactor>> m_workers;
    std::vector<kj::Own<kj::ConnectionReceiver>> m_host_listeners;
    std::thread m_val_thread;
    std::thread m_template_thread;
    MiningTickerTracker m_mining_ticker{std::chrono::seconds(60)};
    StatsFileWriter m_stats_writer;

    uint32_t maxSessionNeedLocked() const;
    uint32_t reserveForNeedLocked(uint32_t max_need) const;
    void noteSessionNeed(uint32_t session_id, uint32_t need);
    void forgetSessionNeed(uint32_t session_id);
    void wakeTemplateThread();

    kj::Promise<StratumServer::ShareResult> handleAsyncShare(
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<ClientSession> session);

    void runValidationThread();
    void runTemplateThread();
    kj::Promise<void> tickerAndBroadcastLoop();

    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
