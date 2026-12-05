#pragma once

#include "stratum-local/common.h"
#include "stratum-local/stats_file.h"
#include "stratum-local/job.h"
#include "stratum-local/job_buffer.h"
#include "stratum-local/validator.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/vardiff.h"
#include "stratum-local/server_session_common.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>
#include <capnp/message.h>
#include <capnp/serialize.h>

#include <unordered_map>
#include <unordered_set>
#include <map>
#include <deque>
#include <memory>
#include <atomic>
#include <mutex>
#include <functional>
#include <vector>
#include <array>
#include <string>
#include <optional>
#include <chrono>

namespace stratum_local {

// Creates an SO_REUSEPORT listening socket wrapped in a KJ ConnectionReceiver
kj::Own<kj::ConnectionReceiver> create_reuseport_listener(
    kj::LowLevelAsyncIoProvider& low_level,
    const std::string& bind_address,
    uint16_t port
);

struct ClientSession : SessionProtocolState {
    kj::AsyncIoStream* stream{nullptr};

    // Serialized per-session outbound write queue (prevents overlapping KJ stream->write() calls)
    std::deque<JobBuffer> outbound_queue;
    bool write_in_flight{false};
    kj::Maybe<kj::Promise<void>> active_write_promise{nullptr};

    // Ingress connection payout validation ring cache (avoids re-scanning large
    // multi-payout buffers when an intermediary multiplexes several miners).
    struct PayoutCacheEntry {
        std::array<uint8_t, 32> hash{};
        uint16_t count{0};
        uint64_t total_sats{0};
        bool occupied{false};
    };
    static constexpr size_t kPayoutCacheSlots = 16;
    std::array<PayoutCacheEntry, kPayoutCacheSlots> payout_cache{};
    size_t payout_cache_next{0};

    bool lookupCachedPayout(const std::array<uint8_t, 32>& hash, uint16_t count, uint64_t& out_sats) const {
        for (const auto& entry : payout_cache) {
            if (entry.occupied && entry.count == count && entry.hash == hash) {
                out_sats = entry.total_sats;
                return true;
            }
        }
        return false;
    }

    void recordCachedPayout(const std::array<uint8_t, 32>& hash, uint16_t count, uint64_t total_sats) {
        for (auto& entry : payout_cache) {
            if (entry.occupied && entry.count == count && entry.hash == hash) {
                entry.total_sats = total_sats;
                return;
            }
        }
        payout_cache[payout_cache_next] = PayoutCacheEntry{hash, count, total_sats, true};
        payout_cache_next = (payout_cache_next + 1) % kPayoutCacheSlots;
    }
};

class StratumServer {
public:
    explicit StratumServer(uint16_t port = 3332);
    ~StratumServer();

    // Accept and register a new TCP stream
    kj::Promise<void> acceptSession(kj::Own<kj::AsyncIoStream> stream);

    // Handle an accepted raw TCP connection loop
    kj::Promise<void> handleConnection(kj::Own<kj::AsyncIoStream> stream, uint32_t session_id);

    // Cache latest block template for instant delivery to new registrants
    void setCurrentJob(JobBuffer job);
    // Clear cached block template and pending broadcasts (e.g. during upstream/IPC outage)
    void clearCurrentJob();

    // Set global network target for difficulty clamping
    void setNetworkTarget(std::array<uint8_t, 32> net_target);
    std::array<uint8_t, 32> getNetworkTarget() const;

    // Network P2P magic for RegisterResponse
    void setNetworkMagic(uint32_t magic) { m_network_magic = magic; }
    uint32_t getNetworkMagic() const { return m_network_magic; }

    // Server identity and agent banner for RegisterResponse
    void setServerIdentity(std::string identity) { m_server_identity = std::move(identity); }
    const std::string& getServerIdentity() const { return m_server_identity; }
    void setServerAgent(std::string agent) { m_server_agent = std::move(agent); }
    const std::string& getServerAgent() const { return m_server_agent; }

    // Vardiff engine management
    void setVardiffEngine(std::shared_ptr<VardiffEngine> engine);
    std::shared_ptr<VardiffEngine> getVardiffEngine() const;

    // 6-layer protocol share validator management
    void setValidator(std::shared_ptr<StratumValidator> validator);
    std::shared_ptr<StratumValidator> getValidator() const;

    // Hashrate cap policy (micro-miner pool support)
    void setMaxHashrate(uint64_t max_hashrate) { m_max_hashrate = max_hashrate; }
    uint64_t getMaxHashrate() const { return m_max_hashrate; }

    // Async timer for socket inactivity / handshake timeouts
    void setTimer(kj::Timer* timer);
    void setMaxConnections(size_t max_connections);
    size_t getMaxConnections() const { return m_max_connections.load(std::memory_order_relaxed); }
    kj::Timer* getTimer() const { return m_timer; }
    void setInactivityTimeout(uint32_t seconds) { m_inactivity_timeout_seconds = seconds; }
    uint32_t getInactivityTimeout() const { return m_inactivity_timeout_seconds; }

    // Whether a registering session with nominalHashRate == 0 is sent the
    // current target. Off by default, because such a target is only meaningful
    // once a real floor (for example a pool difficulty) is known.
    void setInitialTargetForZeroNominal(bool enabled) {
        m_initial_target_for_zero_nominal.store(enabled);
    }

    // Periodic mining telemetry ticker
    void enablePeriodicMiningTicker(std::chrono::seconds interval = std::chrono::seconds(60), std::string prefix = "MINING");
    void disablePeriodicMiningTicker();
    bool maybeTickMining(uint32_t tip_height = 0);

    // Optional periodic JSON stats file snapshot (written every 2s when timer is set)
    void setStatsFile(std::string path);
    void writeStatsSnapshot();

    void setTipHeight(uint32_t height) { m_tip_height.store(height, std::memory_order_relaxed); }
    uint32_t getTipHeight() const { return m_tip_height.load(std::memory_order_relaxed); }
    void recordAcceptedShare(double diff = 1.0) {
        m_total_shares_accepted.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(m_mutex);
        m_total_difficulty_accepted += diff;
    }
    void recordRejectedShare() { m_total_shares_rejected.fetch_add(1, std::memory_order_relaxed); }
    uint64_t totalSharesAccepted() const { return m_total_shares_accepted.load(std::memory_order_relaxed); }
    uint64_t totalSharesRejected() const { return m_total_shares_rejected.load(std::memory_order_relaxed); }
    double totalDifficultyAccepted() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_total_difficulty_accepted;
    }

    // Thread-safe broadcast queuing and processing on the event loop thread
    void queueBroadcast(JobBuffer serialized_job);
    void processPendingBroadcasts();

    // Share submission callback
    struct ShareResult {
        stratum::capnp::ShareStatus status{stratum::capnp::ShareStatus::ACCEPTED};
        std::string reason{""};
        bool block_found{false};
        std::optional<std::array<uint8_t, 32>> new_target{std::nullopt};
        double validated_diff{0.0};
    };

    using ShareCallback = std::function<ShareResult(const stratum::capnp::SubmitShare::Reader& share, std::shared_ptr<ClientSession> session)>;
    void setShareCallback(ShareCallback cb) { m_share_callback = std::move(cb); }

    using ValidatedShareCallback = std::function<ShareResult(const stratum::capnp::SubmitShare::Reader& share, std::shared_ptr<ClientSession> session, const ValidatedShare& validated)>;
    void setValidatedShareCallback(ValidatedShareCallback cb) { m_validated_share_callback = std::move(cb); }

    using AsyncShareCallback = std::function<kj::Promise<ShareResult>(const stratum::capnp::SubmitShare::Reader& share, std::shared_ptr<ClientSession> session)>;
    void setAsyncShareCallback(AsyncShareCallback cb) { m_async_share_callback = std::move(cb); }

    using RegisterCallback = std::function<void(std::shared_ptr<ClientSession> session, const stratum::capnp::RegisterRequest::Reader& req)>;
    void setRegisterCallback(RegisterCallback cb) { m_register_callback = std::move(cb); }

    using CustomJobProvider = std::function<JobBuffer(const ClientSession& session)>;
    void setCustomJobProvider(CustomJobProvider cb) { m_custom_job_provider = std::move(cb); }

    using DisconnectCallback = std::function<void(uint32_t session_id)>;
    void setDisconnectCallback(DisconnectCallback cb) { m_disconnect_callback = std::move(cb); }

    void broadcastToFilter(JobBuffer job_bytes, std::function<bool(const ClientSession&)> filter);

    // Set every session to new_diff and push a SetTarget to all of them.
    void setTargetForAll(double new_diff, const std::array<uint8_t, 32>& new_target);

    // One-way difficulty ceiling (D_down <= max_diff): clamps any registered
    // session whose current_difficulty > max_diff down to max_diff and sends
    // SetTarget(min_target) only to those clamped sessions. Easier sessions
    // (current_difficulty <= max_diff) are left untouched.
    void clampTargetCeilingForAll(double max_diff, const std::array<uint8_t, 32>& min_target);

    size_t activeClientCount() const;
    double totalActiveDifficulty() const;
    struct MiningStats {
        size_t active_workers{0};
        size_t active_miners{0};
        size_t active_observers{0};
        double estimated_hashrate_h_s{0.0};
        uint64_t total_shares_accepted{0};
        uint64_t total_shares_rejected{0};
        double total_difficulty_accepted{0.0};
        uint32_t tip_height{0};
    };
    MiningStats getMiningStats() const;
    std::string generatePrometheusMetrics() const;

    // Send a length-prefixed frame to a stream
    static kj::Promise<void> writeFrame(kj::AsyncOutputStream& stream, const void* data, size_t size);
    static kj::Promise<void> writeFrame(kj::AsyncOutputStream& stream, capnp::MessageBuilder& msg);

    PrefixSlicer& slicer() { return *m_slicer; }
    const PrefixSlicer& slicer() const { return *m_slicer; }
    void setPrefixSlicer(std::shared_ptr<PrefixSlicer> slicer) {
        if (slicer) {
            m_slicer = std::move(slicer);
        }
    }
    std::shared_ptr<PrefixSlicer> getPrefixSlicer() const { return m_slicer; }

    static void resetClientIdCounter(uint64_t start_id = 1) { s_next_client_id.store(start_id); }

    // Forcibly disconnects all active sessions (e.g. server shutdown, upstream outage, or failover testing).
    // Pass disable_ticker = false when dropping sessions for a recoverable upstream outage.
    void disconnectAllSessions(bool disable_ticker = true);

private:
    uint16_t m_port;
    inline static std::atomic<uint64_t> s_next_client_id{1};

    mutable std::mutex m_mutex;
    std::shared_ptr<PrefixSlicer> m_slicer{std::make_shared<PrefixSlicer>()};
    std::unordered_map<uint32_t, std::shared_ptr<ClientSession>> m_sessions;
    JobBuffer m_current_job;
    std::vector<JobBuffer> m_pending_broadcasts;
    std::vector<std::pair<std::shared_ptr<ClientSession>, JobBuffer>> m_pending_frames; // per-session serialized frames
    ShareCallback m_share_callback;
    ValidatedShareCallback m_validated_share_callback;
    AsyncShareCallback m_async_share_callback;
    RegisterCallback m_register_callback;
    CustomJobProvider m_custom_job_provider;
    DisconnectCallback m_disconnect_callback;
    std::shared_ptr<VardiffEngine> m_vardiff{std::make_shared<VardiffEngine>()};
    std::shared_ptr<StratumValidator> m_validator{std::make_shared<StratumValidator>()};
    std::array<uint8_t, 32> m_network_target{};
    uint32_t m_network_magic{0xD9B4BEF9};
    std::string m_server_identity;
    std::string m_server_agent{"sl-server/" STRATUM_LOCAL_VERSION};
    uint64_t m_max_hashrate{0};
    std::atomic<size_t> m_max_connections{0};
    kj::Timer* m_timer{nullptr};
    uint32_t m_inactivity_timeout_seconds{180};
    std::atomic<bool> m_initial_target_for_zero_nominal{false};

    std::atomic<uint64_t> m_total_shares_accepted{0};
    std::atomic<uint64_t> m_total_shares_rejected{0};
    double m_total_difficulty_accepted{0.0};
    std::atomic<uint32_t> m_tip_height{0};
    std::atomic<bool> m_ticker_enabled{false};
    MiningTickerTracker m_ticker;
    void startPeriodicTickerLoop();
    StatsFileWriter m_stats_writer;
    void startStatsFileLoop();

    // Serialized per-session outbound frame dispatch
    void enqueueSessionFrame(std::shared_ptr<ClientSession> session, JobBuffer framed_bytes);
    void enqueueSessionMessage(std::shared_ptr<ClientSession> session, capnp::MessageBuilder& msg);

    // Message dispatch
    kj::Promise<void> dispatchMessage(
        kj::AsyncIoStream& stream,
        std::shared_ptr<ClientSession> session,
        kj::ArrayPtr<const capnp::word> words);

    kj::Promise<void> handleRegister(
        kj::AsyncIoStream& stream,
        std::shared_ptr<ClientSession> session,
        const stratum::capnp::RegisterRequest::Reader& req);

    kj::Promise<void> handleSubmitShare(
        kj::AsyncIoStream& stream,
        std::shared_ptr<ClientSession> session,
        const stratum::capnp::SubmitShare::Reader& share);

    // Owned ticker promises declared last so timers cancel before member destruction.
    kj::Promise<void> m_ticker_task{kj::READY_NOW};
    kj::Promise<void> m_stats_task{kj::READY_NOW};
};

using StratumTcpServer = StratumServer;

struct ServerInitOptions {
    std::string server_identity;
    std::string server_agent;
    uint32_t magic{0xD9B4BEF9};
    uint32_t inactivity_timeout_seconds{180};
    std::shared_ptr<VardiffEngine> vardiff{nullptr};
    std::shared_ptr<StratumValidator> validator{nullptr};
    std::shared_ptr<PrefixSlicer> slicer{nullptr};
    uint64_t max_hashrate{0};
    kj::Timer* timer{nullptr};
    bool enable_mining_ticker{true};
    bool init_default_slicer{false};
    std::string stats_file{};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};

/**
 * Initializes and configures a StratumServer instance from unified options.
 */
void init_stratum_server(StratumServer& server, const ServerInitOptions& opts);

} // namespace stratum_local
