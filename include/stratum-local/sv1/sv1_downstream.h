#pragma once

#include "stratum-local/sv1/sv1_protocol.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/vardiff.h"
#include "stratum-local/job.h"
#include "stratum-local/common.h"
#include "stratum-local/logging.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/upstream_connection.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>
#include <capnp/message.h>
#include <capnp/serialize.h>
#include <arpa/inet.h>

#include <array>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <deque>
#include <vector>
#include <string>
#include <string_view>
#include <atomic>
#include <mutex>

namespace stratum_local {

struct Sv1DownstreamConfig {
    std::string upstream_host{"127.0.0.1"};
    uint16_t upstream_port{3332};
    Endpoint upstream_endpoint;
    Endpoint listen_endpoint{Endpoint::parse("tcp://0.0.0.0:3333")};
    bool upstream_set{false};
    bool reuse_port{false};
    std::string upstream{"127.0.0.1:3332"};
    uint8_t extranonce2_size{2}; // 2 bytes (default for downstream SV1) or 4 bytes
    double initial_difficulty{1024.0};
    uint32_t version_rolling_mask{0x1fffffe0}; // Fallback before the first upstream job arrives
    VardiffConfig vardiff{
        .initial_difficulty = 1024.0
    };
    uint32_t inactivity_timeout_seconds{180};
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstream (0 = disabled)
    uint32_t magic{0}; // 0 = unconstrained; if non-zero, expected upstream magic
    std::string identity{"sl-sv1-listener"};
    std::string user_agent{"sl-sv1-listener/" STRATUM_LOCAL_VERSION};
    std::string payout;
    std::string graffiti;
    std::string config_file_path;
    LogLevel log_level{LogLevel::INFO};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()

    Endpoint effective_upstream_endpoint() const {
        if (upstream_endpoint.type == EndpointType::UNIX_SOCKET ||
            upstream_endpoint.type == EndpointType::IN_PROCESS) {
            return upstream_endpoint;
        }
        if (upstream_port == 0 || upstream_host.rfind("unix:", 0) == 0 || (!upstream_host.empty() && (upstream_host.front() == '/' || upstream_host.front() == '@'))) {
            return Endpoint::parse(upstream_host, upstream_port);
        }
        if (upstream_port != 3332 || upstream_host != "127.0.0.1") {
            return Endpoint::parse(upstream_host + ":" + std::to_string(upstream_port), upstream_port);
        }
        if (!upstream.empty() && upstream != "127.0.0.1:3332") {
            return Endpoint::parse(upstream, 3332, "127.0.0.1");
        }
        return upstream_endpoint;
    }
};

class Sv1DownstreamGateway : public kj::AsyncObject {
public:
    Sv1DownstreamGateway(
        kj::AsyncIoContext& context,
        Sv1DownstreamConfig config);
    ~Sv1DownstreamGateway();

    kj::Promise<void> start();
    void stop();
    void setMaxConnections(size_t max_connections) { m_max_connections.store(max_connections, std::memory_order_relaxed); }
    size_t getMaxConnections() const { return m_max_connections.load(std::memory_order_relaxed); }

private:
    struct Sv1Session {
        uint64_t session_id{0};
        kj::AsyncIoStream* stream{nullptr};
        bool is_closed{false};
        kj::Promise<void> outbound_chain{kj::READY_NOW};
        bool subscribed{false};
        bool authorized{false};
        bool extranonce_subscribed{false};
        std::string worker_name;
        std::string client_agent;
        std::string payout_address;
        std::vector<uint8_t> payout_script;
        bool has_prefix_alloc{false};
        SubAllocation prefix_alloc;
        uint32_t effective_prefix{0};
        std::vector<uint8_t> extranonce1;
        uint8_t extranonce2_size{2};
        double difficulty{1.0};
        VardiffSessionState vardiff_state;
        bool version_rolling_negotiated{false};
        uint32_t requested_version_mask{0};
        uint32_t version_mask{0};
        std::array<uint8_t, 1024> read_chunk{};
        std::string read_buffer;
    };

    struct PendingShare {
        uint64_t session_id{0};
        std::string req_id_str;
        double credited_diff{1.0};
        std::array<uint8_t, 32> net_target{};
    };

    struct CachedGatewayJob {
        MiningJobData job_data;
        uint32_t server_mask{0};
    };

    kj::AsyncIoContext& m_context;
    Sv1DownstreamConfig m_config;
    std::string m_locked_payout_address;
    std::vector<uint8_t> m_locked_payout_script;
    VardiffEngine m_vardiff;
    std::atomic<bool> m_running{true};

    // Upstream Stratum Local state
    std::unique_ptr<UpstreamConnection> m_upstream;
    std::string m_upstream_identity;
    std::string m_upstream_agent;
    std::string upstream_name() const {
        return !m_upstream_identity.empty() ? m_upstream_identity : "Upstream";
    }
    std::vector<uint8_t> m_session_extranonce;
    uint8_t m_upstream_extranonce2_len{4};
    std::unique_ptr<PrefixSlicer> m_slicer;
    std::vector<uint8_t> m_slicer_base_extranonce;
    uint8_t m_slicer_budget{0};
    uint8_t m_slicer_min_budget{0};
    uint8_t m_slicer_slot_bytes{0};

    // Current cached job & upstream target state
    std::mutex m_job_mutex;
    Sv1NotifyParams m_current_notify;
    bool m_has_job{false};
    uint32_t m_current_job_version{0x20000000};
    uint32_t m_current_version_mask{0};
    std::deque<CachedGatewayJob> m_recent_jobs;
    std::array<uint8_t, 32> m_network_target{target_from_difficulty(1.0)};
    std::array<uint8_t, 32> m_active_prev_hash{};
    DuplicateShareFilter m_duplicate_shares;
    std::atomic<size_t> m_max_connections{default_connection_cap()};
    std::array<uint8_t, 32> m_upstream_target{target_from_difficulty(1.0)};
    uint8_t m_upstream_target_id{0};
    bool m_has_upstream_target{false};

    // Downstream sessions
    std::mutex m_sessions_mutex;
    uint64_t m_next_session_id{1};
    std::unordered_map<uint64_t, std::shared_ptr<Sv1Session>> m_sessions;

    // Telemetry & Ticker
    std::atomic<uint64_t> m_total_shares_accepted{0};
    std::atomic<uint64_t> m_total_shares_rejected{0};
    std::atomic<uint32_t> m_tip_height{0};
    double m_total_difficulty_accepted{0.0};
    MiningTickerTracker m_ticker;
    kj::Promise<void> startPeriodicMiningTicker();

    // Pending shares correlation: share_id -> PendingShare
    std::mutex m_shares_mutex;
    uint8_t m_next_share_id{1};
    std::unordered_map<uint8_t, PendingShare> m_pending_shares;

    // Upstream methods
    kj::Promise<void> onUpstreamConnect(kj::AsyncIoStream& stream);
    kj::Promise<void> upstreamReadLoop(kj::AsyncIoStream& stream);
    void handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg);
    void onUpstreamDisconnect(bool was_connected);
    void updateSlicerGeometryLocked(uint8_t budget, uint8_t min_budget, uint8_t slot_bytes);

    // Downstream server methods
    kj::Promise<void> listenDownstream();
    kj::Promise<void> acceptLoop(kj::ConnectionReceiver& receiver);
    kj::Promise<void> handleClient(kj::Own<kj::AsyncIoStream> stream);
    kj::Promise<void> clientReadLoop(std::shared_ptr<Sv1Session> session);
    void processClientLine(const std::shared_ptr<Sv1Session>& session, std::string_view line);

    // Write helpers for downstream
    void enqueueToClient(const std::shared_ptr<Sv1Session>& session, std::shared_ptr<const std::string> msg);
    void enqueueClientShutdown(const std::shared_ptr<Sv1Session>& session);
    std::span<const uint8_t> effectiveMinerGraffiti(const MiningJobData& jd) const;
    void broadcastNotify(const Sv1NotifyParams& notify);
    uint32_t currentServerVersionMask();
    // Caller must hold m_sessions_mutex; updates the session and pushes
    // mining.set_version_mask when the effective mask changed.
    void syncSessionVersionMask(const std::shared_ptr<Sv1Session>& session, uint32_t server_mask);
    void broadcastVersionMask(uint32_t server_mask);

    // TaskSet declared last so it cancels active tasks first on destruction
    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
