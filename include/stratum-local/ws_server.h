#pragma once

#include "stratum-local/common.h"
#include "stratum-local/job_buffer.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/json_codec.h"
#include "stratum-local/meta_enricher.h"
#include "stratum-local/server_session_common.h"
#include "stratum-local/validator.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>
#include <kj/compat/http.h>
#include <capnp/message.h>

#include <unordered_map>
#include <memory>
#include <atomic>
#include <functional>
#include <mutex>
#include <vector>
#include <string>
#include <optional>
#include <deque>

namespace stratum_local {

enum class SessionType {
    CAPNP, // Opcode 0x2 binary
    JSON   // Opcode 0x1 text
};

struct OutboundWsMessage {
    bool is_json{false};
    std::shared_ptr<const std::string> text;
    JobBuffer binary;
};

struct WsClientSession : SessionProtocolState {
    SessionType type{SessionType::CAPNP};

    kj::WebSocket* ws{nullptr};
    bool is_closed{false};
    size_t pending_outbound{0};
    kj::Promise<void> outbound_chain{kj::READY_NOW};
};

struct WsShareResult {
    stratum::capnp::ShareStatus status{stratum::capnp::ShareStatus::ACCEPTED};
    std::string reason{""};
    bool block_found{false};
    std::optional<std::array<uint8_t, 32>> new_target{std::nullopt};
    double share_diff{1.0};
    std::string share_hash_rpc;
};

struct ServerTelemetryStats {
    size_t active_tcp_clients{0};
    size_t active_ws_clients{0};
    size_t active_capnp_clients{0};
    size_t active_json_clients{0};
    size_t active_miners{0};
    double estimated_hashrate_h_s{0.0};
    uint64_t total_shares_accepted{0};
    uint64_t total_shares_rejected{0};
    uint32_t tip_height{0};
};

using StatsProvider = std::function<ServerTelemetryStats()>;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wnon-virtual-dtor"
class StratumWsServer final : public kj::HttpService {
public:
    explicit StratumWsServer(uint16_t port = 8080, bool accept_shares = false, std::vector<std::string> allowed_origins = {});
    ~StratumWsServer();
#pragma GCC diagnostic pop

    const kj::HttpHeaderTable& getHeaderTable() const { return *m_header_table; }

    // Configuration
    void setAcceptShares(bool accept) { m_accept_shares = accept; }
    bool isAcceptSharesEnabled() const { return m_accept_shares; }
    void setMaxConnections(size_t max_connections) {
        m_max_connections.store(max_connections, std::memory_order_relaxed);
    }
    size_t getMaxConnections() const {
        return m_max_connections.load(std::memory_order_relaxed);
    }

    void setNetworkMagic(uint32_t magic) {
        m_network_magic = magic;
        bool is_testnet = (magic != 0xD9B4BEF9);
        std::string hrp = (magic == 0xDAB5BFFA) ? "bcrt" : ((magic == 0xD9B4BEF9) ? "bc" : "tb");
        m_meta_enricher.setNetworkParams(is_testnet, std::move(hrp));
    }
    uint32_t getNetworkMagic() const { return m_network_magic; }

    // Server identity and agent banner for RegisterResponse
    void setServerIdentity(std::string identity) { m_server_identity = std::move(identity); }
    const std::string& getServerIdentity() const { return m_server_identity; }
    void setServerAgent(std::string agent) { m_server_agent = std::move(agent); }
    const std::string& getServerAgent() const { return m_server_agent; }

    // Shared protocol policy controls (aligned with StratumServer)
    void setNetworkTarget(std::array<uint8_t, 32> net_target) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_network_target = net_target;
    }
    std::array<uint8_t, 32> getNetworkTarget() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_network_target;
    }
    void setVardiffEngine(std::shared_ptr<VardiffEngine> engine) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_vardiff = std::move(engine);
    }
    std::shared_ptr<VardiffEngine> getVardiffEngine() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_vardiff;
    }
    void setValidator(std::shared_ptr<StratumValidator> validator) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_validator = std::move(validator);
    }
    std::shared_ptr<StratumValidator> getValidator() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_validator;
    }
    void setMaxHashrate(uint64_t max_hashrate) { m_max_hashrate = max_hashrate; }
    uint64_t getMaxHashrate() const { return m_max_hashrate; }
    void setInitialTargetForZeroNominal(bool enabled) {
        m_initial_target_for_zero_nominal.store(enabled);
    }

    PrefixSlicer& slicer() { return m_slicer; }
    const PrefixSlicer& slicer() const { return m_slicer; }

    void setAllowedOrigins(std::vector<std::string> origins) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_allowed_origins = std::move(origins);
    }
    std::vector<std::string> getAllowedOrigins() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_allowed_origins;
    }

    // Static CSWSH validation
    static bool isOriginAllowed(kj::StringPtr origin, const std::vector<std::string>& allowed_origins);

    // HTTP / WebSocket entry point
    kj::Promise<void> request(
        kj::HttpMethod method,
        kj::StringPtr url,
        const kj::HttpHeaders& headers,
        kj::AsyncInputStream& requestBody,
        Response& response) override;

    // Ingest an already upgraded or synthetic WebSocket session
    kj::Promise<void> acceptSession(kj::Own<kj::WebSocket> ws, SessionType type = SessionType::CAPNP);

    // Broadcast a new mining job to all connected active clients
    kj::Promise<void> broadcastMiningJob(JobBuffer serialized_capnp_job);

    // Thread-safe broadcast queuing and processing on the event loop thread
    void queueBroadcast(JobBuffer job);
    void processPendingBroadcasts();

    // Cache latest block template for instant delivery to new registrants & GET /job.json
    void setCurrentJob(JobBuffer job);

    void setCurrentJobJson(std::string job_json);
    std::string getCurrentJobJson() const;

    // Share submission callback
    using ShareCallback = std::function<WsShareResult(const stratum::capnp::SubmitShare::Reader& share, std::shared_ptr<WsClientSession> session)>;

    void setShareCallback(ShareCallback cb) { m_share_callback = std::move(cb); }

    // Diagnostic queries
    size_t activeClientCount() const;
    size_t activeCapnpClientCount() const;
    size_t activeJsonClientCount() const;
    std::string generatePrometheusMetrics() const;

    void setStatsProvider(StatsProvider provider) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stats_provider = std::move(provider);
    }

private:
    uint16_t m_port;
    bool m_accept_shares{false};
    std::vector<std::string> m_allowed_origins;
    std::atomic<uint64_t> m_next_client_id{1};
    std::atomic<size_t> m_max_connections{0};

    kj::HttpHeaderTable::Builder m_header_table_builder;
    kj::HttpHeaderId m_hdr_sec_websocket_protocol;
    kj::HttpHeaderId m_hdr_origin;
    kj::HttpHeaderId m_hdr_access_control_allow_origin;
    kj::HttpHeaderId m_hdr_access_control_allow_methods;
    kj::HttpHeaderId m_hdr_access_control_allow_headers;
    kj::Own<const kj::HttpHeaderTable> m_header_table;

    mutable std::mutex m_mutex;
    PrefixSlicer m_slicer;
    std::unordered_map<uint32_t, std::shared_ptr<WsClientSession>> m_sessions;
    JobBuffer m_current_job;
    std::string m_current_job_json;
    std::shared_ptr<const std::string> m_current_job_json_ptr;
    std::vector<JobBuffer> m_pending_broadcasts;
    std::vector<std::shared_ptr<const std::string>> m_pending_json_broadcasts;
    ShareCallback m_share_callback;
    StatsProvider m_stats_provider;

    JsonTranscoder m_json_transcoder;
    MetaEnricher m_meta_enricher;
    std::shared_ptr<VardiffEngine> m_vardiff{std::make_shared<VardiffEngine>()};
    std::shared_ptr<StratumValidator> m_validator;
    std::array<uint8_t, 32> m_network_target{};
    uint64_t m_max_hashrate{0};
    std::atomic<bool> m_initial_target_for_zero_nominal{false};
    uint32_t m_network_magic{0xD9B4BEF9};
    std::string m_server_identity;
    std::string m_server_agent{"sl-server/" STRATUM_LOCAL_VERSION};

    // Outbound message queue and serialization helper
    kj::Promise<void> enqueueMessage(
        const std::shared_ptr<WsClientSession>& session,
        OutboundWsMessage msg,
        bool want_promise = false);

    kj::Promise<void> enqueueCapnpMessage(
        const std::shared_ptr<WsClientSession>& session,
        capnp::MessageBuilder& msg,
        bool is_json,
        bool want_promise = false);

    // Handle an individual established WebSocket connection
    kj::Promise<void> handleConnection(kj::Own<kj::WebSocket> ws, uint32_t session_id);

    // Dispatch binary Cap'n Proto frame (opcode 0x2)
    kj::Promise<void> dispatchBinaryMessage(
        kj::WebSocket& ws,
        std::shared_ptr<WsClientSession> session,
        kj::ArrayPtr<const kj::byte> bytes);

    // Dispatch text JSON frame (opcode 0x1)
    kj::Promise<void> dispatchJsonMessage(
        kj::WebSocket& ws,
        std::shared_ptr<WsClientSession> session,
        kj::StringPtr text);

    // Unified protocol handlers for both binary Cap'n Proto and JSON WebSocket sessions
    kj::Promise<void> handleRegisterCommon(
        kj::WebSocket& ws,
        std::shared_ptr<WsClientSession> session,
        const stratum::capnp::RegisterRequest::Reader& req,
        bool is_json);

    kj::Promise<void> handleSubmitShareCommon(
        kj::WebSocket& ws,
        std::shared_ptr<WsClientSession> session,
        const stratum::capnp::SubmitShare::Reader& share,
        bool is_json);
};

using StratumHttpServer = StratumWsServer;

} // namespace stratum_local
