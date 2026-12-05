#pragma once

#include "stratum-local/sv1/sv1_protocol.h"
#include "stratum-local/sv1/coinbase_splitter.h"
#include "stratum-local/stratum_intermediary.h"
#include "stratum-local/vardiff.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/common.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/framing.h"
#include "stratum-local/upstream_connection.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>
#include <capnp/message.h>
#include <capnp/serialize.h>

#include <deque>
#include <memory>
#include <unordered_map>
#include <string>
#include <atomic>
#include <mutex>

namespace stratum_local {

struct Sv1UpstreamConfig {
    std::string upstream_host{"127.0.0.1"};
    uint16_t upstream_port{3333};
    Endpoint upstream_endpoint{Endpoint::parse("tcp://127.0.0.1:3333")};
    std::string upstream{"127.0.0.1:3333"};
    std::string user{"proxy_worker"};
    std::string pass{"x"};
    Endpoint listen_endpoint;
    std::vector<Endpoint> extra_listen_endpoints;
    bool listen_set{false};
    std::string config_file_path;
    LogLevel log_level{LogLevel::INFO};
    // Pool difficulty acts as a one-way ceiling (D_down <= D_up) while
    // connected; these values are restored on disconnect.
    VardiffConfig vardiff;
    uint32_t version_rolling_mask{0x1fffffe0}; // Requested nVersion rolling mask; pool may narrow it
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstream SV1 pool (0 = disabled)
    std::string identity{"sl-sv1-upstream"};
    std::string server_agent{"sl-sv1-upstream/" STRATUM_LOCAL_VERSION};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()

    Endpoint effective_upstream_endpoint() const {
        if (upstream_endpoint.type == EndpointType::UNIX_SOCKET ||
            upstream_endpoint.type == EndpointType::IN_PROCESS) {
            return upstream_endpoint;
        }
        if (upstream_port == 0 || upstream_host.rfind("unix:", 0) == 0 || (!upstream_host.empty() && (upstream_host.front() == '/' || upstream_host.front() == '@'))) {
            return Endpoint::parse(upstream_host, upstream_port);
        }
        if (upstream_port != 3333 || upstream_host != "127.0.0.1") {
            return Endpoint::parse(upstream_host + ":" + std::to_string(upstream_port), upstream_port);
        }
        if (!upstream.empty() && upstream != "127.0.0.1:3333") {
            return Endpoint::parse(upstream, 3333, "127.0.0.1");
        }
        return upstream_endpoint;
    }
};

class Sv1UpstreamBridge : public kj::AsyncObject {
public:
    Sv1UpstreamBridge(
        kj::AsyncIoContext& context,
        Sv1UpstreamConfig config);
    ~Sv1UpstreamBridge();

    kj::Promise<void> start();
    void stop();

private:
    struct PendingSubmit {
        uint32_t session_id{0};
        uint8_t share_id{0};
        double effective_target_diff{0.0};
        bool block_found{false};
        kj::Own<kj::PromiseFulfiller<StratumTcpServer::ShareResult>> fulfiller;
    };

    // The pool's notify version is the base for BIP 310: mining.submit carries only
    // the bits the miner rolled, so the job version is kept for the XOR.
    // job_data is kept so Sv1UpstreamBridge can validate PoW locally, absorb shares
    // between D_down and D_up, and run independent per-miner downstream vardiff.
    struct DownstreamJob {
        std::string pool_job_id;
        uint32_t version{0};
        std::shared_ptr<const MiningJobData> job_data;
    };

    kj::AsyncIoContext& m_context;
    Sv1UpstreamConfig m_config;
    std::atomic<bool> m_running{true};

    // Upstream pool connection and buffer
    std::unique_ptr<UpstreamConnection> m_pool_conn;
    std::string m_read_buf;
    std::vector<uint8_t> m_extranonce1;
    uint8_t m_extranonce2_size{4};
    uint64_t m_next_req_id{1};
    uint32_t m_version_rolling_mask{0x1fffffe0};
    bool m_version_rolling_negotiated{false};
    std::array<uint8_t, 32> m_upstream_target{target_from_difficulty(1.0)};
    bool m_has_upstream_target{false};

    // Pool job ids are opaque strings and can exceed 32 bits (ckpool sends 16 hex digits),
    // so downstream uses its own counter and the maps translate back on submit.
    std::mutex m_jobs_mutex;
    std::unordered_map<uint32_t, DownstreamJob> m_job_ids;
    std::unordered_map<std::string, uint32_t> m_pool_job_ids;
    std::deque<uint32_t> m_job_order;
    uint32_t m_next_job_id{1};
    bool m_suggested_this_session{false};

    // Downstream declared hashrate, used only to suggest a pool difficulty.
    std::mutex m_clients_mutex;
    std::unordered_map<uint32_t, uint64_t> m_client_hashrates;
    uint64_t m_next_misc_req_id{90};

    // Downstream server
    std::unique_ptr<StratumTcpServer> m_tcp_server;
    std::vector<kj::Own<kj::ConnectionReceiver>> m_downstream_receivers;

    // Pending submits: req_id -> PendingSubmit
    std::mutex m_submits_mutex;
    std::unordered_map<uint64_t, PendingSubmit> m_pending_submits;
    DuplicateShareFilter m_duplicate_shares;

    kj::Promise<void> onPoolConnect();
    kj::Promise<void> poolReadLoop(kj::AsyncIoStream& stream);
    void processPoolLine(std::string line);
    void onPoolDisconnect(bool was_connected);

    // Share submission from downstream Stratum Local miner
    kj::Promise<StratumTcpServer::ShareResult> handleDownstreamShare(
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<ClientSession> session);

    // Ask the pool for a difficulty that matches the connected downstream hashrate.
    void suggest_pool_difficulty();

    // TaskSet declared last so it cancels active tasks first on destruction
    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
