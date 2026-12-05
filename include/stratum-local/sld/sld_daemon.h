#pragma once

#include "stratum-local/sld/topology.h"
#include "stratum-local/server/stratum_server_daemon.h"
#include "stratum-local/router/stratum_router.h"
#include "stratum-local/pool/stratum_pool.h"
#include "stratum-local/tag/stratum_tag.h"
#include "stratum-local/sv1/sv1_downstream.h"
#include "stratum-local/sv1/sv1_upstream.h"
#include "stratum-local/observer/stratum_observer.h"
#include "stratum-local/framing.h"

#include <kj/async-io.h>

#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace stratum_local {

/**
 * Unified single-process daemon hosting a full topology of Stratum Local
 * components connected via in-process KJ TwoWayPipes (inproc://) and/or
 * explicit TCP/TLS/Unix endpoints.
 */
class SldDaemon {
public:
    SldDaemon(kj::AsyncIoContext& context, TopologyConfig config);
    ~SldDaemon();

    SldDaemon(const SldDaemon&) = delete;
    SldDaemon& operator=(const SldDaemon&) = delete;

    // Pre-flight checks (e.g. PPLNS state-file gating for pool nodes).
    bool prepare(std::string& err_msg);

    // Starts all components in topological order (upstreams before downstreams).
    kj::Promise<void> start();

    // Stops all components cleanly in reverse topological order.
    void stop();

    // Logs a structured summary of the resolved topology and wiring.
    static void logTopologySummary(const TopologyConfig& config);

    // Counts components exposing at least one non-inproc external listener.
    static size_t countExternalListeners(const TopologyConfig& config);
    // Per-component connection cap when splitting RLIMIT_NOFILE across external listeners.
    static size_t externalListenerCap(const TopologyConfig& config);

    size_t componentCount() const { return m_config.nodes.size(); }

private:
    struct RunningComponent {
        std::string id;
        ComponentKind kind{ComponentKind::SERVER};

        std::unique_ptr<StratumServerDaemon> server;
        std::unique_ptr<StratumRouter> router;
        std::unique_ptr<StratumPool> pool;
        std::unique_ptr<StratumTag> tag;
        std::unique_ptr<Sv1DownstreamGateway> sv1_listener;
        std::unique_ptr<Sv1UpstreamBridge> sv1_upstream;
        std::unique_ptr<StratumObserver> observer;

        void stop();
    };

    kj::AsyncIoContext& m_context;
    TopologyConfig m_config;
    std::atomic<bool> m_running{false};
    std::vector<RunningComponent> m_components;

    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
