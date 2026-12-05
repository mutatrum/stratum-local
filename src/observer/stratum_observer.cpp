#include "stratum-local/observer/stratum_observer.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/logging.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>

namespace stratum_local {

StratumObserver::StratumObserver(kj::AsyncIoContext& context, ObserverConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_ws_server(m_config.listen_endpoint.port, m_config.accept_shares, m_config.allowed_origins),
      m_tasks(m_task_error_handler) {

    if (m_config.max_connections > 0) {
        m_ws_server.setMaxConnections(m_config.max_connections);
    }

    m_ws_server.setStatsProvider([this]() -> ServerTelemetryStats {
        ServerTelemetryStats stats;
        stats.active_ws_clients = m_ws_server.activeClientCount();
        stats.active_capnp_clients = m_ws_server.activeCapnpClientCount();
        stats.active_json_clients = m_ws_server.activeJsonClientCount();
        stats.active_miners = stats.active_ws_clients;
        stats.tip_height = m_tip_height.load(std::memory_order_relaxed);
        stats.total_shares_accepted = m_total_shares_accepted.load(std::memory_order_relaxed);
        stats.total_shares_rejected = m_total_shares_rejected.load(std::memory_order_relaxed);
        return stats;
    });

    m_upstream = std::make_unique<UpstreamConnection>(
        m_context,
        m_config.upstream_endpoint,
        UpstreamConnection::Callbacks{
            .display_name = [this]() {
                return !m_server_identity.empty()
                    ? m_server_identity
                    : m_config.upstream_endpoint.to_string();
            },
            .on_connect = [this](kj::AsyncIoStream& stream) { return onUpstreamConnect(stream); },
            .read_loop = [this](kj::AsyncIoStream& stream) { return upstreamReadLoop(stream); },
            .on_disconnect = [](bool) {},
        },
        2 * kj::SECONDS,
        m_config.upstream_timeout_seconds * kj::SECONDS);
}

StratumObserver::~StratumObserver() {
    stop();
}

void StratumObserver::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    m_tasks.clear();
    if (m_upstream) {
        m_upstream->stop();
    }
    m_http_server.reset();
    m_http_receiver = nullptr;
}

kj::Promise<void> StratumObserver::start() {
    auto& timer = m_context.provider->getTimer();
    m_http_server = std::make_unique<kj::HttpServer>(
        timer, m_ws_server.getHeaderTable(), m_ws_server);

    return m_config.listen_endpoint.listen(m_context, m_config.reuse_port)
        .then([this](kj::Own<kj::ConnectionReceiver> receiver) {
            m_http_receiver = kj::mv(receiver);
            SL_LOG_INFO("[NET] Listening: peer=" << m_config.listen_endpoint.to_string()
                        << " role=http/ws"
                        << (m_config.reuse_port ? " reuseport=true" : ""));
            m_tasks.add(m_http_server->listenHttp(*m_http_receiver));
            if (m_upstream) {
                m_upstream->start();
            }
        });
}

kj::Promise<void> StratumObserver::onUpstreamConnect(kj::AsyncIoStream& stream) {
    UpstreamRegistrationConfig reg_cfg;
    reg_cfg.user_identity = !m_config.identity.empty() ? m_config.identity : "sl-observer";
    reg_cfg.nominal_hashrate = 0;
    reg_cfg.user_agent = "sl-observer/" STRATUM_LOCAL_VERSION;
    reg_cfg.expected_magic = m_config.magic;

    return performUpstreamRegistration(stream, m_config.upstream_endpoint.to_string(), reg_cfg)
        .then([this](UpstreamSessionInfo info) {
            m_server_identity = std::move(info.server_identity);
            m_server_agent = std::move(info.server_agent);
            m_session_extranonce = std::move(info.session_extranonce);
            m_ws_server.setServerIdentity(m_server_identity);
            m_ws_server.setServerAgent(m_server_agent);
            m_ws_server.setNetworkMagic(info.network_magic);
        });
}

kj::Promise<void> StratumObserver::upstreamReadLoop(kj::AsyncIoStream& stream) {
    if (!m_running.load() || !m_upstream || !m_upstream->isStreamOpen()) {
        return kj::READY_NOW;
    }

    return readFrame(stream).then([this, &stream](kj::Array<capnp::word> words) mutable -> kj::Promise<void> {
        auto bytes = words.asBytes();
        std::vector<uint8_t> frame_bytes(bytes.begin(), bytes.end());

        capnp::FlatArrayMessageReader reader(words);
        stratum::capnp::StratumMessage::Reader msg;
        std::string err;
        if (!MessageValidator::validateReader(reader, msg, err, /*allow_unknown_union_tag=*/true)) {
            SL_LOG_ERROR("[UPSTREAM] Invalid message, closing connection: " << err);
            return KJ_EXCEPTION(DISCONNECTED, "Invalid upstream message: " + err);
        }
        if (m_upstream) {
            m_upstream->notifyActivity();
        }

        if (msg.isMiningJob()) {
            auto job = msg.getMiningJob();
            m_tip_height.store(job.getHeight(), std::memory_order_relaxed);
            SL_LOG_INFO("[JOB] Received: height=" << job.getHeight()
                        << " id=" << job.getJobId()
                        << " reward=" << job.getTotalSats() << " sats");

            auto frame_shared = makeJobBuffer(std::move(frame_bytes));
            m_ws_server.setCurrentJob(frame_shared);
            m_ws_server.queueBroadcast(std::move(frame_shared));
            m_ws_server.processPendingBroadcasts();
        } else if (msg.isSetTarget()) {
            SL_LOG_DEBUG("[UPSTREAM] Received SetTarget");
        }

        return upstreamReadLoop(stream);
    });
}

} // namespace stratum_local
