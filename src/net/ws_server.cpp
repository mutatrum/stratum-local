#include "stratum-local/ws_server.h"
#include "stratum-local/framing.h"
#include "stratum-local/message_validator.h"
#include "web_dashboard_html.h"

#include <capnp/serialize.h>
#include <kj/debug.h>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cctype>

namespace stratum_local {

StratumWsServer::StratumWsServer(uint16_t port, bool accept_shares, std::vector<std::string> allowed_origins)
    : m_port(port),
      m_accept_shares(accept_shares),
      m_allowed_origins(std::move(allowed_origins)),
      m_hdr_sec_websocket_protocol(m_header_table_builder.add("Sec-WebSocket-Protocol")),
      m_hdr_origin(m_header_table_builder.add("Origin")),
      m_hdr_access_control_allow_origin(m_header_table_builder.add("Access-Control-Allow-Origin")),
      m_hdr_access_control_allow_methods(m_header_table_builder.add("Access-Control-Allow-Methods")),
      m_hdr_access_control_allow_headers(m_header_table_builder.add("Access-Control-Allow-Headers")),
      m_header_table(m_header_table_builder.build()) {
    m_max_connections.store(default_connection_cap(), std::memory_order_relaxed);
}

StratumWsServer::~StratumWsServer() = default;

bool StratumWsServer::isOriginAllowed(kj::StringPtr origin_ptr, const std::vector<std::string>& allowed_origins) {
    if (origin_ptr == nullptr || origin_ptr.size() == 0) {
        return true; // No Origin header (CLI, curl, native tools) -> Allowed
    }

    std::string origin(origin_ptr.cStr(), origin_ptr.size());

    // Extract scheme: "http://" or "https://"
    std::string_view host_port;
    if (origin.starts_with("http://")) {
        host_port = std::string_view(origin).substr(7);
    } else if (origin.starts_with("https://")) {
        host_port = std::string_view(origin).substr(8);
    } else {
        return false;
    }

    // Extract host (handle IPv6 bracket notation [::1] and optional port)
    std::string_view host;
    if (host_port.starts_with("[")) {
        size_t close_bracket = host_port.find(']');
        if (close_bracket == std::string_view::npos) {
            return false;
        }
        host = host_port.substr(0, close_bracket + 1);
    } else {
        size_t colon_pos = host_port.find(':');
        if (colon_pos != std::string_view::npos) {
            host = host_port.substr(0, colon_pos);
        } else {
            size_t slash_pos = host_port.find('/');
            if (slash_pos != std::string_view::npos) {
                host = host_port.substr(0, slash_pos);
            } else {
                host = host_port;
            }
        }
    }

    std::string host_lower(host);
    std::transform(host_lower.begin(), host_lower.end(), host_lower.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });

    // 1. Loopback addresses
    if (host_lower == "localhost" || host_lower == "127.0.0.1" || host_lower == "[::1]") {
        return true;
    }

    // 2. Local mDNS domains
    if (host_lower == "local" || host_lower.ends_with(".local")) {
        return true;
    }

    // 3. User-configured allowed origins
    for (const auto& allowed : allowed_origins) {
        if (allowed.empty()) continue;
        if (allowed == "*") return true;

        std::string allowed_lower = allowed;
        std::transform(allowed_lower.begin(), allowed_lower.end(), allowed_lower.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        if (origin == allowed || host_lower == allowed_lower) {
            return true;
        }

        if (allowed_lower.starts_with("*.")) {
            std::string suffix = allowed_lower.substr(1);
            if (host_lower.ends_with(suffix)) {
                return true;
            }
        } else if (allowed_lower.starts_with(".")) {
            if (host_lower.ends_with(allowed_lower)) {
                return true;
            }
        } else {
            if (host_lower.ends_with("." + allowed_lower)) {
                return true;
            }
        }
    }

    return false;
}

namespace {

bool has_subprotocol_token(std::string_view header_val, std::string_view target_token) {
    size_t start = 0;
    while (start < header_val.size()) {
        size_t comma = header_val.find(',', start);
        std::string_view token = (comma == std::string_view::npos)
            ? header_val.substr(start)
            : header_val.substr(start, comma - start);
        while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front()))) {
            token.remove_prefix(1);
        }
        while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back()))) {
            token.remove_suffix(1);
        }
        if (token == target_token) {
            return true;
        }
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return false;
}

} // anonymous namespace

kj::Promise<void> StratumWsServer::request(
    kj::HttpMethod method,
    kj::StringPtr url,
    const kj::HttpHeaders& headers,
    kj::AsyncInputStream& /*requestBody*/,
    Response& response) {

    // 1. Handle WebSocket Upgrade Handshakes
    if (headers.isWebSocket()) {
        auto origin = headers.get(m_hdr_origin);
        auto subprotocol = headers.get(m_hdr_sec_websocket_protocol);

        // Enforce CSWSH Origin validation uniformly across ALL WebSocket routes
        // (JSON and binary Cap'n Proto alike). Native clients without an Origin
        // header pass through; browser origins must match loopback, .local, or
        // the configured --allowed-origins whitelist.
        KJ_IF_MAYBE(orig, origin) {
            if (!isOriginAllowed(*orig, m_allowed_origins)) {
                return response.sendError(
                    403, "Forbidden: Cross-Site WebSocket Hijacking (CSWSH) protection rejected Origin", *m_header_table);
            }
        }

        auto first_subprotocol_token = [](std::string_view header_val) -> std::string {
            size_t comma = header_val.find(',');
            std::string_view token = (comma == std::string_view::npos) ? header_val : header_val.substr(0, comma);
            while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front()))) {
                token.remove_prefix(1);
            }
            while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back()))) {
                token.remove_suffix(1);
            }
            return std::string(token);
        };

        if (url == "/ws/json") {
            // The URL path /ws/json defines JSON streaming intent; Sec-WebSocket-Protocol header is optional.
            // Per RFC 6455 §4.2.2, only echo a single selected subprotocol if the client sent one.
            // Keep selected_protocol alive until acceptWebSocket() consumes resp_headers.
            std::string selected_protocol;
            kj::HttpHeaders resp_headers(*m_header_table);
            KJ_IF_MAYBE(proto, subprotocol) {
                selected_protocol = first_subprotocol_token(std::string_view(proto->cStr(), proto->size()));
                if (!selected_protocol.empty()) {
                    resp_headers.set(m_hdr_sec_websocket_protocol, selected_protocol);
                }
            }
            auto ws = response.acceptWebSocket(resp_headers);
            return acceptSession(kj::mv(ws), SessionType::JSON);
        }

        if (url == "/ws/capnp" || url == "/ws") {
            // Canonical BIP Appendix A.4 subprotocol is strictly "stratum-local".
            // Per RFC 6455 §4.2.2, only include Sec-WebSocket-Protocol in the 101 response
            // when the client actually requested it.
            kj::HttpHeaders resp_headers(*m_header_table);
            KJ_IF_MAYBE(proto, subprotocol) {
                std::string_view sv(proto->cStr(), proto->size());
                if (!has_subprotocol_token(sv, "stratum-local")) {
                    return response.sendError(400, "Bad Request: Sec-WebSocket-Protocol stratum-local required", *m_header_table);
                }
                resp_headers.set(m_hdr_sec_websocket_protocol, "stratum-local");
            }
            auto ws = response.acceptWebSocket(resp_headers);
            return acceptSession(kj::mv(ws), SessionType::CAPNP);
        }

        if (url == "/" || url == "") {
            KJ_IF_MAYBE(proto, subprotocol) {
                std::string_view sv(proto->cStr(), proto->size());
                const char* json_proto = nullptr;
                if (has_subprotocol_token(sv, "stratum-local-json")) {
                    json_proto = "stratum-local-json";
                } else if (has_subprotocol_token(sv, "stratum-local.json.v1")) {
                    json_proto = "stratum-local.json.v1";
                } else if (has_subprotocol_token(sv, "json")) {
                    json_proto = "json";
                }
                if (json_proto != nullptr) {
                    kj::HttpHeaders resp_headers(*m_header_table);
                    resp_headers.set(m_hdr_sec_websocket_protocol, json_proto);
                    auto ws = response.acceptWebSocket(resp_headers);
                    return acceptSession(kj::mv(ws), SessionType::JSON);
                }
                if (has_subprotocol_token(sv, "stratum-local")) {
                    kj::HttpHeaders resp_headers(*m_header_table);
                    resp_headers.set(m_hdr_sec_websocket_protocol, "stratum-local");
                    auto ws = response.acceptWebSocket(resp_headers);
                    return acceptSession(kj::mv(ws), SessionType::CAPNP);
                }
                return response.sendError(400, "Bad Request: Unsupported Sec-WebSocket-Protocol", *m_header_table);
            }

            // Default to canonical binary Cap'n Proto when no subprotocol specified on root.
            // Per RFC 6455 §4.2.2, omit Sec-WebSocket-Protocol when the client did not send one.
            kj::HttpHeaders resp_headers(*m_header_table);
            auto ws = response.acceptWebSocket(resp_headers);
            return acceptSession(kj::mv(ws), SessionType::CAPNP);
        }

        return response.sendError(404, "Not Found: Invalid WebSocket endpoint", *m_header_table);
    }

    // 2. CORS Preflight (OPTIONS)
    if (method == kj::HttpMethod::OPTIONS) {
        kj::HttpHeaders resp_headers(*m_header_table);
        resp_headers.set(m_hdr_access_control_allow_origin, "*");
        resp_headers.set(m_hdr_access_control_allow_methods, "GET, OPTIONS");
        resp_headers.set(m_hdr_access_control_allow_headers, "*");
        auto out = response.send(204, "No Content", resp_headers, static_cast<uint64_t>(0));
        return kj::READY_NOW;
    }

    // 3. HTTP GET Routes
    if (method == kj::HttpMethod::GET) {
        // A. Candidate Block Template REST Polling (/job.json)
        if (url == "/job.json" || url.startsWith("/job.json?")) {
            std::string job_json;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                job_json = m_current_job_json;
            }
            if (job_json.empty()) {
                job_json = "{}";
            }

            kj::HttpHeaders resp_headers(*m_header_table);
            resp_headers.set(kj::HttpHeaderId::CONTENT_TYPE, "application/json");
            resp_headers.set(m_hdr_access_control_allow_origin, "*");
            auto out = response.send(200, "OK", resp_headers, static_cast<uint64_t>(job_json.size()));
            auto slice = kj::arrayPtr(job_json.data(), job_json.size());
            return out->write(slice.begin(), slice.size()).attach(kj::mv(out), kj::mv(job_json));
        }

        // B. Prometheus Observability Metrics (/metrics)
        if (url == "/metrics" || url.startsWith("/metrics?")) {
            std::string metrics = generatePrometheusMetrics();
            kj::HttpHeaders resp_headers(*m_header_table);
            resp_headers.set(kj::HttpHeaderId::CONTENT_TYPE, "text/plain; version=0.0.4");
            auto out = response.send(200, "OK", resp_headers, static_cast<uint64_t>(metrics.size()));
            auto slice = kj::arrayPtr(metrics.data(), metrics.size());
            return out->write(slice.begin(), slice.size()).attach(kj::mv(out), kj::mv(metrics));
        }

        // C. Embedded Web Dashboard (/ or /index.html)
        if (url == "/" || url == "/index.html") {
            kj::HttpHeaders resp_headers(*m_header_table);
            resp_headers.set(kj::HttpHeaderId::CONTENT_TYPE, "text/html; charset=utf-8");
            auto out = response.send(200, "OK", resp_headers, static_cast<uint64_t>(kWebDashboardHtml.size()));
            return out->write(kWebDashboardHtml.data(), kWebDashboardHtml.size()).attach(kj::mv(out));
        }

        // D. Service Status (/status)
        if (url == "/status") {
            ServerTelemetryStats stats;
            StatsProvider provider;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                provider = m_stats_provider;
            }

            if (provider) {
                stats = provider();
            } else {
                stats.active_ws_clients = activeClientCount();
                stats.active_capnp_clients = activeCapnpClientCount();
                stats.active_json_clients = activeJsonClientCount();
                stats.active_miners = stats.active_ws_clients;
            }

            std::ostringstream json;
            json << "{\n"
                 << "  \"service\": \"sl-observer\",\n"
                 << "  \"version\": \"" STRATUM_LOCAL_VERSION "\",\n"
                 << "  \"protocol\": \"stratum-local\",\n"
                 << "  \"json_protocol\": \"stratum-local-json\",\n"
                 << "  \"active_miners\": " << stats.active_miners << ",\n"
                 << "  \"active_tcp_clients\": " << stats.active_tcp_clients << ",\n"
                 << "  \"active_ws_clients\": " << stats.active_ws_clients << ",\n"
                 << "  \"active_capnp_clients\": " << stats.active_capnp_clients << ",\n"
                 << "  \"active_json_clients\": " << stats.active_json_clients << ",\n"
                 << "  \"active_clients\": " << stats.active_miners << ",\n"
                 << "  \"estimated_hashrate\": \"" << stratum_local::format_hashrate(stats.estimated_hashrate_h_s) << "\",\n"
                 << "  \"estimated_hashrate_h_s\": " << static_cast<uint64_t>(stats.estimated_hashrate_h_s) << ",\n"
                 << "  \"shares_accepted\": " << stats.total_shares_accepted << ",\n"
                 << "  \"shares_rejected\": " << stats.total_shares_rejected << ",\n"
                 << "  \"tip_height\": " << stats.tip_height << ",\n"
                 << "  \"accept_shares\": " << (m_accept_shares ? "true" : "false") << "\n"
                 << "}\n";
            std::string json_str = json.str();

            kj::HttpHeaders resp_headers(*m_header_table);
            resp_headers.set(kj::HttpHeaderId::CONTENT_TYPE, "application/json");
            resp_headers.set(m_hdr_access_control_allow_origin, "*");
            auto out = response.send(200, "OK", resp_headers, static_cast<uint64_t>(json_str.size()));
            auto slice = kj::arrayPtr(json_str.data(), json_str.size());
            return out->write(slice.begin(), slice.size()).attach(kj::mv(out), kj::mv(json_str));
        }

        return response.sendError(404, "Not Found", *m_header_table);
    }

    return response.sendError(405, "Method Not Allowed", *m_header_table);
}

kj::Promise<void> StratumWsServer::acceptSession(kj::Own<kj::WebSocket> ws, SessionType type) {
    const size_t max_conns = m_max_connections.load(std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (max_conns > 0 && m_sessions.size() >= max_conns) {
            static std::atomic<int64_t> last_warn_sec{-1};
            if (should_log_rate_limited(last_warn_sec)) {
                SL_LOG_WARN("[NET] WS connection cap reached (" << m_sessions.size()
                            << "/" << max_conns << "), rejecting connection");
            }
            auto close_promise = ws->close(1013, "Server full");
            return close_promise.attach(kj::mv(ws));
        }
    }

    uint64_t client_num = m_next_client_id.fetch_add(1);
    auto session = std::make_shared<WsClientSession>();
    session->session_id = static_cast<uint32_t>(client_num);
    session->type = type;

    std::shared_ptr<VardiffEngine> vardiff;
    std::array<uint8_t, 32> net_target{};
    uint32_t sid = session->session_id;
    std::shared_ptr<const std::string> initial_job_json;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        vardiff = m_vardiff;
        net_target = m_network_target;
        m_sessions[sid] = session;
        if (type == SessionType::JSON) {
            initial_job_json = m_current_job_json_ptr;
        }
    }
    if (vardiff) {
        session->vardiff_state = vardiff->initSession(session->session_id, 0, net_target);
        session->target = session->vardiff_state.current_target;
    } else {
        session->target = target_from_difficulty(1.0);
    }

    auto promise = handleConnection(kj::mv(ws), sid);

    if (initial_job_json) {
        OutboundWsMessage msg;
        msg.is_json = true;
        msg.text = initial_job_json;
        enqueueMessage(session, std::move(msg), false);
    }

    return promise;
}

kj::Promise<void> StratumWsServer::enqueueMessage(
    const std::shared_ptr<WsClientSession>& session,
    OutboundWsMessage msg,
    bool want_promise) {

    if (session->ws == nullptr || session->is_closed) {
        return kj::READY_NOW;
    }

    constexpr size_t kMaxWsOutboundQueueDepth = 64;
    if (session->pending_outbound >= kMaxWsOutboundQueueDepth) {
        SL_LOG_WARN("[NET] WS conn=" << session->session_id
                    << " outbound queue full (" << session->pending_outbound
                    << " frames), closing stalled client");
        session->is_closed = true;
        session->ws->abort();
        return kj::READY_NOW;
    }

    ++session->pending_outbound;
    auto next_step = session->outbound_chain.then([session, msg = std::move(msg)]() mutable -> kj::Promise<void> {
        if (session->ws == nullptr || session->is_closed) {
            return kj::READY_NOW;
        }

        if (msg.is_json && msg.text) {
            kj::ArrayPtr<const char> slice(msg.text->data(), msg.text->size());
            return session->ws->send(slice).attach(std::move(msg.text));
        } else if (!msg.is_json && msg.binary) {
            kj::ArrayPtr<const kj::byte> slice(reinterpret_cast<const kj::byte*>(msg.binary->data()), msg.binary->size());
            return session->ws->send(slice).attach(std::move(msg.binary));
        }

        return kj::READY_NOW;
    }).then([session]() {
        if (session->pending_outbound > 0) {
            --session->pending_outbound;
        }
    }).catch_([session](kj::Exception&&) {
        if (session->pending_outbound > 0) {
            --session->pending_outbound;
        }
        session->is_closed = true;
    });

    if (want_promise) {
        auto forked = next_step.fork();
        session->outbound_chain = forked.addBranch().eagerlyEvaluate(nullptr);
        return forked.addBranch();
    } else {
        session->outbound_chain = next_step.eagerlyEvaluate(nullptr);
        return kj::READY_NOW;
    }
}

kj::Promise<void> StratumWsServer::enqueueCapnpMessage(
    const std::shared_ptr<WsClientSession>& session,
    capnp::MessageBuilder& msg,
    bool is_json,
    bool want_promise) {

    OutboundWsMessage out;
    out.is_json = is_json;
    if (is_json) {
        auto root_reader = msg.getRoot<stratum::capnp::StratumMessage>().asReader();
        kj::String base_json = m_json_transcoder.encodeMessage(root_reader);
        std::string enriched_json = m_meta_enricher.enrichMessage(
            root_reader, std::string(base_json.cStr(), base_json.size()));
        out.text = std::make_shared<const std::string>(std::move(enriched_json));
    } else {
        out.binary = serializeCapnpMessage(msg);
    }
    return enqueueMessage(session, std::move(out), want_promise);
}

kj::Promise<void> StratumWsServer::handleConnection(kj::Own<kj::WebSocket> ws, uint32_t session_id) {
    std::shared_ptr<WsClientSession> session;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_sessions.find(session_id);
        if (it == m_sessions.end()) {
            return kj::READY_NOW;
        }
        session = it->second;
    }
    session->ws = ws.get();

    struct ConnectionState {
        kj::Own<kj::WebSocket> ws;
        uint32_t session_id;
        std::shared_ptr<WsClientSession> session;
        StratumWsServer* server;

        kj::Promise<void> loop() {
            const size_t max_rx = (session->type == SessionType::JSON)
                ? MAX_WS_JSON_FRAME_SIZE
                : MAX_FRAME_SIZE;
            return ws->receive(max_rx).then([this](kj::WebSocket::Message msg) mutable -> kj::Promise<void> {
                if (session->is_closed) return kj::READY_NOW;
                if (msg.is<kj::Array<kj::byte>>()) {
                    if (session->type == SessionType::CAPNP) {
                        auto& array = msg.get<kj::Array<kj::byte>>();
                        return server->dispatchBinaryMessage(*ws, session, array.asPtr()).then([this]() {
                            return session->is_closed ? kj::READY_NOW : loop();
                        });
                    } else {
                        session->is_closed = true;
                        return ws->close(1003, "Binary frames unsupported on JSON endpoint; connect to /ws/capnp");
                    }
                } else if (msg.is<kj::String>()) {
                    if (session->type == SessionType::JSON) {
                        auto& text = msg.get<kj::String>();
                        return server->dispatchJsonMessage(*ws, session, text).then([this]() {
                            return session->is_closed ? kj::READY_NOW : loop();
                        });
                    } else {
                        session->is_closed = true;
                        return ws->close(1003, "Text frames unsupported on binary endpoint; use binary Cap'n Proto frames or connect to /ws/json");
                    }
                } else if (msg.is<kj::WebSocket::Close>()) {
                    return kj::READY_NOW;
                }
                return kj::READY_NOW;
            });
        }
    };

    auto state = kj::heap<ConnectionState>(ConnectionState{kj::mv(ws), session_id, session, this});
    auto loop_promise = state->loop();
    return loop_promise.then([session]() {
        session->is_closed = true;
        return kj::mv(session->outbound_chain);
    }).catch_([session](kj::Exception&&) {
        session->is_closed = true;
        return kj::mv(session->outbound_chain);
    }).then([this, session, session_id]() {
        session->ws = nullptr;
        session->outbound_chain = kj::READY_NOW;
        if (session->prefix_alloc) {
            const auto now = std::chrono::steady_clock::now();
            const bool should_quarantine = (session->vardiff_state.total_shares_accepted > 0) ||
                (session->registered_at != std::chrono::steady_clock::time_point{} &&
                 (now - session->registered_at) >= std::chrono::seconds(2));
            m_slicer.release(*session->prefix_alloc, now, should_quarantine);
            session->prefix_alloc.reset();
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        m_sessions.erase(session_id);
    }).catch_([this, session, session_id](kj::Exception&&) {
        session->ws = nullptr;
        session->outbound_chain = kj::READY_NOW;
        if (session->prefix_alloc) {
            const auto now = std::chrono::steady_clock::now();
            const bool should_quarantine = (session->vardiff_state.total_shares_accepted > 0) ||
                (session->registered_at != std::chrono::steady_clock::time_point{} &&
                 (now - session->registered_at) >= std::chrono::seconds(2));
            m_slicer.release(*session->prefix_alloc, now, should_quarantine);
            session->prefix_alloc.reset();
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        m_sessions.erase(session_id);
    }).attach(kj::mv(state));
}

kj::Promise<void> StratumWsServer::dispatchBinaryMessage(
    kj::WebSocket& ws,
    std::shared_ptr<WsClientSession> session,
    kj::ArrayPtr<const kj::byte> bytes) {

    if (bytes.size() == 0 || bytes.size() > MAX_FRAME_SIZE) {
        session->is_closed = true;
        return ws.close(1009, "Binary frame exceeds 1 MiB ceiling");
    }
    if (bytes.size() % sizeof(capnp::word) != 0) {
        session->is_closed = true;
        return ws.close(1002, "Message size must be a multiple of 8 bytes");
    }

    kj::ArrayPtr<const capnp::word> words(reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));

    auto closeWithReason = [&ws](uint16_t code, const std::string& reason) {
        auto owned = kj::str(reason);
        auto ptr = owned.asPtr();
        return ws.close(code, ptr).attach(kj::mv(owned));
    };

    std::string val_err;
    if (!MessageValidator::validateSingleSegmentWords(words, val_err)) {
        SL_LOG_WARN("[CLIENT DISPATCH] Closing WS conn=" << session->session_id
                    << " on invalid binary frame: " << val_err);
        session->is_closed = true;
        return closeWithReason(1003, val_err);
    }

    capnp::FlatArrayMessageReader reader(words);
    stratum::capnp::StratumMessage::Reader stratum_msg;
    if (!MessageValidator::validateReader(reader, stratum_msg, val_err)) {
        SL_LOG_WARN("[CLIENT DISPATCH] Invalid message from conn=" << session->session_id << ": " << val_err);
        session->is_closed = true;
        return closeWithReason(1003, val_err);
    }

    switch (stratum_msg.which()) {
        case stratum::capnp::StratumMessage::REGISTER_REQUEST:
            return handleRegisterCommon(ws, session, stratum_msg.getRegisterRequest(), /*is_json=*/false);
        case stratum::capnp::StratumMessage::SUBMIT_SHARE:
            if (!m_accept_shares) {
                session->is_closed = true;
                return ws.close(1008, "Share submissions disabled");
            }
            return handleSubmitShareCommon(ws, session, stratum_msg.getSubmitShare(), /*is_json=*/false);
        default:
            SL_LOG_WARN("[CLIENT DISPATCH] Closing WS conn=" << session->session_id
                        << " on unexpected binary message type");
            session->is_closed = true;
            return ws.close(1003, "Unexpected message type from client");
    }
}

kj::Promise<void> StratumWsServer::dispatchJsonMessage(
    kj::WebSocket& ws,
    std::shared_ptr<WsClientSession> session,
    kj::StringPtr text) {

    const uint32_t initial_words = static_cast<uint32_t>(
        std::max<size_t>(1024, (text.size() / 16) + 64));
    ::capnp::MallocMessageBuilder msgBuilder(initial_words);
    auto root = msgBuilder.initRoot<stratum::capnp::StratumMessage>();

    try {
        m_json_transcoder.decodeMessage(kj::arrayPtr(text.cStr(), text.size()), root);
    } catch (const kj::Exception&) {
        session->is_closed = true;
        return ws.close(1007, "Invalid JSON StratumMessage payload");
    }

    std::string val_err;
    if (!MessageValidator::validateMessage(root.asReader(), val_err)) {
        SL_LOG_WARN("[CLIENT DISPATCH] Closing WS conn=" << session->session_id
                    << " on invalid JSON message: " << val_err);
        session->is_closed = true;
        auto owned = kj::str(val_err);
        auto ptr = owned.asPtr();
        return ws.close(1003, ptr).attach(kj::mv(owned));
    }

    switch (root.asReader().which()) {
        case stratum::capnp::StratumMessage::REGISTER_REQUEST:
            return handleRegisterCommon(ws, session, root.asReader().getRegisterRequest(), /*is_json=*/true);
        case stratum::capnp::StratumMessage::SUBMIT_SHARE:
            if (!m_accept_shares) {
                session->is_closed = true;
                return ws.close(1008, "Share submissions disabled; use binary transport or enable acceptshares");
            }
            return handleSubmitShareCommon(ws, session, root.asReader().getSubmitShare(), /*is_json=*/true);
        default:
            SL_LOG_WARN("[CLIENT DISPATCH] Closing WS conn=" << session->session_id
                        << " on unexpected JSON message type");
            session->is_closed = true;
            return ws.close(1003, "Unexpected message type from client");
    }
}

kj::Promise<void> StratumWsServer::handleRegisterCommon(
    kj::WebSocket& ws,
    std::shared_ptr<WsClientSession> session,
    const stratum::capnp::RegisterRequest::Reader& req,
    bool is_json) {

    RegistrationPolicy policy;
    policy.server_identity = m_server_identity;
    policy.server_agent = m_server_agent;
    policy.network_magic = m_network_magic;
    policy.max_hashrate = m_max_hashrate;
    policy.initial_target_for_zero_nominal = m_initial_target_for_zero_nominal.load();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        policy.network_target = m_network_target;
        policy.vardiff = m_vardiff;
    }

    auto outcome = evaluate_session_registration(*session, req, m_slicer, policy);
    if (outcome.action == RegistrationOutcome::Action::DUPLICATE) {
        SL_LOG_WARN("[CLIENT REGISTER] Closing " << (is_json ? "JSON " : "") << "WS conn="
                    << session->session_id << " on duplicate RegisterRequest");
        session->is_closed = true;
        return ws.close(1002, "Duplicate RegisterRequest");
    }

    if (outcome.action == RegistrationOutcome::Action::REJECTED) {
        SL_LOG_WARN("[CLIENT REGISTER REJECT] " << (is_json ? "JSON " : "") << "WS conn="
                    << session->session_id << " reason=" << outcome.reject_reason);
        capnp::MallocMessageBuilder msg;
        build_register_response_message(
            msg, policy, stratum::capnp::RegisterStatus::REJECTED, {}, outcome.reject_reason);
        return enqueueCapnpMessage(session, msg, is_json, true).then(
            [&ws, session, reason = outcome.reject_reason]() {
                session->is_closed = true;
                auto owned = kj::str(reason);
                auto ptr = owned.asPtr();
                return ws.close(1008, ptr).attach(kj::mv(owned));
            });
    }

    capnp::MallocMessageBuilder msg;
    build_register_response_message(
        msg, policy, stratum::capnp::RegisterStatus::ACCEPTED, session->session_extranonce);
    enqueueCapnpMessage(session, msg, is_json, false);

    if (outcome.send_initial_target) {
        capnp::MallocMessageBuilder target_msg;
        build_set_target_message(target_msg, session->target, session->vardiff_state.current_target_id);
        enqueueCapnpMessage(session, target_msg, is_json, false);
    }

    if (!is_json) {
        JobBuffer current_job;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            current_job = m_current_job;
        }
        if (current_job && !current_job->empty()) {
            OutboundWsMessage out_job;
            out_job.is_json = false;
            out_job.binary = std::move(current_job);
            enqueueMessage(session, std::move(out_job), false);
        }
    }

    return kj::READY_NOW;
}

kj::Promise<void> StratumWsServer::handleSubmitShareCommon(
    kj::WebSocket& /*ws*/,
    std::shared_ptr<WsClientSession> session,
    const stratum::capnp::SubmitShare::Reader& share,
    bool is_json) {

    stratum::capnp::ShareStatus status = stratum::capnp::ShareStatus::REJECTED;
    std::string reason = "x-shares-not-supported";
    bool block_found = false;
    std::optional<std::array<uint8_t, 32>> new_target;
    double validated_diff = 0.0;
    std::string share_hash_rpc;

    if (!session || !session->registered) {
        reason = "invalid-session";
    } else {
        std::shared_ptr<StratumValidator> validator;
        std::shared_ptr<VardiffEngine> vardiff;
        std::array<uint8_t, 32> net_target{};
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            validator = m_validator;
            vardiff = m_vardiff;
            net_target = m_network_target;
        }

        const uint64_t prev_accepted = session->vardiff_state.total_shares_accepted;
        const uint64_t prev_rejected = session->vardiff_state.total_shares_rejected;

        if (validator && validator->isEnabled()) {
            auto val = validator->validateShare(
                share,
                session->session_extranonce,
                session->target,
                &session->vardiff_state,
                vardiff,
                m_max_hashrate,
                nullptr);
            if (val.status != stratum::capnp::ShareStatus::ACCEPTED) {
                validator->recordRejectedShare();
                StratumValidator::logShareReject(share.getShareId(), session->user_identity, val.reason, val.detail);
                status = val.status;
                reason = val.reason;
            } else {
                net_target = val.net_target;
                if (m_share_callback) {
                    auto res = m_share_callback(share, session);
                    status = res.status;
                    reason = res.reason;
                    block_found = res.block_found;
                    new_target = res.new_target;
                    validated_diff = res.share_diff > 0.0 ? res.share_diff : val.target_diff;
                    share_hash_rpc = res.share_hash_rpc;
                } else {
                    status = val.status;
                    reason = val.reason;
                    block_found = val.meets_network;
                    validated_diff = val.target_diff;
                }
                if (status != stratum::capnp::ShareStatus::ACCEPTED) {
                    validator->recordRejectedShare();
                } else {
                    validator->recordAcceptedShare();
                }
            }
        } else if (m_share_callback) {
            auto res = m_share_callback(share, session);
            status = res.status;
            reason = res.reason;
            block_found = res.block_found;
            new_target = res.new_target;
            validated_diff = res.share_diff;
            share_hash_rpc = res.share_hash_rpc;
        }

        double old_diff = 0.0;
        auto retarget = apply_session_vardiff_on_share(
            *session,
            vardiff,
            net_target,
            status,
            validated_diff,
            prev_accepted,
            prev_rejected,
            new_target.has_value(),
            old_diff);
        if (retarget.has_value()) {
            new_target = retarget;
        }
    }

    if (new_target.has_value() && session) {
        if (session->vardiff_state.current_target != *new_target) {
            update_session_target(
                *session, difficulty_from_target(*new_target), *new_target);
        }
        capnp::MallocMessageBuilder target_msg;
        build_set_target_message(target_msg, *new_target, session->vardiff_state.current_target_id);
        enqueueCapnpMessage(session, target_msg, is_json, false);
    }

    capnp::MallocMessageBuilder msg;
    build_share_response_message(msg, share.getShareId(), share.getJobId(), status, block_found, reason);

    if (is_json) {
        auto root_reader = msg.getRoot<stratum::capnp::StratumMessage>().asReader();
        kj::String base_json = m_json_transcoder.encodeMessage(root_reader);
        std::string enriched_json = m_meta_enricher.enrichShareResponseJson(
            root_reader.getShareResponse(),
            std::string(base_json.cStr(), base_json.size()),
            share_hash_rpc);
        OutboundWsMessage out_resp;
        out_resp.is_json = true;
        out_resp.text = std::make_shared<const std::string>(std::move(enriched_json));
        enqueueMessage(session, std::move(out_resp), false);
    } else {
        enqueueCapnpMessage(session, msg, /*is_json=*/false, false);
    }
    return kj::READY_NOW;
}

void StratumWsServer::setCurrentJob(JobBuffer job) {
    if (job->size() > MAX_FRAME_SIZE) {
        SL_LOG_ERROR("[JOB] Refusing to set MiningJob over WebSocket: payload exceeds 1 MiB ceiling (" << job->size() << " bytes)");
        return;
    }

    std::shared_ptr<const std::string> enriched_ptr;
    if (job->size() % sizeof(capnp::word) == 0 && !job->empty()) {
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(job->data()),
            job->size() / sizeof(capnp::word)
        );
        try {
            capnp::FlatArrayMessageReader reader(words);
            auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
            if (stratum_msg.isMiningJob()) {
                kj::String base_json = m_json_transcoder.encodeMessage(stratum_msg);
                std::string enriched = m_meta_enricher.enrichMiningJobJson(
                    stratum_msg.getMiningJob(),
                    std::string(base_json.cStr(), base_json.size())
                );
                enriched_ptr = std::make_shared<const std::string>(std::move(enriched));
            }
        } catch (...) {}
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    m_current_job = std::move(job);
    if (enriched_ptr) {
        m_current_job_json = *enriched_ptr;
        m_current_job_json_ptr = std::move(enriched_ptr);
    }
}

void StratumWsServer::setCurrentJobJson(std::string job_json) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_current_job_json = std::move(job_json);
    m_current_job_json_ptr = std::make_shared<const std::string>(m_current_job_json);
}

std::string StratumWsServer::getCurrentJobJson() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_current_job_json;
}

void StratumWsServer::queueBroadcast(JobBuffer capnp_shared) {
    if (capnp_shared->size() > MAX_FRAME_SIZE) {
        SL_LOG_ERROR("[JOB] Refusing to broadcast MiningJob over WebSocket: payload exceeds 1 MiB ceiling (" << capnp_shared->size() << " bytes)");
        return;
    }

    std::shared_ptr<const std::string> enriched_ptr;
    if (capnp_shared->size() % sizeof(capnp::word) == 0 && !capnp_shared->empty()) {
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(capnp_shared->data()),
            capnp_shared->size() / sizeof(capnp::word)
        );
        try {
            capnp::FlatArrayMessageReader reader(words);
            auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
            if (stratum_msg.isMiningJob()) {
                kj::String base_json = m_json_transcoder.encodeMessage(stratum_msg);
                std::string enriched = m_meta_enricher.enrichMiningJobJson(
                    stratum_msg.getMiningJob(),
                    std::string(base_json.cStr(), base_json.size())
                );
                enriched_ptr = std::make_shared<const std::string>(std::move(enriched));
            }
        } catch (...) {}
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    m_current_job = capnp_shared;
    m_pending_broadcasts.push_back(std::move(capnp_shared));
    if (enriched_ptr) {
        m_current_job_json = *enriched_ptr;
        m_current_job_json_ptr = enriched_ptr;
        m_pending_json_broadcasts.push_back(std::move(enriched_ptr));
    }
}

void StratumWsServer::processPendingBroadcasts() {
    std::vector<std::shared_ptr<const std::vector<uint8_t>>> pending_capnp;
    std::vector<std::shared_ptr<const std::string>> pending_json;
    std::vector<std::shared_ptr<WsClientSession>> sessions_snapshot;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_pending_broadcasts.empty() && m_pending_json_broadcasts.empty()) return;
        pending_capnp = std::move(m_pending_broadcasts);
        m_pending_broadcasts.clear();
        pending_json = std::move(m_pending_json_broadcasts);
        m_pending_json_broadcasts.clear();

        sessions_snapshot.reserve(m_sessions.size());
        for (const auto& [sid, session] : m_sessions) {
            if (session->ws != nullptr && !session->is_closed) {
                sessions_snapshot.push_back(session);
            }
        }
    }

    for (const auto& session : sessions_snapshot) {
        if (session->ws == nullptr || session->is_closed) continue;
        if (session->type == SessionType::CAPNP) {
            for (const auto& job_ptr : pending_capnp) {
                OutboundWsMessage msg;
                msg.is_json = false;
                msg.binary = job_ptr;
                enqueueMessage(session, std::move(msg), false);
            }
        } else if (session->type == SessionType::JSON) {
            for (const auto& json_ptr : pending_json) {
                OutboundWsMessage msg;
                msg.is_json = true;
                msg.text = json_ptr;
                enqueueMessage(session, std::move(msg), false);
            }
        }
    }
}

kj::Promise<void> StratumWsServer::broadcastMiningJob(JobBuffer capnp_shared) {
    queueBroadcast(capnp_shared);
    std::shared_ptr<const std::string> json_shared;
    std::vector<std::shared_ptr<WsClientSession>> sessions_snapshot;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        json_shared = m_current_job_json_ptr;
        m_pending_broadcasts.clear();
        m_pending_json_broadcasts.clear();

        sessions_snapshot.reserve(m_sessions.size());
        for (const auto& [sid, session] : m_sessions) {
            if (session->ws != nullptr && !session->is_closed) {
                sessions_snapshot.push_back(session);
            }
        }
    }

    kj::Vector<kj::Promise<void>> sends;
    for (const auto& session : sessions_snapshot) {
        if (session->ws == nullptr || session->is_closed) continue;
        if (session->type == SessionType::CAPNP) {
            OutboundWsMessage msg;
            msg.is_json = false;
            msg.binary = capnp_shared;
            sends.add(enqueueMessage(session, std::move(msg), true));
        } else if (session->type == SessionType::JSON && json_shared) {
            OutboundWsMessage msg;
            msg.is_json = true;
            msg.text = json_shared;
            sends.add(enqueueMessage(session, std::move(msg), true));
        }
    }

    return kj::joinPromises(sends.releaseAsArray());
}

size_t StratumWsServer::activeClientCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sessions.size();
}

size_t StratumWsServer::activeCapnpClientCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t count = 0;
    for (const auto& [id, s] : m_sessions) {
        (void)id;
        if (s->type == SessionType::CAPNP) count++;
    }
    return count;
}

size_t StratumWsServer::activeJsonClientCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t count = 0;
    for (const auto& [id, s] : m_sessions) {
        (void)id;
        if (s->type == SessionType::JSON) count++;
    }
    return count;
}

std::string StratumWsServer::generatePrometheusMetrics() const {
    ServerTelemetryStats stats;
    StatsProvider provider;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        provider = m_stats_provider;
    }

    if (provider) {
        stats = provider();
    } else {
        stats.active_ws_clients = activeClientCount();
        stats.active_capnp_clients = activeCapnpClientCount();
        stats.active_json_clients = activeJsonClientCount();
        stats.active_miners = stats.active_ws_clients;
    }

    std::ostringstream oss;
    oss << "# HELP stratum_local_connected_miners Total number of active connected miners across all transports\n"
        << "# TYPE stratum_local_connected_miners gauge\n"
        << "stratum_local_connected_miners " << stats.active_miners << "\n"
        << "# HELP stratum_local_connected_tcp_clients Number of active connected TCP miners\n"
        << "# TYPE stratum_local_connected_tcp_clients gauge\n"
        << "stratum_local_connected_tcp_clients " << stats.active_tcp_clients << "\n"
        << "# HELP stratum_local_connected_ws_clients Number of active connected WebSocket miners\n"
        << "# TYPE stratum_local_connected_ws_clients gauge\n"
        << "stratum_local_connected_ws_clients " << stats.active_ws_clients << "\n"
        << "# HELP stratum_local_connected_clients Backward-compatible total connected clients\n"
        << "# TYPE stratum_local_connected_clients gauge\n"
        << "stratum_local_connected_clients " << stats.active_miners << "\n"
        << "# HELP stratum_local_connected_capnp_clients Number of active binary Cap'n Proto WebSocket miners\n"
        << "# TYPE stratum_local_connected_capnp_clients gauge\n"
        << "stratum_local_connected_capnp_clients " << stats.active_capnp_clients << "\n"
        << "# HELP stratum_local_connected_json_clients Number of active JSON WebSocket observability clients\n"
        << "# TYPE stratum_local_connected_json_clients gauge\n"
        << "stratum_local_connected_json_clients " << stats.active_json_clients << "\n"
        << "# HELP stratum_local_estimated_hashrate_hashes_per_second Aggregate estimated hashrate in H/s\n"
        << "# TYPE stratum_local_estimated_hashrate_hashes_per_second gauge\n"
        << "stratum_local_estimated_hashrate_hashes_per_second " << static_cast<uint64_t>(stats.estimated_hashrate_h_s) << "\n"
        << "# HELP stratum_local_shares_accepted_total Total shares accepted\n"
        << "# TYPE stratum_local_shares_accepted_total counter\n"
        << "stratum_local_shares_accepted_total " << stats.total_shares_accepted << "\n"
        << "# HELP stratum_local_shares_rejected_total Total shares rejected\n"
        << "# TYPE stratum_local_shares_rejected_total counter\n"
        << "stratum_local_shares_rejected_total " << stats.total_shares_rejected << "\n"
        << "# HELP stratum_local_chain_tip_height Active chain tip height\n"
        << "# TYPE stratum_local_chain_tip_height gauge\n"
        << "stratum_local_chain_tip_height " << stats.tip_height << "\n";
    return oss.str();
}

} // namespace stratum_local
