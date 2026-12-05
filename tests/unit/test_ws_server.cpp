#include "stratum-local/ws_server.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>
#include <kj/compat/http.h>
#include <cassert>
#include <iostream>

using stratum_local::makeJobBuffer;

void test_metrics_and_status() {
    std::cout << "[RUN] test_metrics_and_status..." << std::endl;

    stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
    server.setShareCallback([](const stratum::capnp::SubmitShare::Reader&,
                               std::shared_ptr<stratum_local::WsClientSession>) {
        return stratum_local::WsShareResult{stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt, 1.0, ""};
    });
    assert(server.activeClientCount() == 0);

    std::string metrics = server.generatePrometheusMetrics();
    assert(metrics.find("stratum_local_connected_clients 0") != std::string::npos);

    std::cout << "  [PASS] Prometheus metrics format verified." << std::endl;
}

void test_websocket_session_lifecycle() {
    std::cout << "[RUN] test_websocket_session_lifecycle..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
    server.setShareCallback([](const stratum::capnp::SubmitShare::Reader&,
                               std::shared_ptr<stratum_local::WsClientSession>) {
        return stratum_local::WsShareResult{stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt, 1.0, ""};
    });

    // Create an in-memory WebSocket bidirectional pipe
    auto pipe = kj::newWebSocketPipe();
    auto server_ws = kj::mv(pipe.ends[0]);
    auto client_ws = kj::mv(pipe.ends[1]);

    // Server accepts session asynchronously
    auto server_promise = server.acceptSession(kj::mv(server_ws)).eagerlyEvaluate(nullptr);
    assert(server.activeClientCount() == 1);

    // 1. Client sends RegisterRequest
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto reg_root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto reg_req = reg_root.initRegisterRequest();
        reg_req.setUserIdentity("axe-worker-01");
        reg_req.setNominalHashRate(500000000000ULL); // 500 GH/s in H/s
        reg_req.setUserAgent("Bitaxe Ultra");

        auto flat_reg = capnp::messageToFlatArray(reg_msg);
        client_ws->send(flat_reg.asBytes()).wait(waitScope);

        // Receive RegisterResponse
        auto msg = client_ws->receive(65536).wait(waitScope);
        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();
        assert(bytes.size() % sizeof(capnp::word) == 0);

        kj::ArrayPtr<const capnp::word> words(reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(stratum_msg.isRegisterResponse());
        auto reg_resp = stratum_msg.getRegisterResponse();
        assert(reg_resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(reg_resp.getServerAgent() == "sl-server/" STRATUM_LOCAL_VERSION);
        assert(reg_resp.hasSessionExtranonce());
        assert(reg_resp.getSessionExtranonce().size() >= 1);

        // Receive initial SetTarget
        auto target_msg = client_ws->receive(65536).wait(waitScope);
        assert(target_msg.is<kj::Array<kj::byte>>());
        auto& target_bytes = target_msg.get<kj::Array<kj::byte>>();
        kj::ArrayPtr<const capnp::word> target_words(reinterpret_cast<const capnp::word*>(target_bytes.begin()), target_bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader target_reader(target_words);
        auto target_stratum_msg = target_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(target_stratum_msg.isSetTarget());
        assert(target_stratum_msg.getSetTarget().getTarget().size() == 32);
        std::cout << "  [PASS] RegisterRequest / RegisterResponse / initial SetTarget roundtrip." << std::endl;
    }

    // 2. Client sends SubmitShare
    {
        ::capnp::MallocMessageBuilder share_msg;
        auto share_root = share_msg.initRoot<stratum::capnp::StratumMessage>();
        auto share_req = share_root.initSubmitShare();
        share_req.setShareId(42);
        share_req.setJobId(88);
        share_req.setCoinbaseWeightNeed(2000);
        share_req.setNonce(0x12345678);
        share_req.setNtime(1700000010);
        share_req.setVersion(0x20000000);

        auto flat_share = capnp::messageToFlatArray(share_msg);
        client_ws->send(flat_share.asBytes()).wait(waitScope);

        // Receive ShareResponse
        auto msg = client_ws->receive(65536).wait(waitScope);
        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();

        kj::ArrayPtr<const capnp::word> words(reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(stratum_msg.isShareResponse());
        auto share_resp = stratum_msg.getShareResponse();
        assert(share_resp.getShareId() == 42);
        assert(share_resp.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        std::cout << "  [PASS] SubmitShare / ShareResponse roundtrip." << std::endl;
    }

    // 3. Server broadcasts MiningJob
    {
        ::capnp::MallocMessageBuilder job_msg;
        auto job_root = job_msg.initRoot<stratum::capnp::StratumMessage>();
        auto job = job_root.initMiningJob();
        job.setJobId(777);
        job.setHeight(840001);

        auto flat_job = capnp::messageToFlatArray(job_msg);
        std::vector<uint8_t> job_buf(reinterpret_cast<const uint8_t*>(flat_job.asBytes().begin()), reinterpret_cast<const uint8_t*>(flat_job.asBytes().end()));
        
        // Start broadcast (unbuffered pipe requires concurrent receive)
        auto broadcast_promise = server.broadcastMiningJob(makeJobBuffer(job_buf));

        // Client receives broadcasted job
        auto msg = client_ws->receive(65536).wait(waitScope);
        broadcast_promise.wait(waitScope);

        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();

        kj::ArrayPtr<const capnp::word> words(reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(stratum_msg.isMiningJob());
        assert(stratum_msg.getMiningJob().getJobId() == 777);
        std::cout << "  [PASS] Server job broadcast delivered to connected client." << std::endl;
    }

    // 4. Protocol Defensive Enforcement: Text frame must be rejected with close code 1003
    {
        auto send_text = client_ws->send(kj::StringPtr("Invalid JSON or plain text"));

        auto msg = client_ws->receive(65536).wait(waitScope);
        send_text.wait(waitScope);

        assert(msg.is<kj::WebSocket::Close>());
        auto& close_info = msg.get<kj::WebSocket::Close>();
        assert(close_info.code == 1003);
        std::cout << "  [PASS] Text frame rejected with WebSocket close code 1003." << std::endl;
    }

    // Clean up
    server_promise.wait(waitScope);

    assert(server.activeClientCount() == 0);
    std::cout << "  [PASS] Session closed and registry cleaned up." << std::endl;
}

void test_websocket_subprotocol_negotiation() {
    std::cout << "[RUN] test_websocket_subprotocol_negotiation..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    auto& network = io_context.provider->getNetwork();
    auto& timer = io_context.provider->getTimer();

    stratum_local::StratumWsServer server(0, /*accept_shares=*/true);

    auto addr = network.parseAddress("127.0.0.1", 0).wait(waitScope);
    auto receiver = addr->listen();
    uint16_t port = static_cast<uint16_t>(receiver->getPort());

    kj::HttpServer httpServer(timer, server.getHeaderTable(), server);
    auto listenPromise = httpServer.listenHttp(*receiver).eagerlyEvaluate([](kj::Exception&&) {});

    auto do_handshake = [&](const std::string& path,
                            const std::string& subprotocol,
                            const std::string& origin = "") -> std::pair<int, std::string> {
        auto clientAddr = network.parseAddress("127.0.0.1", port).wait(waitScope);
        auto stream = clientAddr->connect().wait(waitScope);

        std::string req = "GET " + path + " HTTP/1.1\r\n"
                          "Host: 127.0.0.1\r\n"
                          "Upgrade: websocket\r\n"
                          "Connection: Upgrade\r\n"
                          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                          "Sec-WebSocket-Version: 13\r\n";
        if (!origin.empty()) {
            req += "Origin: " + origin + "\r\n";
        }
        if (!subprotocol.empty()) {
            req += "Sec-WebSocket-Protocol: " + subprotocol + "\r\n";
        }
        req += "\r\n";

        stream->write(req.data(), req.size()).wait(waitScope);

        // Read response
        char buf[2048] = {0};
        size_t n = stream->read(buf, 1, sizeof(buf) - 1).wait(waitScope);
        std::string resp(buf, n);

        int code = 0;
        if (resp.rfind("HTTP/1.1 ", 0) == 0 && resp.size() >= 12) {
            code = std::stoi(resp.substr(9, 3));
        }
        return {code, resp};
    };

    // 1. Canonical stratum-local on /ws
    {
        auto [code, resp] = do_handshake("/ws", "stratum-local");
        assert(code == 101);
        assert(resp.find("Sec-WebSocket-Protocol: stratum-local\r\n") != std::string::npos);
    }

    // 2. Reject non-canonical subprotocol (e.g. stratum-local.capnp.v1) on /ws
    {
        auto [code, resp] = do_handshake("/ws", "stratum-local.capnp.v1");
        assert(code == 400);
    }

    // 3. /ws/json with NO subprotocol -> MUST succeed with 101 and omit Sec-WebSocket-Protocol
    {
        auto [code, resp] = do_handshake("/ws/json", "");
        assert(code == 101);
        assert(resp.find("Sec-WebSocket-Protocol:") == std::string::npos);
    }

    // 4. /ws/json with legacy stratum-local.json.v1 -> MUST succeed with 101 and echo header
    {
        auto [code, resp] = do_handshake("/ws/json", "stratum-local.json.v1");
        assert(code == 101);
        assert(resp.find("Sec-WebSocket-Protocol: stratum-local.json.v1\r\n") != std::string::npos);
    }

    // 5. Root / and /ws with NO subprotocol -> MUST succeed with 101 and NOT send Sec-WebSocket-Protocol (RFC 6455 §4.2.2)
    {
        auto [code, resp] = do_handshake("/", "");
        assert(code == 101);
        assert(resp.find("Sec-WebSocket-Protocol:") == std::string::npos);
    }
    {
        auto [code, resp] = do_handshake("/ws", "");
        assert(code == 101);
        assert(resp.find("Sec-WebSocket-Protocol:") == std::string::npos);
    }

    // 5b. CSWSH Origin enforcement on binary WebSocket routes (/ws, /ws/capnp, /) as well as /ws/json
    {
        auto [code1, _1] = do_handshake("/ws", "stratum-local", "https://evil.example");
        assert(code1 == 403);
        auto [code2, _2] = do_handshake("/ws/capnp", "stratum-local", "https://evil.example");
        assert(code2 == 403);
        auto [code3, _3] = do_handshake("/", "", "https://evil.example");
        assert(code3 == 403);
        auto [code4, _4] = do_handshake("/ws/json", "", "https://evil.example");
        assert(code4 == 403);
        auto [code5, _5] = do_handshake("/ws", "stratum-local", "http://localhost:3000");
        assert(code5 == 101);
    }

    // 6. Incompatible subprotocol on /ws -> MUST return 400 Bad Request
    {
        auto [code, resp] = do_handshake("/ws", "invalid-subprotocol");
        assert(code == 400);
    }

    std::cout << "  [PASS] WebSocket subprotocol negotiation verified." << std::endl;
}

void test_websocket_zero_hashrate_registration() {
    std::cout << "[RUN] test_websocket_zero_hashrate_registration..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumWsServer server(0, /*accept_shares=*/true);

    // Provide a cached job
    ::capnp::MallocMessageBuilder job_msg;
    auto job_root = job_msg.initRoot<stratum::capnp::StratumMessage>();
    auto job = job_root.initMiningJob();
    job.setJobId(999);
    job.setHeight(840002);
    auto flat_job = capnp::messageToFlatArray(job_msg);
    std::vector<uint8_t> job_buf(reinterpret_cast<const uint8_t*>(flat_job.asBytes().begin()), reinterpret_cast<const uint8_t*>(flat_job.asBytes().end()));
    server.broadcastMiningJob(makeJobBuffer(job_buf)).detach([](kj::Exception&&) {});

    auto ws_pipe = kj::newWebSocketPipe();

    auto server_promise = server.acceptSession(kj::mv(ws_pipe.ends[0]), stratum_local::SessionType::CAPNP).eagerlyEvaluate(nullptr);
    auto client_ws = kj::mv(ws_pipe.ends[1]);

    // Send RegisterRequest with nominalHashRate = 0
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto reg_root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto reg_req = reg_root.initRegisterRequest();
        reg_req.setUserIdentity("observer-ws");
        reg_req.setNominalHashRate(0);
        reg_req.setUserAgent("WebObserver");

        auto flat_reg = capnp::messageToFlatArray(reg_msg);
        client_ws->send(flat_reg.asBytes()).wait(waitScope);

        // Receive RegisterResponse
        auto msg = client_ws->receive(65536).wait(waitScope);
        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();
        kj::ArrayPtr<const capnp::word> words(reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto stratum_msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(stratum_msg.isRegisterResponse());
        assert(stratum_msg.getRegisterResponse().getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);

        // Next message MUST be MiningJob directly (no SetTarget)
        auto jmsg = client_ws->receive(65536).wait(waitScope);
        assert(jmsg.is<kj::Array<kj::byte>>());
        auto& job_bytes = jmsg.get<kj::Array<kj::byte>>();
        kj::ArrayPtr<const capnp::word> job_words(reinterpret_cast<const capnp::word*>(job_bytes.begin()), job_bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader job_reader(job_words);
        auto job_stratum_msg = job_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(job_stratum_msg.isMiningJob());
        assert(job_stratum_msg.getMiningJob().getJobId() == 999);
        std::cout << "  [PASS] WebSocket client with nominalHashRate=0 received MiningJob without SetTarget." << std::endl;
    }

    // Clean up
    client_ws->close(1000, "Normal closure").wait(waitScope);
    server_promise.wait(waitScope);
}

void test_websocket_json_broadcast() {
    std::cout << "[RUN] test_websocket_json_broadcast..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumWsServer server(0);

    // 1. Pre-set an initial job
    ::capnp::MallocMessageBuilder job_msg;
    auto job_root = job_msg.initRoot<stratum::capnp::StratumMessage>();
    auto job = job_root.initMiningJob();
    job.setJobId(12345);
    job.setHeight(850000);
    auto flat_job = capnp::messageToFlatArray(job_msg);
    std::vector<uint8_t> job_buf(reinterpret_cast<const uint8_t*>(flat_job.asBytes().begin()), reinterpret_cast<const uint8_t*>(flat_job.asBytes().end()));
    server.setCurrentJob(makeJobBuffer(job_buf));

    auto ws_pipe = kj::newWebSocketPipe();
    auto server_promise = server.acceptSession(kj::mv(ws_pipe.ends[0]), stratum_local::SessionType::JSON).eagerlyEvaluate(nullptr);
    auto client_ws = kj::mv(ws_pipe.ends[1]);

    assert(server.activeClientCount() == 1);
    assert(server.activeJsonClientCount() == 1);

    // Client receives initial job JSON upon connecting
    {
        auto msg = client_ws->receive(65536).wait(waitScope);
        assert(msg.is<kj::String>());
        std::string str(msg.get<kj::String>().cStr());
        assert(str.find("12345") != std::string::npos);
        assert(str.find("850000") != std::string::npos);
        std::cout << "  [PASS] Initial JSON job received upon connection." << std::endl;
    }

    // 2. Server queues a new broadcast and calls processPendingBroadcasts()
    {
        ::capnp::MallocMessageBuilder job_msg2;
        auto job_root2 = job_msg2.initRoot<stratum::capnp::StratumMessage>();
        auto job2 = job_root2.initMiningJob();
        job2.setJobId(12346);
        job2.setHeight(850001);
        auto flat_job2 = capnp::messageToFlatArray(job_msg2);
        std::vector<uint8_t> job_buf2(reinterpret_cast<const uint8_t*>(flat_job2.asBytes().begin()), reinterpret_cast<const uint8_t*>(flat_job2.asBytes().end()));

        server.queueBroadcast(makeJobBuffer(std::move(job_buf2)));
        server.processPendingBroadcasts();

        // Client receives broadcasted JSON job
        auto msg = client_ws->receive(65536).wait(waitScope);
        assert(msg.is<kj::String>());
        std::string str2(msg.get<kj::String>().cStr());
        assert(str2.find("12346") != std::string::npos);
        assert(str2.find("850001") != std::string::npos);
        std::cout << "  [PASS] Broadcasted JSON job received via processPendingBroadcasts." << std::endl;
    }

    // Clean up
    client_ws->close(1000, "Normal closure").wait(waitScope);
    server_promise.wait(waitScope);
    assert(server.activeClientCount() == 0);
    assert(server.activeJsonClientCount() == 0);
    std::cout << "  [PASS] JSON session cleaned up cleanly." << std::endl;
}

void test_websocket_binary_share_guards() {
    std::cout << "[RUN] test_websocket_binary_share_guards..." << std::endl;

    auto make_share_bytes = [](uint8_t share_id, uint32_t job_id) {
        ::capnp::MallocMessageBuilder share_msg;
        auto req = share_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        req.setShareId(share_id);
        req.setJobId(job_id);
        req.setCoinbaseWeightNeed(2000);
        req.setNonce(0x12345678);
        req.setNtime(1700000010);
        req.setVersion(0x20000000);
        auto flat = capnp::messageToFlatArray(share_msg);
        return std::vector<uint8_t>(
            reinterpret_cast<const uint8_t*>(flat.asBytes().begin()),
            reinterpret_cast<const uint8_t*>(flat.asBytes().end()));
    };

    // 1. accept_shares=false (default for sl-observer): binary SubmitShare closes WS with 1008.
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/false);

        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        auto share_bytes = make_share_bytes(1, 10);
        auto send_p = client_ws->send(kj::arrayPtr(share_bytes.data(), share_bytes.size()));
        auto msg = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);

        assert(msg.is<kj::WebSocket::Close>());
        assert(msg.get<kj::WebSocket::Close>().code == 1008);
        server_promise.wait(waitScope);
    }

    // 2. accept_shares=true without share callback: unregistered -> invalid-session,
    //    registered -> REJECTED with x-shares-not-supported (never auto-ACCEPTED).
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);

        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        // Before RegisterRequest -> invalid-session
        auto sh1 = make_share_bytes(2, 10);
        client_ws->send(kj::arrayPtr(sh1.data(), sh1.size())).wait(waitScope);
        {
            auto msg = client_ws->receive(65536).wait(waitScope);
            assert(msg.is<kj::Array<kj::byte>>());
            auto& bytes = msg.get<kj::Array<kj::byte>>();
            kj::ArrayPtr<const capnp::word> words(
                reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
            capnp::FlatArrayMessageReader reader(words);
            auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
            assert(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
            assert(std::string(sr.getReason().cStr()) == "invalid-session");
        }

        // Register (nominalHashRate = 0 so no SetTarget)
        {
            ::capnp::MallocMessageBuilder reg_msg;
            auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
            req.setUserIdentity("obs-client");
            req.setNominalHashRate(0);
            auto flat = capnp::messageToFlatArray(reg_msg);
            client_ws->send(flat.asBytes()).wait(waitScope);
            auto msg = client_ws->receive(65536).wait(waitScope);
            assert(msg.is<kj::Array<kj::byte>>());
        }

        // After RegisterRequest with no share callback -> x-shares-not-supported
        auto sh2 = make_share_bytes(3, 10);
        client_ws->send(kj::arrayPtr(sh2.data(), sh2.size())).wait(waitScope);
        {
            auto msg = client_ws->receive(65536).wait(waitScope);
            assert(msg.is<kj::Array<kj::byte>>());
            auto& bytes = msg.get<kj::Array<kj::byte>>();
            kj::ArrayPtr<const capnp::word> words(
                reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
            capnp::FlatArrayMessageReader reader(words);
            auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
            assert(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
            assert(std::string(sr.getReason().cStr()) == "x-shares-not-supported");
        }

        client_ws->close(1000, "Done").wait(waitScope);
        server_promise.wait(waitScope);
    }

    // Case 3: Unexpected binary message type (SetTarget) from client closes with 1003
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        ::capnp::MallocMessageBuilder msg;
        auto st = msg.initRoot<stratum::capnp::StratumMessage>().initSetTarget();
        std::array<uint8_t, 32> t{};
        t[31] = 0xff;
        st.setTarget(capnp::Data::Reader(t.data(), t.size()));
        auto flat = capnp::messageToFlatArray(msg);
        auto send_p = client_ws->send(flat.asBytes());

        auto resp = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);
        assert(resp.is<kj::WebSocket::Close>());
        assert(resp.get<kj::WebSocket::Close>().code == 1003);
        server_promise.wait(waitScope);
    }

    // Case 4: Invalid JSON SubmitShare (coinbaseWeightNeed == 0) closes with 1003
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(
            kj::mv(pipe.ends[0]), stratum_local::SessionType::JSON).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        auto send_p = client_ws->send(kj::StringPtr(
            R"({"submitShare":{"shareId":1,"jobId":1,"nonce":0,"ntime":0,"version":0,"coinbaseWeightNeed":0}})"));

        auto resp = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);
        assert(resp.is<kj::WebSocket::Close>());
        assert(resp.get<kj::WebSocket::Close>().code == 1003);
        server_promise.wait(waitScope);
    }

    // Case 5: Exhausted PrefixSlicer rejects registration with extranonce-exhausted and closes WS (1008)
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        server.slicer().set_base({}, 2, 2, 1); // 0 available slots
        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("exhausted-ws");
        req.setNominalHashRate(0);
        auto flat = capnp::messageToFlatArray(reg_msg);
        auto send_p = client_ws->send(flat.asBytes());

        auto msg = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);
        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto rr = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        assert(rr.getStatus() == stratum::capnp::RegisterStatus::REJECTED);
        assert(std::string(rr.getRejectReason().cStr()) == "extranonce-exhausted");

        auto close_msg = client_ws->receive(65536).wait(waitScope);
        assert(close_msg.is<kj::WebSocket::Close>());
        assert(close_msg.get<kj::WebSocket::Close>().code == 1008);
        server_promise.wait(waitScope);
    }

    // Case 6: Duplicate RegisterRequest closes WS with 1002
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("dup-ws");
        req.setNominalHashRate(0);
        auto flat = capnp::messageToFlatArray(reg_msg);

        // First registration accepted
        client_ws->send(flat.asBytes()).wait(waitScope);
        auto first = client_ws->receive(65536).wait(waitScope);
        assert(first.is<kj::Array<kj::byte>>());

        // Second registration closes with 1002
        auto send_p = client_ws->send(flat.asBytes());
        auto second = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);
        assert(second.is<kj::WebSocket::Close>());
        assert(second.get<kj::WebSocket::Close>().code == 1002);
        server_promise.wait(waitScope);
    }

    std::cout << "  [PASS] Binary WebSocket share guards (accept_shares, registration, no-callback fail-closed, invalid/unexpected/duplicate/exhausted close) verified." << std::endl;
}

void test_websocket_shared_policy_invariants() {
    std::cout << "[RUN] test_websocket_shared_policy_invariants..." << std::endl;

    // 1. max_hashrate cap rejects registration with nominal-hashrate-exceeds-pool-cap and closes WS (1008)
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        server.setMaxHashrate(1000000000000ULL); // 1 TH/s cap

        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("too-big-rig");
        req.setNominalHashRate(2000000000000ULL); // 2 TH/s > 1 TH/s cap
        auto flat = capnp::messageToFlatArray(reg_msg);
        auto send_p = client_ws->send(flat.asBytes());

        auto msg = client_ws->receive(65536).wait(waitScope);
        send_p.wait(waitScope);
        assert(msg.is<kj::Array<kj::byte>>());
        auto& bytes = msg.get<kj::Array<kj::byte>>();
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto rr = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        assert(rr.getStatus() == stratum::capnp::RegisterStatus::REJECTED);
        assert(std::string(rr.getRejectReason().cStr()) == "nominal-hashrate-exceeds-pool-cap");

        auto close_msg = client_ws->receive(65536).wait(waitScope);
        assert(close_msg.is<kj::WebSocket::Close>());
        assert(close_msg.get<kj::WebSocket::Close>().code == 1008);
        server_promise.wait(waitScope);
    }

    // 2. Network target clamping on initial SetTarget + SetTarget delivery on share retarget
    {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;
        stratum_local::StratumWsServer server(3332, /*accept_shares=*/true);
        const auto net_target = stratum_local::target_from_difficulty(10.0);
        const auto retarget_target = stratum_local::target_from_difficulty(4.0);
        server.setNetworkTarget(net_target);
        server.setShareCallback([retarget_target](const stratum::capnp::SubmitShare::Reader&,
                                                  std::shared_ptr<stratum_local::WsClientSession>) {
            return stratum_local::WsShareResult{
                stratum::capnp::ShareStatus::ACCEPTED, "", false, retarget_target, 10.0, ""};
        });

        auto pipe = kj::newWebSocketPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client_ws = pipe.ends[1];

        // Register with huge nominal hashrate; initial target must be clamped to net_target (diff 10)
        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("clamped-ws-rig");
        req.setNominalHashRate(100000000000000ULL); // 100 TH/s
        auto flat_reg = capnp::messageToFlatArray(reg_msg);
        client_ws->send(flat_reg.asBytes()).wait(waitScope);

        auto rr_msg = client_ws->receive(65536).wait(waitScope);
        assert(rr_msg.is<kj::Array<kj::byte>>());

        auto st_msg = client_ws->receive(65536).wait(waitScope);
        assert(st_msg.is<kj::Array<kj::byte>>());
        {
            auto& bytes = st_msg.get<kj::Array<kj::byte>>();
            kj::ArrayPtr<const capnp::word> words(
                reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
            capnp::FlatArrayMessageReader reader(words);
            auto sm = reader.getRoot<stratum::capnp::StratumMessage>();
            assert(sm.isSetTarget());
            auto t = sm.getSetTarget().getTarget();
            assert(t.size() == 32);
            std::array<uint8_t, 32> received{};
            std::memcpy(received.data(), t.begin(), 32);
            assert(received == net_target);
        }

        // Submit share -> callback returns retarget_target -> SetTarget arrives before ShareResponse
        ::capnp::MallocMessageBuilder share_msg;
        auto sh = share_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sh.setShareId(7);
        sh.setJobId(11);
        sh.setCoinbaseWeightNeed(2000);
        auto flat_share = capnp::messageToFlatArray(share_msg);
        client_ws->send(flat_share.asBytes()).wait(waitScope);

        auto new_st_msg = client_ws->receive(65536).wait(waitScope);
        assert(new_st_msg.is<kj::Array<kj::byte>>());
        {
            auto& bytes = new_st_msg.get<kj::Array<kj::byte>>();
            kj::ArrayPtr<const capnp::word> words(
                reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
            capnp::FlatArrayMessageReader reader(words);
            auto sm = reader.getRoot<stratum::capnp::StratumMessage>();
            assert(sm.isSetTarget());
            auto t = sm.getSetTarget().getTarget();
            assert(t.size() == 32);
            std::array<uint8_t, 32> received{};
            std::memcpy(received.data(), t.begin(), 32);
            assert(received == retarget_target);
        }

        auto sr_msg = client_ws->receive(65536).wait(waitScope);
        assert(sr_msg.is<kj::Array<kj::byte>>());
        {
            auto& bytes = sr_msg.get<kj::Array<kj::byte>>();
            kj::ArrayPtr<const capnp::word> words(
                reinterpret_cast<const capnp::word*>(bytes.begin()), bytes.size() / sizeof(capnp::word));
            capnp::FlatArrayMessageReader reader(words);
            auto sm = reader.getRoot<stratum::capnp::StratumMessage>();
            assert(sm.isShareResponse());
            assert(sm.getShareResponse().getShareId() == 7);
            assert(sm.getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        }

        client_ws->close(1000, "Done").wait(waitScope);
        server_promise.wait(waitScope);
    }

    std::cout << "  [PASS] WebSocket shared policy invariants (max_hashrate cap, network target clamp, retarget SetTarget) verified." << std::endl;
}

void test_websocket_connection_cap() {
    std::cout << "[RUN] test_websocket_connection_cap..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    stratum_local::StratumWsServer server(3332);
    server.setMaxConnections(1);

    auto pipe1 = kj::newWebSocketPipe();
    auto p1 = server.acceptSession(kj::mv(pipe1.ends[0])).eagerlyEvaluate(nullptr);
    assert(server.activeClientCount() == 1);

    auto pipe2 = kj::newWebSocketPipe();
    auto p2 = server.acceptSession(kj::mv(pipe2.ends[0])).eagerlyEvaluate(nullptr);
    assert(server.activeClientCount() == 1);

    auto msg = pipe2.ends[1]->receive(65536).wait(waitScope);
    assert(msg.is<kj::WebSocket::Close>());
    assert(msg.get<kj::WebSocket::Close>().code == 1013);
    p2.wait(waitScope);

    pipe1.ends[1]->close(1000, "Done").wait(waitScope);
    p1.wait(waitScope);
    assert(server.activeClientCount() == 0);
    std::cout << "  [PASS] WebSocket connection cap rejects excess connections with 1013 Server full." << std::endl;
}

void test_websocket_stalled_client_eviction() {
    std::cout << "[RUN] test_websocket_stalled_client_eviction..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    stratum_local::StratumWsServer server(3332);

    auto pipe = kj::newWebSocketPipe();
    auto p = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
    assert(server.activeClientCount() == 1);

    // Never read from pipe.ends[1]: pushing past kMaxWsOutboundQueueDepth (64)
    // must abort the stalled WebSocket and free its session slot.
    auto dummy_job = std::make_shared<const std::vector<uint8_t>>(16, 0x42);
    for (int i = 0; i < 66; ++i) {
        server.queueBroadcast(dummy_job);
        server.processPendingBroadcasts();
    }

    p.wait(waitScope);
    assert(server.activeClientCount() == 0);
    std::cout << "  [PASS] Stalled WebSocket client aborted on outbound queue overflow and slot freed." << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << " Stratum-Local Phase 3 Unit Tests       " << std::endl;
    std::cout << "========================================" << std::endl;

    test_metrics_and_status();
    test_websocket_session_lifecycle();
    test_websocket_subprotocol_negotiation();
    test_websocket_zero_hashrate_registration();
    test_websocket_json_broadcast();
    test_websocket_binary_share_guards();
    test_websocket_shared_policy_invariants();
    test_websocket_connection_cap();
    test_websocket_stalled_client_eviction();

    std::cout << "All Stratum-Local Phase 3 tests passed successfully!" << std::endl;
    return 0;
}
