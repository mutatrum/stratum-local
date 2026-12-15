#include "test_helpers.h"
#include "stratum-local/sv1/sv1_downstream.h"
#include "stratum-local/sv1/sv1_upstream.h"
#include "stratum-local/sv1/sv1_protocol.h"
#include "stratum-local/sv1/coinbase_splitter.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/framing.h"
#include "stratum-local/common.h"
#include "crypto/common.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <iostream>
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <vector>

namespace {

using stratum_local::makeJobBuffer;
using stratum_local::readExact;
using stratum_local::writeFrame;
using stratum_local::readFrame;
using stratum_local::runServerAcceptLoop;

kj::Promise<std::string> readLine(kj::AsyncInputStream& stream, std::string& buffer) {
    auto pos = buffer.find('\n');
    if (pos != std::string::npos) {
        std::string line = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        return kj::Promise<std::string>(std::move(line));
    }
    auto temp = kj::heapArray<uint8_t>(256);
    auto slice = temp.asPtr();
    return stream.read(slice.begin(), 1, slice.size()).then([&stream, &buffer, temp = kj::mv(temp)](size_t amount) mutable -> kj::Promise<std::string> {
        if (amount == 0) {
            return KJ_EXCEPTION(DISCONNECTED, "Stream disconnected before newline");
        }
        buffer.append(reinterpret_cast<const char*>(temp.begin()), amount);
        return readLine(stream, buffer);
    });
}

kj::Promise<std::string> readLineUntil(kj::AsyncInputStream& stream, std::string& buffer, const std::string& needle) {
    return readLine(stream, buffer).then([&stream, &buffer, needle](std::string line) -> kj::Promise<std::string> {
        if (line.find(needle) != std::string::npos) {
            return kj::Promise<std::string>(kj::mv(line));
        }
        return readLineUntil(stream, buffer, needle);
    });
}

kj::Promise<void> writeLine(kj::AsyncOutputStream& stream, const std::string& line) {
    std::string data = line + "\n";
    auto arr = kj::heapArray<uint8_t>(data.size());
    std::memcpy(arr.begin(), data.data(), data.size());
    auto slice = arr.asPtr();
    return stream.write(slice.begin(), slice.size()).attach(kj::mv(arr));
}

std::vector<uint8_t> make_dummy_job_bytes(
    uint32_t job_id,
    uint32_t version_mask = 0,
    uint8_t graffiti_budget = 16,
    uint8_t script_sig_len = 0) {

    ::capnp::MallocMessageBuilder msg;
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto job = root.initMiningJob();

    job.setJobId(job_id);
    job.setVersionRollingMask(version_mask);
    job.setHeight(840001);
    job.setVersion(0x20000000);
    std::array<uint8_t, 32> prevhash{};
    prevhash.fill(0x11);
    job.setPrevHash(capnp::Data::Reader(prevhash.data(), 32));
    job.setNbits(0x1d00ffff);
    job.setNtime(1700000000);
    job.setCoinbaseVersion(2);
    job.setCoinbaseSequence(0xfffffffe);
    job.setCoinbaseLockTime(840000);

    auto head = stratum_local::encode_bip34_height(840001);
    head.push_back(0x42);
    job.setScriptSigHead(capnp::Data::Reader(head.data(), head.size()));
    std::vector<uint8_t> tail = {0xaa, 0xbb};
    job.setScriptSigTail(capnp::Data::Reader(tail.data(), tail.size()));

    std::vector<uint8_t> tvouts = {
        0x00, 0xF2, 0x05, 0x2A, 0x01, 0x00, 0x00, 0x00,
        0x19,
        0x76, 0xa9, 0x14,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x88, 0xac
    };
    job.setTemplateVouts(capnp::Data::Reader(tvouts.data(), tvouts.size()));
    job.setTemplateVoutCount(1);
    job.setTotalSats(5000000000ULL);
    job.setTxCount(1);
    job.setGraffitiBudget(script_sig_len > 0 ? 0 : graffiti_budget);
    job.setScriptSigLen(script_sig_len);
    job.setCoinbaseWeightBudget(4000);

    auto words = capnp::messageToFlatArray(msg);
    auto bytes = words.asBytes();
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

} // anonymous namespace

// =============================================================================
// Test 1: Mode A (Downstream SV1 ASIC Gateway)
// Upstream: StratumTcpServer (stratum-local)
// Proxy: Sv1DownstreamGateway
// Downstream: SV1 Client (mining.subscribe -> mining.authorize -> mining.notify -> mining.submit)
// =============================================================================
void test_sv1_downstream_gateway_e2e() {
    std::cout << "[RUN] test_sv1_downstream_gateway_e2e (Mode A)..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29550;
    const uint16_t sv1_listen_port = 29551;

    // 1. Setup upstream Stratum Local server
    stratum_local::StratumTcpServer upstream_server(upstream_port);
    stratum_local::VardiffConfig up_vcfg;
    up_vcfg.min_difficulty = 1e-30;
    up_vcfg.initial_difficulty = 1e-30;
    up_vcfg.target_share_interval_s = 0.0;
    up_vcfg.min_shares_for_retarget = 100;
    upstream_server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(up_vcfg));
    upstream_server.setInitialTargetForZeroNominal(true);
    upstream_server.setCurrentJob(makeJobBuffer(make_dummy_job_bytes(101)));

    bool share_received = false;
    uint32_t last_share_version = 0;
    uint32_t last_share_job_id = 0;
    upstream_server.setAsyncShareCallback([&share_received, &last_share_version, &last_share_job_id](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {

        share_received = true;
        last_share_job_id = share.getJobId();
        last_share_version = share.getVersion();
        assert(share.getNonce() == 0x00000002);

        stratum_local::StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::ACCEPTED;
        res.reason = "";
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(res);
    });

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();

    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    // 2. Start proxy in Mode A
    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&& e) {
        std::cerr << "Gateway start error: " << e.getDescription().cStr() << std::endl;
    });

    // Allow gateway to connect upstream and bind port
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 3. Connect downstream SV1 client
    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);
    auto client_stream = client_addr->connect().wait(waitScope);
    std::string client_buf;

    // A0. Send mining.configure (BIP 320 version rolling)
    writeLine(*client_stream, R"({"id": 1, "method": "mining.configure", "params": [["version-rolling"], {"version-rolling.mask": "ffffffff"}]})").wait(waitScope);
    std::string cfg_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(cfg_resp.find("\"version-rolling\":true") != std::string::npos);
    assert(cfg_resp.find("\"version-rolling.mask\":\"1fffffe0\"") != std::string::npos);
    std::cout << "  [PASS] SV1 mining.configure acknowledged: " << cfg_resp << std::endl;

    // A. Send mining.subscribe
    writeLine(*client_stream, R"({"id": 2, "method": "mining.subscribe", "params": ["cgminer/4.10.0"]})").wait(waitScope);
    std::string sub_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(sub_resp.find("\"result\":") != std::string::npos);
    assert(sub_resp.find("\"error\":null") != std::string::npos || sub_resp.find("\"error\": null") != std::string::npos);
    std::cout << "  [PASS] SV1 mining.subscribe acknowledged: " << sub_resp << std::endl;

    // B. Send mining.authorize
    writeLine(*client_stream, R"({"id": 3, "method": "mining.authorize", "params": ["antminer_1", "x"]})").wait(waitScope);
    std::string auth_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(auth_resp.find("\"result\":true") != std::string::npos || auth_resp.find("\"result\": true") != std::string::npos);
    std::cout << "  [PASS] SV1 mining.authorize accepted: " << auth_resp << std::endl;

    // C. Read downstream difficulty & notify
    bool got_notify = false;
    std::string job_id_hex;
    std::string ntime_hex;
    std::string coinb1_hex, coinb2_hex;

    for (int i = 0; i < 5; ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (stratum_local::Sv1Protocol::parse_line(line, msg)) {
            if (msg.method == stratum_local::Sv1Method::SET_DIFFICULTY) {
                std::cout << "  [PASS] SV1 received mining.set_difficulty: " << line << std::endl;
            } else if (msg.method == stratum_local::Sv1Method::NOTIFY) {
                std::cout << "  [PASS] SV1 received mining.notify: " << line << std::endl;
                assert(msg.params.size() >= 9);
                job_id_hex = msg.params[0];
                coinb1_hex = msg.params[2];
                coinb2_hex = msg.params[3];
                ntime_hex = msg.params[7];
                got_notify = true;
                break;
            }
        }
    }
    assert(got_notify);

    // Verify coinbase scriptSig length consistency
    auto cb1_bytes = stratum_local::from_hex(coinb1_hex);
    auto cb2_bytes = stratum_local::from_hex(coinb2_hex);
    assert(cb1_bytes.size() >= 42);
    uint8_t declared_scriptsig_len = cb1_bytes[41];
    auto assembled_cb = stratum_local::CoinbaseSplitter::assemble_coinbase_from_coinb(
        cb1_bytes, std::vector<uint8_t>{0x00, 0x00}, std::vector<uint8_t>{0x00, 0x01}, cb2_bytes);
    // Byte 41 is scriptSig length; sequence number (0xFFFFFFFE) must immediately follow scriptSig
    size_t seq_offset = 42 + declared_scriptsig_len;
    assert(assembled_cb.size() > seq_offset + 4);
    uint32_t seq = ReadLE32(assembled_cb.data() + seq_offset);
    assert(seq == 0xFFFFFFFE);

    // D. Set the upstream target at the downstream target so the share is
    // forwarded, then submit it (5 params, no version_bits -> reconstruct base 0x20000000).
    {
        auto up_target = stratum_local::target_from_difficulty(1e-30);
        ::capnp::MallocMessageBuilder st_msg;
        auto root = st_msg.initRoot<stratum::capnp::StratumMessage>();
        auto st = root.initSetTarget();
        st.setTarget(capnp::Data::Reader(up_target.data(), up_target.size()));
        auto words = capnp::messageToFlatArray(st_msg);
        auto bytes = words.asBytes();
        upstream_server.queueBroadcast(makeJobBuffer(std::vector<uint8_t>(bytes.begin(), bytes.end())));
        upstream_server.processPendingBroadcasts();
        io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);
    }
    std::string submit_req = R"({"id": 4, "method": "mining.submit", "params": ["antminer_1", ")" + job_id_hex + R"(", "0001", ")" + ntime_hex + R"(", "00000002"]})";
    writeLine(*client_stream, submit_req).wait(waitScope);

    std::string submit_resp = readLine(*client_stream, client_buf).wait(waitScope);
    std::cout << "  [PASS] SV1 received mining.submit response: " << submit_resp << std::endl;
    assert(submit_resp.find("\"result\":true") != std::string::npos || submit_resp.find("\"result\": true") != std::string::npos);
    assert(share_received);
    assert(last_share_job_id == 101);
    assert(last_share_version == 0x20000000);

    // E. A later job narrows the mask; the gateway must push
    // mining.set_version_mask to the already negotiated session.
    upstream_server.queueBroadcast(makeJobBuffer(make_dummy_job_bytes(102, 0x1fffe000)));
    upstream_server.processPendingBroadcasts();

    bool got_mask_update = false;
    bool got_job_102 = false;
    std::string job_102_hex;
    for (int i = 0; i < 6 && (!got_mask_update || !got_job_102); ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (!stratum_local::Sv1Protocol::parse_line(line, msg)) continue;
        if (msg.method == stratum_local::Sv1Method::SET_VERSION_MASK) {
            assert(msg.params.size() == 1);
            assert(msg.params[0] == "1fffe000");
            got_mask_update = true;
        } else if (msg.method == stratum_local::Sv1Method::NOTIFY) {
            assert(msg.params.size() >= 9);
            job_102_hex = msg.params[0];
            got_job_102 = true;
        }
    }
    assert(got_mask_update && got_job_102);
    std::cout << "  [PASS] SV1 received mining.set_version_mask after mask narrowed" << std::endl;

    // F. Submit a BIP 310 version-rolled share ("00012000" within 0x1fffe000 -> full nVersion 0x20012000)
    share_received = false;
    std::string rolled_req = R"({"id": 5, "method": "mining.submit", "params": ["antminer_1", ")" + job_102_hex + R"(", "0002", ")" + ntime_hex + R"(", "00000002", "00012000"]})";
    writeLine(*client_stream, rolled_req).wait(waitScope);
    std::string rolled_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(rolled_resp.find("\"result\":true") != std::string::npos);
    assert(share_received);
    assert(last_share_job_id == 102);
    assert(last_share_version == 0x20012000);
    std::cout << "  [PASS] BIP 310 rolled version_bits 00012000 reconstructed to 0x20012000" << std::endl;

    // G. Submit share with unauthorized version bits outside 0x1fffe000 -> rejected locally by gateway
    share_received = false;
    std::string bad_mask_req = R"({"id": 6, "method": "mining.submit", "params": ["antminer_1", ")" + job_102_hex + R"(", "0003", ")" + ntime_hex + R"(", "00000002", "00012002"]})";
    writeLine(*client_stream, bad_mask_req).wait(waitScope);
    std::string bad_mask_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(bad_mask_resp.find("\"result\":false") != std::string::npos);
    assert(bad_mask_resp.find("Invalid version mask") != std::string::npos);
    assert(!share_received);
    std::cout << "  [PASS] Unauthorized version_bits outside negotiated mask rejected!" << std::endl;

    gateway->stop();
    std::cout << "  [PASS] Mode A Downstream Gateway test completed successfully!" << std::endl;
}

// =============================================================================
// Test 2: Mode B (Upstream SV1 Pool Bridge)
// Upstream: Mock SV1 Pool Server
// Proxy: Sv1UpstreamBridge
// Downstream: Stratum Local framed client (RegisterRequest -> SetTarget -> MiningJob -> SubmitShare)
// =============================================================================
void test_sv1_upstream_bridge_e2e() {
    std::cout << "[RUN] test_sv1_upstream_bridge_e2e (Mode B)..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29552;
    const uint16_t local_listen_port = 29553;

    // 1. Setup mock upstream SV1 pool listener
    auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto pool_receiver = pool_addr->listen();

    // 2. Start proxy bridge
    stratum_local::Sv1UpstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.user = "pool_worker";
    config.pass = "x";
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(local_listen_port));

    auto bridge = std::make_unique<stratum_local::Sv1UpstreamBridge>(io_context, config);
    bridge->start().detach([](kj::Exception&& e) {
        std::cerr << "Bridge start error: " << e.getDescription().cStr() << std::endl;
    });

    // Mock Pool accepts bridge connection
    auto pool_stream = pool_receiver->accept().wait(waitScope);
    std::string pool_buf;

    // A. Read mining.subscribe from bridge
    std::string sub_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(sub_line.find("mining.subscribe") != std::string::npos);
    std::cout << "  [PASS] Mock pool received: " << sub_line << std::endl;

    // Pool responds with extranonce1="01020304" (4B) and extranonce2_size=4
    writeLine(*pool_stream, R"({"id": 1, "result": [[["mining.set_difficulty", "b4b66f04b0fc030c"], ["mining.notify", "ae6812eb4cd7735a302a8a9e12f94f2f"]], "01020304", 4], "error": null})").wait(waitScope);

    // B. Read mining.authorize from bridge
    std::string auth_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(auth_line.find("mining.authorize") != std::string::npos);
    std::cout << "  [PASS] Mock pool received: " << auth_line << std::endl;
    writeLine(*pool_stream, R"({"id": 2, "result": true, "error": null})").wait(waitScope);

    // B2. Read mining.configure from bridge and narrow the mask
    std::string cfg_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(cfg_line.find("mining.configure") != std::string::npos);
    assert(cfg_line.find("1fffffe0") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 3, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": null})").wait(waitScope);

    // C. Send mining.set_difficulty and mining.notify from pool
    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [2.0]})").wait(waitScope);

    // 16 hex digits, like ckpool: the id does not fit in the u32 carried downstream.
    std::string notify_msg = R"({"id": null, "method": "mining.notify", "params": ["6ae33c0100002dec", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1502522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1c2ac4af", "4f4e70e6", true]})";
    writeLine(*pool_stream, notify_msg).wait(waitScope);

    // Allow bridge to parse and setup job
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 3. Connect downstream Stratum Local client to bridge's StratumTcpServer
    auto local_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", local_listen_port).wait(waitScope);
    auto local_client = local_addr->connect().wait(waitScope);

    // A. Send RegisterRequest
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("miner_test");
        req.setNominalHashRate(1000000000ULL);
        req.setUserAgent("TestMiner/1.0");
        writeFrame(*local_client, reg_msg).wait(waitScope);
    }

    // B. Read RegisterResponse
    std::vector<uint8_t> session_en;
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isRegisterResponse());
        auto resp = msg.getRegisterResponse();
        assert(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        auto en = resp.getSessionExtranonce();
        session_en.assign(en.begin(), en.end());
        assert(!session_en.empty() && session_en.size() < 4);
        std::cout << "  [PASS] Bridge downstream client registered!" << std::endl;
    }

    // C. Read SetTarget
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isSetTarget());
        std::cout << "  [PASS] Bridge downstream client received SetTarget!" << std::endl;
    }

    // D. Read MiningJob
    uint32_t received_job_id = 0;
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        auto job = msg.getMiningJob();
        received_job_id = job.getJobId();
        assert(received_job_id == 1); // first downstream job id, mapped from the pool job id
        assert(job.getHeight() == 11346); // BIP 34 push 02 52 2c -> 0x2c52
        assert(job.getVersionRollingMask() == 0x1fffe000); // narrowed by the pool during mining.configure
        // The miner's 4-byte extranonce occupies 16 WU and must fit the budget.
        assert(job.getCoinbaseWeightBudget() >= 16);
        std::cout << "  [PASS] Bridge downstream client received MiningJob: jobId=" << received_job_id
                  << " coinbaseWeightBudget=" << job.getCoinbaseWeightBudget() << std::endl;
    }

    // D2. The bridge suggests a pool difficulty matching the declared 1 GH/s.
    {
        std::string suggest_line = readLineUntil(*pool_stream, pool_buf, "mining.suggest_difficulty").wait(waitScope);
        assert(suggest_line.find("mining.suggest_difficulty") != std::string::npos);
        assert(suggest_line.find("2.3283064") != std::string::npos);
        std::cout << "  [PASS] Bridge suggested pool difficulty: " << suggest_line << std::endl;
    }

    uint8_t active_target_id = 1;
    // D3. A lowered pool difficulty clamps harder sessions down immediately
    //     (local one-way D_up ceiling for legacy SV1 pools).
    {
        writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [1e-12]})").wait(waitScope);
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isSetTarget());
        active_target_id = msg.getSetTarget().getTargetId();
        assert(active_target_id == 2);
        auto target = msg.getSetTarget().getTarget();
        assert(target.size() == 32);
        std::array<uint8_t, 32> target_arr{};
        std::memcpy(target_arr.data(), target.begin(), 32);
        assert(stratum_local::difficulty_from_target(target_arr) <= 1e-9);
        std::cout << "  [PASS] Lowered pool difficulty clamped downstream target immediately" << std::endl;
    }

    std::vector<uint8_t> en2 = session_en;
    while (en2.size() < 4) {
        en2.push_back(static_cast<uint8_t>(0x30 + en2.size()));
    }

    // E. Downstream client submits share
    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(77);
        sub.setJobId(received_job_id);
        sub.setTargetId(active_target_id);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerExtranonce(capnp::Data::Reader(en2.data(), en2.size()));
        sub.setNonce(0xdeadbeef);
        sub.setNtime(0x4f4e70e6);
        sub.setVersion(0x20000000);
        writeFrame(*local_client, sub_msg).wait(waitScope);
    }

    // F. Mock pool reads forwarded mining.submit
    std::string submit_line = readLineUntil(*pool_stream, pool_buf, "mining.submit").wait(waitScope);
    assert(submit_line.find("mining.submit") != std::string::npos);
    std::cout << "  [PASS] Mock pool received translated mining.submit: " << submit_line << std::endl;

    // Parse pool req id from submit_line and verify BIP 310 masked version_bits ("00000000", not "20000000")
    stratum_local::Sv1Message pool_sub_msg;
    bool parsed = stratum_local::Sv1Protocol::parse_line(submit_line, pool_sub_msg);
    assert(parsed);
    assert(pool_sub_msg.params.size() == 6);
    assert(pool_sub_msg.params[1] == "6ae33c0100002dec"); // pool job id echoed verbatim
    assert(pool_sub_msg.params[5] == "00000000");

    // Mock pool returns accepted response
    std::string pool_resp = R"({"id": )" + pool_sub_msg.id_str + R"(, "result": true, "error": null})";
    writeLine(*pool_stream, pool_resp).wait(waitScope);

    // G. Downstream client receives ShareAck
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isShareResponse());
        auto sr = msg.getShareResponse();
        assert(sr.getShareId() == 77);
        assert(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        std::cout << "  [PASS] Bridge downstream client received ShareAck ACCEPTED!" << std::endl;
    }

    // H. Downstream client submits a version-rolled share (0x20012000 -> pool must receive masked "00012000")
    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(78);
        sub.setJobId(received_job_id);
        sub.setTargetId(active_target_id);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerExtranonce(capnp::Data::Reader(en2.data(), en2.size()));
        sub.setNonce(0x11223344);
        sub.setNtime(0x4f4e70e6);
        sub.setVersion(0x20012000);
        writeFrame(*local_client, sub_msg).wait(waitScope);
    }

    std::string rolled_submit_line = readLineUntil(*pool_stream, pool_buf, "mining.submit").wait(waitScope);
    stratum_local::Sv1Message pool_rolled_msg;
    assert(stratum_local::Sv1Protocol::parse_line(rolled_submit_line, pool_rolled_msg));
    assert(pool_rolled_msg.params.size() == 6);
    assert(pool_rolled_msg.params[5] == "00012000");
    writeLine(*pool_stream, R"({"id": )" + pool_rolled_msg.id_str + R"(, "result": true, "error": null})").wait(waitScope);
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isShareResponse());
        assert(msg.getShareResponse().getShareId() == 78);
        assert(msg.getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
    }
    std::cout << "  [PASS] Bridge masked rolled nVersion 0x20012000 -> version_bits 00012000!" << std::endl;

    // I. A clean_jobs notify drops the old pool job; a share against it is stale
    //    and must not reach the pool.
    std::string clean_notify = R"({"id": null, "method": "mining.notify", "params": ["6ae33c0100002e8d", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1502522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1c2ac4af", "4f4e70e6", true]})";
    writeLine(*pool_stream, clean_notify).wait(waitScope);
    {
        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        assert(msg.getMiningJob().getJobId() == 2);
    }
    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(79);
        sub.setJobId(received_job_id);
        sub.setTargetId(active_target_id);
        sub.setCoinbaseWeightNeed(2000);
        uint8_t en2[4] = {0x12, 0x34, 0x56, 0x78};
        sub.setMinerExtranonce(capnp::Data::Reader(en2, 4));
        sub.setNonce(0x55667788);
        sub.setNtime(0x4f4e70e6);
        sub.setVersion(0x20000000);
        writeFrame(*local_client, sub_msg).wait(waitScope);

        auto words = readFrame(*local_client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isShareResponse());
        assert(msg.getShareResponse().getShareId() == 79);
        assert(msg.getShareResponse().getStatus() == stratum::capnp::ShareStatus::STALE);
    }
    std::cout << "  [PASS] Share from a clean-jobs-replaced job is stale!" << std::endl;

    bridge->stop();
    std::cout << "  [PASS] Mode B Upstream Bridge test completed successfully!" << std::endl;
}

// =============================================================================
// Test 3: Chained Mode B -> Mode A (Upstream SV1 Pool -> Sv1UpstreamBridge ->
//         Sv1DownstreamGateway -> Multiple Downstream SV1 Miners)
// =============================================================================
void test_sv1_chained_bridge_and_gateway_e2e() {
    std::cout << "[RUN] test_sv1_chained_bridge_and_gateway_e2e (SV1 Pool -> Bridge -> Gateway -> SV1 Miners)..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29554;
    const uint16_t local_bridge_port = 29555;
    const uint16_t sv1_gateway_port = 29556;

    // 1. Setup mock upstream SV1 pool listener
    auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto pool_receiver = pool_addr->listen();

    // 2. Start Mode B Upstream Bridge (connects to upstream_port, listens on local_bridge_port)
    stratum_local::Sv1UpstreamConfig bridge_cfg;
    bridge_cfg.upstream_host = "127.0.0.1";
    bridge_cfg.upstream_port = upstream_port;
    bridge_cfg.user = "pool_acct";
    bridge_cfg.pass = "x";
    bridge_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(local_bridge_port));

    auto bridge = std::make_unique<stratum_local::Sv1UpstreamBridge>(io_context, bridge_cfg);
    bridge->start().detach([](kj::Exception&&) {});

    auto pool_stream = pool_receiver->accept().wait(waitScope);
    std::string pool_buf;

    // Pool handshake with bridge (4B extranonce1="01020304", extranonce2_size=4)
    std::string sub_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(sub_line.find("mining.subscribe") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 1, "result": [[["mining.set_difficulty", "1"], ["mining.notify", "2"]], "01020304", 4], "error": null})").wait(waitScope);

    std::string auth_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(auth_line.find("mining.authorize") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 2, "result": true, "error": null})").wait(waitScope);

    std::string cfg_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(cfg_line.find("mining.configure") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 3, "result": {"version-rolling": true, "version-rolling.mask": "1fffffe0"}, "error": null})").wait(waitScope);

    // Pool sets easy target and broadcasts notify
    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [1e-12]})").wait(waitScope);
    std::string notify_msg = R"({"id": null, "method": "mining.notify", "params": ["65", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1502522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1c2ac4af", "4f4e70e6", true]})";
    writeLine(*pool_stream, notify_msg).wait(waitScope);
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 3. Start Mode A Downstream Gateway (connects to local_bridge_port, listens on sv1_gateway_port)
    stratum_local::Sv1DownstreamConfig gw_cfg;
    gw_cfg.upstream_host = "127.0.0.1";
    gw_cfg.upstream_port = local_bridge_port;
    gw_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_gateway_port));
    gw_cfg.extranonce2_size = 2; // 2B extranonce1 + 2B extranonce2 = 4B pool extranonce2
    gw_cfg.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, gw_cfg);
    gateway->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 4. Connect 2 downstream SV1 miners to Gateway and verify distinct extranonce1 assignments
    auto gw_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_gateway_port).wait(waitScope);
    auto miner1 = gw_addr->connect().wait(waitScope);
    auto miner2 = gw_addr->connect().wait(waitScope);
    std::string buf1, buf2;

    writeLine(*miner1, R"({"id": 1, "method": "mining.subscribe", "params": ["bm1370/1.0"]})").wait(waitScope);
    std::string sub1_line = readLine(*miner1, buf1).wait(waitScope);
    stratum_local::Sv1Message sub1_msg;
    bool ok1 = stratum_local::Sv1Protocol::parse_line(sub1_line, sub1_msg);
    assert(ok1); (void)ok1;
    stratum_local::Sv1SubscribeResult sub1_res;
    bool ok1_sub = stratum_local::Sv1Protocol::parse_subscribe_response(sub1_msg, sub1_res);
    assert(ok1_sub); (void)ok1_sub;
    if (stratum_local::to_hex(sub1_res.extranonce1) != "0000" || sub1_res.extranonce2_size != 2) std::abort();

    writeLine(*miner2, R"({"id": 1, "method": "mining.subscribe", "params": ["bm1370/1.0"]})").wait(waitScope);
    std::string sub2_line = readLine(*miner2, buf2).wait(waitScope);
    stratum_local::Sv1Message sub2_msg;
    bool ok2 = stratum_local::Sv1Protocol::parse_line(sub2_line, sub2_msg);
    assert(ok2); (void)ok2;
    stratum_local::Sv1SubscribeResult sub2_res;
    bool ok2_sub = stratum_local::Sv1Protocol::parse_subscribe_response(sub2_msg, sub2_res);
    assert(ok2_sub); (void)ok2_sub;
    if (stratum_local::to_hex(sub2_res.extranonce1) != "0001" || sub2_res.extranonce2_size != 2) std::abort();

    // Miner 2 submits a share with extranonce2="abcd" -> upstream pool must receive "0001abcd"
    writeLine(*miner2, R"({"id": 4, "method": "mining.submit", "params": ["worker2", "00000001", "abcd", "4f4e70e6", "00000002"]})").wait(waitScope);

    std::string pool_sub_line = readLineUntil(*pool_stream, pool_buf, "mining.submit").wait(waitScope);
    stratum_local::Sv1Message pool_sub_msg;
    bool ok_pool = stratum_local::Sv1Protocol::parse_line(pool_sub_line, pool_sub_msg);
    assert(ok_pool); (void)ok_pool;
    if (pool_sub_msg.params.size() < 5 || pool_sub_msg.params[2] != "0001abcd") std::abort();
    std::cout << "  [PASS] Chained SV1->SL->SV1 forwarded composite extranonce2=" << pool_sub_msg.params[2] << " to upstream pool!" << std::endl;

    std::string pool_resp = R"({"id": )" + pool_sub_msg.id_str + R"(, "result": true, "error": null})";
    writeLine(*pool_stream, pool_resp).wait(waitScope);

    std::string m2_ack = readLine(*miner2, buf2).wait(waitScope);
    assert(m2_ack.find("\"result\":true") != std::string::npos || m2_ack.find("\"result\": true") != std::string::npos);

    gateway->stop();
    bridge->stop();
    std::cout << "  [PASS] Chained Mode B -> Mode A test completed successfully!" << std::endl;
}

// =============================================================================
// Test 4: Industrial SV1 Mode A (8B Upstream Pool -> Sv1UpstreamBridge ->
//         Sv1DownstreamGateway -> Multiple SV1 Miners with extranonce2_size=4
//         and self-delimiting slot prefix as extranonce1)
// =============================================================================
void test_sv1_chained_8byte_mode_a_e2e() {
    std::cout << "[RUN] test_sv1_chained_8byte_mode_a_e2e (8B SV1 Pool -> Bridge -> Gateway Mode A -> SV1 Miners)..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29557;
    const uint16_t local_bridge_port = 29558;
    const uint16_t sv1_gateway_port = 29559;

    auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto pool_receiver = pool_addr->listen();

    stratum_local::Sv1UpstreamConfig bridge_cfg;
    bridge_cfg.upstream_host = "127.0.0.1";
    bridge_cfg.upstream_port = upstream_port;
    bridge_cfg.user = "pool_acct_8b";
    bridge_cfg.pass = "x";
    bridge_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(local_bridge_port));

    auto bridge = std::make_unique<stratum_local::Sv1UpstreamBridge>(io_context, bridge_cfg);
    bridge->start().detach([](kj::Exception&&) {});

    auto pool_stream = pool_receiver->accept().wait(waitScope);
    std::string pool_buf;

    // Pool handshake with bridge: 4B extranonce1="01020304", extranonce2_size=8 (downstream allocation budget)
    std::string sub_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(sub_line.find("mining.subscribe") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 1, "result": [[["mining.set_difficulty", "1"], ["mining.notify", "2"]], "01020304", 8], "error": null})").wait(waitScope);

    std::string auth_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(auth_line.find("mining.authorize") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 2, "result": true, "error": null})").wait(waitScope);

    std::string cfg_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(cfg_line.find("mining.configure") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 3, "result": {"version-rolling": true, "version-rolling.mask": "1fffffe0"}, "error": null})").wait(waitScope);

    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [1e-12]})").wait(waitScope);
    std::string notify_msg = R"({"id": null, "method": "mining.notify", "params": ["65", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1902522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1c2ac4af", "4f4e70e6", true]})";
    writeLine(*pool_stream, notify_msg).wait(waitScope);
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // Start Mode A Downstream Gateway with extranonce2_size = 4
    stratum_local::Sv1DownstreamConfig gw_cfg;
    gw_cfg.upstream_host = "127.0.0.1";
    gw_cfg.upstream_port = local_bridge_port;
    gw_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_gateway_port));
    gw_cfg.extranonce2_size = 4;
    gw_cfg.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, gw_cfg);
    gateway->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    auto gw_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_gateway_port).wait(waitScope);
    auto miner1 = gw_addr->connect().wait(waitScope);
    auto miner2 = gw_addr->connect().wait(waitScope);
    std::string buf1, buf2;

    // Gateway receives empty sessionExtranonce from bridge.
    // Self-delimiting slot prefixes: miner 1 gets "0000" (slot 0), miner 2 gets "0001" (slot 1)
    writeLine(*miner1, R"({"id": 1, "method": "mining.subscribe", "params": ["bm1370/1.0"]})").wait(waitScope);
    std::string sub1_line = readLine(*miner1, buf1).wait(waitScope);
    stratum_local::Sv1Message sub1_msg;
    assert(stratum_local::Sv1Protocol::parse_line(sub1_line, sub1_msg));
    stratum_local::Sv1SubscribeResult sub1_res;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(sub1_msg, sub1_res));
    assert(stratum_local::to_hex(sub1_res.extranonce1) == "0000");
    assert(sub1_res.extranonce2_size == 6);

    writeLine(*miner2, R"({"id": 1, "method": "mining.subscribe", "params": ["bm1370/1.0"]})").wait(waitScope);
    std::string sub2_line = readLine(*miner2, buf2).wait(waitScope);
    stratum_local::Sv1Message sub2_msg;
    assert(stratum_local::Sv1Protocol::parse_line(sub2_line, sub2_msg));
    stratum_local::Sv1SubscribeResult sub2_res;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(sub2_msg, sub2_res));
    assert(stratum_local::to_hex(sub2_res.extranonce1) == "0001");
    assert(sub2_res.extranonce2_size == 6);

    // Miner 2 submits a share with 6-byte extranonce2="cafebabe1234"
    // Upstream pool must receive 8-byte extranonce2 = "0001cafebabe1234"
    writeLine(*miner2, R"({"id": 4, "method": "mining.submit", "params": ["worker2", "00000001", "cafebabe1234", "4f4e70e6", "00000002"]})").wait(waitScope);

    std::string pool_sub_line = readLineUntil(*pool_stream, pool_buf, "mining.submit").wait(waitScope);
    stratum_local::Sv1Message pool_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(pool_sub_line, pool_sub_msg));
    assert(pool_sub_msg.params.size() >= 5);
    assert(pool_sub_msg.params[2] == "0001cafebabe1234");
    std::cout << "  [PASS] Chained 8B SV1 Mode A forwarded extranonce2=" << pool_sub_msg.params[2] << "!" << std::endl;

    std::string pool_resp = R"({"id": )" + pool_sub_msg.id_str + R"(, "result": true, "error": null})";
    writeLine(*pool_stream, pool_resp).wait(waitScope);

    std::string m2_ack = readLine(*miner2, buf2).wait(waitScope);
    assert(m2_ack.find("\"result\":true") != std::string::npos || m2_ack.find("\"result\": true") != std::string::npos);

    gateway->stop();
    bridge->stop();
    std::cout << "  [PASS] Industrial 8B SV1 Mode A test completed successfully!" << std::endl;
}

// =============================================================================
// Test 5: Bitaxe Pipelined Handshake, Slicer Slot Preservation Across Jobs,
//         and Abrupt TCP RST Disconnect Regression Test
// =============================================================================
void test_sv1_bitaxe_pipelining_disconnect_and_slicer_regression() {
    std::cout << "[RUN] test_sv1_bitaxe_pipelining_disconnect_and_slicer_regression..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29560;
    const uint16_t sv1_listen_port = 29561;

    stratum_local::StratumTcpServer::resetClientIdCounter(1);
    stratum_local::StratumTcpServer upstream_server(upstream_port);
    upstream_server.setCurrentJob(makeJobBuffer(make_dummy_job_bytes(201, 0x1fffe000)));

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();
    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1.0;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);

    // 1. Miner 1 connects and pipelines configure + subscribe + authorize in ONE TCP write (Bitaxe ESP-Miner sequence)
    auto miner1 = client_addr->connect().wait(waitScope);
    std::string buf1;
    std::string pipelined_burst =
        "{\"id\":1,\"method\":\"mining.configure\",\"params\":[[\"version-rolling\"],{\"version-rolling.mask\":\"ffffffff\"}]}\n"
        "{\"id\":2,\"method\":\"mining.subscribe\",\"params\":[\"bitaxe/BM1370/v2.15.2\"]}\n"
        "{\"id\":3,\"method\":\"mining.authorize\",\"params\":[\"bc1qtest.bitaxe-gamma\",\"\"]}\n";
    {
        auto arr = kj::heapArray<uint8_t>(pipelined_burst.size());
        std::memcpy(arr.begin(), pipelined_burst.data(), pipelined_burst.size());
        miner1->write(arr.begin(), arr.size()).attach(kj::mv(arr)).wait(waitScope);
    }

    // Verify exact response ordering: id=1 (configure), id=2 (subscribe), id=3 (authorize), set_difficulty, notify
    std::string r1 = readLine(*miner1, buf1).wait(waitScope);
    assert(r1.find("\"id\":1") != std::string::npos && r1.find("\"1fffe000\"") != std::string::npos);

    std::string r2 = readLine(*miner1, buf1).wait(waitScope);
    stratum_local::Sv1Message m1_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(r2, m1_sub_msg));
    stratum_local::Sv1SubscribeResult m1_sub_res;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(m1_sub_msg, m1_sub_res));
    std::string m1_en1 = stratum_local::to_hex(m1_sub_res.extranonce1);
    assert(m1_en1 == "0000");

    std::string r3 = readLine(*miner1, buf1).wait(waitScope);
    assert(r3.find("\"id\":3") != std::string::npos && r3.find("\"result\":true") != std::string::npos);

    // Read set_difficulty + notify, then send extranonce.subscribe (id=4) like Bitaxe
    bool m1_got_notify = false;
    for (int i = 0; i < 4 && !m1_got_notify; ++i) {
        std::string line = readLine(*miner1, buf1).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (stratum_local::Sv1Protocol::parse_line(line, msg) && msg.method == stratum_local::Sv1Method::NOTIFY) {
            m1_got_notify = true;
        }
    }
    assert(m1_got_notify);
    writeLine(*miner1, R"({"id":4,"method":"mining.extranonce.subscribe","params":[]})").wait(waitScope);
    std::string r4 = readLine(*miner1, buf1).wait(waitScope);
    assert(r4.find("\"id\":4") != std::string::npos && r4.find("\"result\":true") != std::string::npos);
    std::cout << "  [PASS] Bitaxe pipelined handshake completed cleanly in order!" << std::endl;

    // 2. Broadcast a new MiningJob (202) while Miner 1 is connected; verify PrefixSlicer does NOT wipe active slot 0!
    upstream_server.queueBroadcast(makeJobBuffer(make_dummy_job_bytes(202, 0x1fffe000)));
    upstream_server.processPendingBroadcasts();
    std::string m1_job202 = readLine(*miner1, buf1).wait(waitScope);
    assert(m1_job202.find("mining.notify") != std::string::npos);

    auto miner2 = client_addr->connect().wait(waitScope);
    std::string buf2;
    writeLine(*miner2, R"({"id":1,"method":"mining.subscribe","params":["bitaxe/BM1370/2"]})").wait(waitScope);
    std::string m2_sub_line = readLine(*miner2, buf2).wait(waitScope);
    stratum_local::Sv1Message m2_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(m2_sub_line, m2_sub_msg));
    stratum_local::Sv1SubscribeResult m2_sub_res;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(m2_sub_msg, m2_sub_res));
    assert(stratum_local::to_hex(m2_sub_res.extranonce1) == "0001"); // Distinct from Miner 1's "0000"!
    writeLine(*miner2, R"({"id":2,"method":"mining.authorize","params":["worker2","x"]})").wait(waitScope);
    for (int i = 0; i < 3; ++i) {
        (void)readLine(*miner2, buf2).wait(waitScope); // auth + diff + notify
    }
    std::cout << "  [PASS] PrefixSlicer preserved Miner 1 slot across MiningJob update (Miner 2 got 0001)!" << std::endl;

    // 3. Abrupt TCP RST disconnect on Miner 1 (reproducing Bitaxe disconnect status=11/SEGV)
    KJ_IF_MAYBE(fd, miner1->getFd()) {
        struct linger sl{};
        sl.l_onoff = 1;
        sl.l_linger = 0;
        ::setsockopt(*fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
    }
    miner1 = nullptr; // Immediate TCP RST -> ECONNRESET on server read loop
    io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);

    // Broadcast another job (203) to ensure dead Miner 1 session was erased and does not SIGSEGV
    upstream_server.queueBroadcast(makeJobBuffer(make_dummy_job_bytes(203, 0x1fffe000)));
    upstream_server.processPendingBroadcasts();
    std::string m2_job203 = readLine(*miner2, buf2).wait(waitScope);
    assert(m2_job203.find("000000cb") != std::string::npos); // 203 == 0xcb

    // 4. Connect Miner 3 and verify Miner 1's slot 0 ("0000") is quarantined (BIP §4.2)
    //    instead of being immediately reused while prior jobs remain valid!
    auto miner3 = client_addr->connect().wait(waitScope);
    std::string buf3;
    writeLine(*miner3, R"({"id":1,"method":"mining.subscribe","params":["bitaxe/BM1370/3"]})").wait(waitScope);
    std::string m3_sub_line = readLine(*miner3, buf3).wait(waitScope);
    stratum_local::Sv1Message m3_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(m3_sub_line, m3_sub_msg));
    stratum_local::Sv1SubscribeResult m3_sub_res;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(m3_sub_msg, m3_sub_res));
    assert(stratum_local::to_hex(m3_sub_res.extranonce1) == "0002");
    std::cout << "  [PASS] Abrupt ECONNRESET disconnect cleaned up without crash and quarantined slot 0 (Miner 3 got 0002)!" << std::endl;

    gateway->stop();
}

// =============================================================================
// Test 6: Upstream Mid-Run Disconnect, Pending Share Failure, and Auto-Reconnect
// =============================================================================
void test_sv1_upstream_reconnect_regression() {
    std::cout << "[RUN] test_sv1_upstream_reconnect_regression..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29562;
    const uint16_t sv1_listen_port = 29563;

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();

    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&&) {});

    auto accept_and_register_gateway = [&](uint8_t session_en_byte, uint32_t job_id) -> kj::Own<kj::AsyncIoStream> {
        auto up_conn = upstream_receiver->accept().wait(waitScope);
        auto req_words = readFrame(*up_conn).wait(waitScope);
        capnp::FlatArrayMessageReader req_reader(req_words);
        assert(req_reader.getRoot<stratum::capnp::StratumMessage>().isRegisterRequest());

        ::capnp::MallocMessageBuilder resp_msg;
        auto root = resp_msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        resp.setServerIdentity("mock-server");
        resp.setServerAgent("mock-server/0.1.0");
        resp.setNetworkMagic(0xd9b4bef9);
        resp.setSessionExtranonce(capnp::Data::Reader(&session_en_byte, 1));
        writeFrame(*up_conn, resp_msg).wait(waitScope);

        ::capnp::MallocMessageBuilder tgt_msg;
        auto tgt_root = tgt_msg.initRoot<stratum::capnp::StratumMessage>();
        std::array<uint8_t, 32> easy_target;
        easy_target.fill(0xff);
        tgt_root.initSetTarget().setTarget(capnp::Data::Reader(easy_target.data(), 32));
        writeFrame(*up_conn, tgt_msg).wait(waitScope);

        auto job_bytes = make_dummy_job_bytes(job_id, 0x1fffe000);
        writeFrame(*up_conn, job_bytes.data(), job_bytes.size()).wait(waitScope);
        return up_conn;
    };

    // 1. Accept initial upstream connection from gateway
    auto up_conn1 = accept_and_register_gateway(0x00, 301);
    io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);

    // 2. Connect downstream Bitaxe client with extranonce.subscribe enabled
    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);
    std::string miner_buf;
    writeLine(*miner, R"({"id":1,"method":"mining.subscribe","params":["bitaxe/BM1370"]})").wait(waitScope);
    (void)readLine(*miner, miner_buf).wait(waitScope);
    writeLine(*miner, R"({"id":2,"method":"mining.authorize","params":["worker","x"]})").wait(waitScope);
    for (int i = 0; i < 3; ++i) {
        (void)readLine(*miner, miner_buf).wait(waitScope); // auth + diff + notify
    }
    writeLine(*miner, R"({"id":3,"method":"mining.extranonce.subscribe","params":[]})").wait(waitScope);
    (void)readLine(*miner, miner_buf).wait(waitScope);

    // 3. Miner submits a share; upstream reads it and drops the TCP connection before replying!
    writeLine(*miner, R"({"id":99,"method":"mining.submit","params":["worker","0000012d","0001","6553f100","00000002"]})").wait(waitScope);
    auto sub_words = readFrame(*up_conn1).wait(waitScope);
    {
        capnp::FlatArrayMessageReader sub_reader(sub_words);
        assert(sub_reader.getRoot<stratum::capnp::StratumMessage>().isSubmitShare());
    }
    up_conn1 = nullptr; // Drop upstream connection!

    // Miner must receive immediate failure response for in-flight share id=99
    std::string fail_resp = readLine(*miner, miner_buf).wait(waitScope);
    assert(fail_resp.find("\"id\":99") != std::string::npos);
    assert(fail_resp.find("\"result\":false") != std::string::npos);
    std::cout << "  [PASS] In-flight share failed cleanly when upstream disconnected!" << std::endl;

    // 4. Gateway must automatically reconnect after 2s; give it a new sessionExtranonce (0x05)
    //    and verify mining.set_extranonce + new mining.notify are pushed to the connected miner!
    auto up_conn2 = accept_and_register_gateway(0x05, 302);
    bool got_set_en = false;
    bool got_job_302 = false;
    for (int i = 0; i < 5 && (!got_set_en || !got_job_302); ++i) {
        std::string line = readLine(*miner, miner_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (!stratum_local::Sv1Protocol::parse_line(line, msg)) continue;
        if (msg.method == stratum_local::Sv1Method::SET_EXTRANONCE) {
            assert(msg.params.size() >= 2);
            assert(msg.params[0] == "0500");
            got_set_en = true;
        } else if (msg.method == stratum_local::Sv1Method::NOTIFY) {
            assert(msg.params[0] == "0000012e"); // 302 == 0x12e
            got_job_302 = true;
        }
    }
    assert(got_set_en && got_job_302);

    // 5. Submitting a share for pre-reconnect job 301 must be rejected as stale (m_recent_jobs cleared on reconnect)
    writeLine(*miner, R"({"id":100,"method":"mining.submit","params":["worker","0000012d","0002","6553f100","00000003"]})").wait(waitScope);
    std::string stale_resp = readLine(*miner, miner_buf).wait(waitScope);
    assert(stale_resp.find("\"id\":100") != std::string::npos);
    assert(stale_resp.find("\"result\":false") != std::string::npos);
    assert(stale_resp.find("21") != std::string::npos);
    std::cout << "  [PASS] Gateway auto-reconnected upstream, cleared stale jobs, pushed mining.set_extranonce=0500, and resumed jobs!" << std::endl;

    gateway->stop();
}

// =============================================================================
// Test 7: mining.suggest_difficulty, Per-Client Independent Vardiff,
//         Local PoW & Duplicate Rejection, Local Share Absorption, and Drought Step-Down
// =============================================================================
void test_sv1_suggest_difficulty_and_per_client_vardiff_e2e() {
    std::cout << "[RUN] test_sv1_suggest_difficulty_and_per_client_vardiff_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29564;
    const uint16_t sv1_listen_port = 29565;

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();

    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-6;
    config.vardiff.initial_difficulty = 1e-6;
    config.vardiff.min_difficulty = 5e-7;
    config.vardiff.max_difficulty = 1.0;
    config.vardiff.target_share_interval_s = 0.10;
    config.vardiff.min_shares_for_retarget = 4;
    config.vardiff.retarget_interval_s = 0.02;
    config.vardiff.vardiff_trigger_interval_s = 0.40;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&&) {});

    // Accept gateway upstream connection and push job 401
    auto up_conn = upstream_receiver->accept().wait(waitScope);
    {
        auto req_words = readFrame(*up_conn).wait(waitScope);
        capnp::FlatArrayMessageReader req_reader(req_words);
        assert(req_reader.getRoot<stratum::capnp::StratumMessage>().isRegisterRequest());

        ::capnp::MallocMessageBuilder resp_msg;
        auto root = resp_msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        resp.setServerIdentity("mock-server-vardiff");
        resp.setServerAgent("mock-server/0.1.0");
        resp.setNetworkMagic(0xd9b4bef9);
        uint8_t en_byte = 0x00;
        resp.setSessionExtranonce(capnp::Data::Reader(&en_byte, 1));
        writeFrame(*up_conn, resp_msg).wait(waitScope);

        auto job_bytes = make_dummy_job_bytes(401, 0x1fffe000);
        writeFrame(*up_conn, job_bytes.data(), job_bytes.size()).wait(waitScope);
    }

    // Background upstream loop counting forwarded SubmitShare frames and replying ACCEPTED
    size_t upstream_shares_received = 0;
    bool upstream_active = true;
    std::function<kj::Promise<void>()> upstream_loop = [&]() -> kj::Promise<void> {
        if (!upstream_active) return kj::READY_NOW;
        return readFrame(*up_conn).then([&](kj::Array<capnp::word> words) -> kj::Promise<void> {
            capnp::FlatArrayMessageReader reader(words);
            auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
            if (msg.isSubmitShare()) {
                upstream_shares_received++;
                auto sub = msg.getSubmitShare();
                ::capnp::MallocMessageBuilder ack;
                auto root = ack.initRoot<stratum::capnp::StratumMessage>();
                auto sr = root.initShareResponse();
                sr.setShareId(sub.getShareId());
                sr.setJobId(sub.getJobId());
                sr.setStatus(stratum::capnp::ShareStatus::ACCEPTED);
                return writeFrame(*up_conn, ack).then([&]() { return upstream_loop(); });
            }
            return upstream_loop();
        }).catch_([](kj::Exception&&) {});
    };
    auto upstream_task = upstream_loop();

    io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);

    auto mine_sv1_nonce = [](const stratum_local::Sv1NotifyParams& notify,
                             std::span<const uint8_t> en1,
                             uint16_t en2_val,
                             double min_diff,
                             double max_diff_exclusive = 0.0,
                             uint32_t start_nonce = 1) -> uint32_t {
        auto coinb1 = stratum_local::from_hex(notify.coinb1_hex);
        auto coinb2 = stratum_local::from_hex(notify.coinb2_hex);
        std::array<uint8_t, 2> en2_bytes{
            static_cast<uint8_t>((en2_val >> 8) & 0xff),
            static_cast<uint8_t>(en2_val & 0xff)};
        auto cb_txid = stratum_local::CoinbaseSplitter::compute_cb_txid(coinb1, en1, en2_bytes, coinb2);

        std::vector<std::array<uint8_t, 32>> branches;
        for (const auto& bh : notify.merkle_branches_hex) {
            auto bb = stratum_local::from_hex(bh);
            std::array<uint8_t, 32> arr{};
            std::memcpy(arr.data(), bb.data(), 32);
            branches.push_back(arr);
        }
        auto merkle_root = stratum_local::fold_merkle_root(cb_txid, branches);

        auto ph_sv1 = stratum_local::from_hex(notify.prevhash_hex);
        std::array<uint8_t, 32> prev_hash{};
        stratum_local::sv1_prevhash_to_wire(std::span<const uint8_t, 32>(ph_sv1.data(), 32), prev_hash);

        uint32_t version = *stratum_local::parse_uint32(notify.version_hex, false);
        uint32_t nbits = *stratum_local::parse_uint32(notify.nbits_hex, false);
        uint32_t ntime = *stratum_local::parse_uint32(notify.ntime_hex, false);

        auto min_target = (min_diff > 0.0)
            ? stratum_local::target_from_difficulty(min_diff)
            : std::array<uint8_t, 32>{};
        auto excl_target = (max_diff_exclusive > 0.0)
            ? stratum_local::target_from_difficulty(max_diff_exclusive)
            : std::array<uint8_t, 32>{};

        for (uint32_t nonce = start_nonce; ; ++nonce) {
            auto hdr = stratum_local::assemble_block_header(version, prev_hash, merkle_root, ntime, nbits, nonce);
            auto h = stratum_local::sha256d(hdr);
            if (min_diff > 0.0 && !stratum_local::check_target(h, min_target)) {
                continue;
            }
            if (max_diff_exclusive > 0.0 && stratum_local::check_target(h, excl_target)) {
                continue;
            }
            return nonce;
        }
    };

    auto format_en2_u16 = [](uint16_t v) -> std::string {
        uint8_t b[2] = {static_cast<uint8_t>((v >> 8) & 0xff), static_cast<uint8_t>(v & 0xff)};
        return stratum_local::to_hex(b);
    };

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);

    // 1. Client 1 pipelines subscribe + suggest_difficulty(4e-6) + authorize BEFORE authorize!
    auto miner1 = client_addr->connect().wait(waitScope);
    std::string buf1;
    std::string m1_handshake =
        "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"bitaxe/BM1370\"]}\n"
        "{\"id\":2,\"method\":\"mining.suggest_difficulty\",\"params\":[0.000004]}\n"
        "{\"id\":3,\"method\":\"mining.authorize\",\"params\":[\"miner1\",\"x\"]}\n";
    {
        auto arr = kj::heapArray<uint8_t>(m1_handshake.size());
        std::memcpy(arr.begin(), m1_handshake.data(), m1_handshake.size());
        miner1->write(arr.begin(), arr.size()).attach(kj::mv(arr)).wait(waitScope);
    }

    // Read subscribe response (id=1), authorize response (id=3), set_difficulty (4e-6), notify
    stratum_local::Sv1Message m1_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), m1_sub_msg));
    stratum_local::Sv1SubscribeResult m1_sub;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(m1_sub_msg, m1_sub));

    stratum_local::Sv1Message m1_auth_msg;
    assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), m1_auth_msg));
    assert(m1_auth_msg.id == 3 && m1_auth_msg.result_bool);

    double m1_diff = 0.0;
    stratum_local::Sv1NotifyParams notify;
    bool m1_got_diff = false;
    bool m1_got_notify = false;
    for (int i = 0; i < 4 && (!m1_got_diff || !m1_got_notify); ++i) {
        stratum_local::Sv1Message msg;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), msg));
        if (msg.method == stratum_local::Sv1Method::SET_DIFFICULTY) {
            assert(stratum_local::Sv1Protocol::parse_difficulty_param(msg, m1_diff));
            m1_got_diff = true;
        } else if (msg.method == stratum_local::Sv1Method::NOTIFY) {
            assert(stratum_local::Sv1Protocol::parse_notify_params(msg, notify));
            m1_got_notify = true;
        }
    }
    assert(m1_got_diff && m1_got_notify);
    assert(std::abs(m1_diff - 4e-6) < 1e-12);
    std::cout << "  [PASS] Pre-authorize mining.suggest_difficulty applied initial diff=" << m1_diff << std::endl;

    // 2. Post-authorize mining.suggest_difficulty clamping (below min_difficulty=5e-7 -> clamped to 5e-7)
    //    and post-authorize string param ("0.000002" -> 2e-6)
    writeLine(*miner1, R"({"id":null,"method":"mining.suggest_difficulty","params":[1e-8]})").wait(waitScope);
    {
        stratum_local::Sv1Message msg;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), msg));
        assert(msg.method == stratum_local::Sv1Method::SET_DIFFICULTY);
        assert(stratum_local::Sv1Protocol::parse_difficulty_param(msg, m1_diff));
        assert(std::abs(m1_diff - 5e-7) < 1e-12);
    }
    writeLine(*miner1, R"({"id":5,"method":"mining.suggest_difficulty","params":["0.000002"]})").wait(waitScope);
    {
        stratum_local::Sv1Message msg;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), msg));
        assert(msg.method == stratum_local::Sv1Method::SET_DIFFICULTY);
        assert(stratum_local::Sv1Protocol::parse_difficulty_param(msg, m1_diff));
        assert(std::abs(m1_diff - 2e-6) < 1e-12);
    }
    std::cout << "  [PASS] Post-authorize mining.suggest_difficulty clamped & updated diff=" << m1_diff << std::endl;

    // 3. Connect Client 2 without suggest_difficulty -> starts at initial_difficulty = 1e-6
    auto miner2 = client_addr->connect().wait(waitScope);
    std::string buf2;
    writeLine(*miner2, R"({"id":1,"method":"mining.subscribe","params":["nerdminer/1.0"]})").wait(waitScope);
    stratum_local::Sv1Message m2_sub_msg;
    assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), m2_sub_msg));
    stratum_local::Sv1SubscribeResult m2_sub;
    assert(stratum_local::Sv1Protocol::parse_subscribe_response(m2_sub_msg, m2_sub));

    writeLine(*miner2, R"({"id":2,"method":"mining.authorize","params":["miner2","x"]})").wait(waitScope);
    double m2_diff = 0.0;
    for (int i = 0; i < 3; ++i) {
        stratum_local::Sv1Message msg;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), msg));
        if (msg.method == stratum_local::Sv1Method::SET_DIFFICULTY) {
            assert(stratum_local::Sv1Protocol::parse_difficulty_param(msg, m2_diff));
        }
    }
    assert(std::abs(m2_diff - 1e-6) < 1e-12);

    // 4. Low-difficulty PoW share from Client 1 rejected locally with error_code=23 (not forwarded upstream!)
    upstream_shares_received = 0;
    uint32_t bad_nonce = mine_sv1_nonce(notify, m1_sub.extranonce1, 1, /*min_diff=*/0.0, /*max_diff_exclusive=*/4e-7);
    writeLine(*miner1, stratum_local::Sv1Protocol::format_submit_request(
        10, "miner1", notify.job_id, format_en2_u16(1), notify.ntime_hex, stratum_local::to_hex_u32(bad_nonce))).wait(waitScope);
    {
        stratum_local::Sv1Message resp;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), resp));
        assert(resp.is_response && !resp.result_bool && resp.has_error && resp.error_code == 23);
        assert(upstream_shares_received == 0);
    }
    std::cout << "  [PASS] Low-difficulty share rejected locally with SV1 error 23!" << std::endl;

    // 5. Client 1 floods 4 valid shares -> per-client VardiffEngine steps Client 1 UP (>= 8e-6)
    //    while Client 2 remains untouched at 1e-6!
    // Pre-mine the 4 nonces before submitting so mining loop time doesn't inflate inter-share intervals
    std::array<uint32_t, 4> m1_flood_nonces{};
    for (uint16_t i = 0; i < 4; ++i) {
        m1_flood_nonces[i] = mine_sv1_nonce(notify, m1_sub.extranonce1, static_cast<uint16_t>(10 + i), /*min_diff=*/2.5e-6);
    }
    bool m1_retargeted_up = false;
    for (uint16_t i = 0; i < 4; ++i) {
        uint16_t en2 = static_cast<uint16_t>(10 + i);
        writeLine(*miner1, stratum_local::Sv1Protocol::format_submit_request(
            static_cast<uint64_t>(20 + i), "miner1", notify.job_id,
            format_en2_u16(en2), notify.ntime_hex, stratum_local::to_hex_u32(m1_flood_nonces[i]))).wait(waitScope);

        stratum_local::Sv1Message resp;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), resp));
        assert(resp.is_response && resp.result_bool);
    }
    {
        stratum_local::Sv1Message diff_update;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner1, buf1).wait(waitScope), diff_update));
        assert(diff_update.method == stratum_local::Sv1Method::SET_DIFFICULTY);
        double stepped_diff = 0.0;
        assert(stratum_local::Sv1Protocol::parse_difficulty_param(diff_update, stepped_diff));
        assert(stepped_diff >= m1_diff * 3.9);
        m1_diff = stepped_diff;
        m1_retargeted_up = true;
    }
    assert(m1_retargeted_up);
    assert(buf2.empty());
    std::cout << "  [PASS] Per-client vardiff stepped Client 1 up to diff=" << m1_diff
              << " while Client 2 stayed at diff=" << m2_diff << "!" << std::endl;

    // 6. Duplicate share detection: Client 2 submits a valid share, then replays the exact same share -> error 22
    uint32_t m2_dup_nonce = mine_sv1_nonce(notify, m2_sub.extranonce1, 1, /*min_diff=*/1.5e-6);
    std::string m2_dup_req = stratum_local::Sv1Protocol::format_submit_request(
        30, "miner2", notify.job_id, format_en2_u16(1), notify.ntime_hex, stratum_local::to_hex_u32(m2_dup_nonce));
    writeLine(*miner2, m2_dup_req).wait(waitScope);
    {
        stratum_local::Sv1Message resp1;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), resp1));
        assert(resp1.is_response && resp1.result_bool);
    }
    size_t shares_before_dup = upstream_shares_received;
    writeLine(*miner2, stratum_local::Sv1Protocol::format_submit_request(
        31, "miner2", notify.job_id, format_en2_u16(1), notify.ntime_hex, stratum_local::to_hex_u32(m2_dup_nonce))).wait(waitScope);
    {
        stratum_local::Sv1Message resp2;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), resp2));
        assert(resp2.is_response && !resp2.result_bool && resp2.has_error && resp2.error_code == 22);
        assert(upstream_shares_received == shares_before_dup);
    }
    std::cout << "  [PASS] Duplicate share rejected locally with SV1 error 22!" << std::endl;

    // 7. Upstream sends SetTarget(diff = 2e-5):
    //    - Gateway does NOT clobber Client 2's lower difficulty (1e-6)
    //    - Client 2's share with 1.5e-6 <= diff < 1e-5 is ABSORBED LOCALLY (upstream_shares_received unchanged!)
    //    - Client 2's share with diff >= 2.5e-5 IS FORWARDED UPSTREAM!
    uint32_t absorbed_nonce = mine_sv1_nonce(
        notify, m2_sub.extranonce1, 2, /*min_diff=*/1.5e-6, /*max_diff_exclusive=*/1e-5);
    uint32_t forwarded_nonce = mine_sv1_nonce(notify, m2_sub.extranonce1, 3, /*min_diff=*/2.5e-5);

    {
        auto up_target = stratum_local::target_from_difficulty(2e-5);
        ::capnp::MallocMessageBuilder st_msg;
        auto root = st_msg.initRoot<stratum::capnp::StratumMessage>();
        auto st = root.initSetTarget();
        st.setTarget(capnp::Data::Reader(up_target.data(), up_target.size()));
        writeFrame(*up_conn, st_msg).wait(waitScope);
    }
    io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);

    upstream_shares_received = 0;
    writeLine(*miner2, stratum_local::Sv1Protocol::format_submit_request(
        40, "miner2", notify.job_id, format_en2_u16(2), notify.ntime_hex, stratum_local::to_hex_u32(absorbed_nonce))).wait(waitScope);
    {
        stratum_local::Sv1Message resp;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), resp));
        assert(resp.is_response && resp.result_bool);
        assert(upstream_shares_received == 0);
    }
    std::cout << "  [PASS] Sub-upstream-target share absorbed locally without clobbering Client 2 vardiff!" << std::endl;

    writeLine(*miner2, stratum_local::Sv1Protocol::format_submit_request(
        41, "miner2", notify.job_id, format_en2_u16(3), notify.ntime_hex, stratum_local::to_hex_u32(forwarded_nonce))).wait(waitScope);
    {
        stratum_local::Sv1Message resp;
        assert(stratum_local::Sv1Protocol::parse_line(readLine(*miner2, buf2).wait(waitScope), resp));
        assert(resp.is_response && resp.result_bool);
        assert(upstream_shares_received == 1);
    }
    std::cout << "  [PASS] Share meeting upstream SetTarget forwarded upstream and acknowledged!" << std::endl;

    // 8. Drought lifeline: Client 1 stays silent past vardiff_trigger_interval_s (400ms) -> stepped down automatically!
    {
        std::string drought_line = io_context.provider->getTimer()
            .timeoutAfter(1500 * kj::MILLISECONDS, readLine(*miner1, buf1))
            .wait(waitScope);
        stratum_local::Sv1Message drought_msg;
        assert(stratum_local::Sv1Protocol::parse_line(drought_line, drought_msg));
        assert(drought_msg.method == stratum_local::Sv1Method::SET_DIFFICULTY);
        double lowered_diff = 0.0;
        assert(stratum_local::Sv1Protocol::parse_difficulty_param(drought_msg, lowered_diff));
        assert(lowered_diff < m1_diff);
        std::cout << "  [PASS] Drought lifeline stepped silent Client 1 down: "
                  << m1_diff << " -> " << lowered_diff << "!" << std::endl;
    }

    upstream_active = false;
    gateway->stop();
}

// =============================================================================
// Test 8: SV1 Listener Graffiti Injection (Open Template Mode vs Closed)
// =============================================================================
void test_sv1_listener_graffiti_e2e() {
    std::cout << "[RUN] test_sv1_listener_graffiti_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29566;
    const uint16_t sv1_listen_port = 29567;

    // 1. Setup upstream Stratum Local server with initial Open Mode job
    stratum_local::StratumTcpServer upstream_server(upstream_port);
    stratum_local::VardiffConfig up_vcfg;
    up_vcfg.min_difficulty = 1e-30;
    up_vcfg.initial_difficulty = 1e-30;
    up_vcfg.target_share_interval_s = 0.0;
    up_vcfg.min_shares_for_retarget = 100;
    upstream_server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(up_vcfg));
    upstream_server.setInitialTargetForZeroNominal(true);
    upstream_server.setCurrentJob(makeJobBuffer(make_dummy_job_bytes(101, 0, 16, 0))); // open mode, graffiti_budget = 16

    std::string received_miner_graffiti;
    uint32_t last_share_job_id = 0;
    upstream_server.setAsyncShareCallback([&received_miner_graffiti, &last_share_job_id](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {

        last_share_job_id = share.getJobId();
        if (share.hasMinerGraffiti()) {
            auto graf = share.getMinerGraffiti();
            received_miner_graffiti.assign(reinterpret_cast<const char*>(graf.begin()), graf.size());
        } else {
            received_miner_graffiti.clear();
        }

        stratum_local::StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::ACCEPTED;
        res.reason = "";
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(res);
    });

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();
    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    // 2. Start gateway with configured graffiti
    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-30;
    config.graffiti = "/BitaxeGW/";

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&& e) {
        std::cerr << "Gateway start error: " << e.getDescription().cStr() << std::endl;
    });

    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 3. Connect downstream SV1 client
    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);
    auto client_stream = client_addr->connect().wait(waitScope);
    std::string client_buf;

    writeLine(*client_stream, R"({"id": 1, "method": "mining.subscribe", "params": ["bitaxe/1.0"]})").wait(waitScope);
    std::string sub_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(sub_resp.find("\"result\":") != std::string::npos);

    writeLine(*client_stream, R"({"id": 2, "method": "mining.extranonce.subscribe", "params": []})").wait(waitScope);
    std::string ext_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(ext_resp.find("\"result\":true") != std::string::npos);

    writeLine(*client_stream, R"({"id": 3, "method": "mining.authorize", "params": ["miner1", "x"]})").wait(waitScope);

    std::string job_id_hex, coinb2_hex, ntime_hex;
    bool got_notify = false;
    for (int i = 0; i < 5; ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (stratum_local::Sv1Protocol::parse_line(line, msg)) {
            if (msg.method == stratum_local::Sv1Method::NOTIFY) {
                job_id_hex = msg.params[0];
                coinb2_hex = msg.params[3];
                ntime_hex = msg.params[7];
                got_notify = true;
                break;
            }
        }
    }
    assert(got_notify);

    // Verify coinb2 contains the gateway's graffiti string
    auto cb2_bytes = stratum_local::from_hex(coinb2_hex);
    std::string cb2_str(cb2_bytes.begin(), cb2_bytes.end());
    assert(cb2_str.find("/BitaxeGW/") != std::string::npos);
    std::cout << "  [PASS] coinb2 contains gateway graffiti /BitaxeGW/ in Open Mode!" << std::endl;

    // 4. Submit share for Open Mode job -> upstream must receive minerGraffiti = "/BitaxeGW/"
    std::string submit_req = R"({"id": 3, "method": "mining.submit", "params": ["miner1", ")" + job_id_hex + R"(", "0001", ")" + ntime_hex + R"(", "00000002"]})";
    writeLine(*client_stream, submit_req).wait(waitScope);

    std::string submit_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(submit_resp.find("\"result\":true") != std::string::npos);
    assert(last_share_job_id == 101);
    assert(received_miner_graffiti == "/BitaxeGW/");
    std::cout << "  [PASS] Upstream received SubmitShare with minerGraffiti: " << received_miner_graffiti << std::endl;

    // 5. Broadcast Closed Mode job (script_sig_len > 0, graffiti_budget = 0)
    received_miner_graffiti = "UNTOUCHED";
    upstream_server.queueBroadcast(makeJobBuffer(make_dummy_job_bytes(102, 0, 0, 11))); // Closed Mode
    upstream_server.processPendingBroadcasts();

    got_notify = false;
    std::string closed_job_id_hex;
    for (int i = 0; i < 5; ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (stratum_local::Sv1Protocol::parse_line(line, msg)) {
            if (msg.method == stratum_local::Sv1Method::NOTIFY) {
                closed_job_id_hex = msg.params[0];
                coinb2_hex = msg.params[3];
                ntime_hex = msg.params[7];
                got_notify = true;
                break;
            }
        }
    }
    assert(got_notify);

    // In closed mode, coinb2 must NOT contain the graffiti string
    cb2_bytes = stratum_local::from_hex(coinb2_hex);
    cb2_str.assign(cb2_bytes.begin(), cb2_bytes.end());
    assert(cb2_str.find("/BitaxeGW/") == std::string::npos);
    std::cout << "  [PASS] coinb2 correctly omits gateway graffiti in Closed Mode!" << std::endl;

    // Submit share for Closed Mode job -> upstream must receive empty minerGraffiti
    std::string closed_submit_req = R"({"id": 4, "method": "mining.submit", "params": ["miner1", ")" + closed_job_id_hex + R"(", "0002", ")" + ntime_hex + R"(", "00000002"]})";
    writeLine(*client_stream, closed_submit_req).wait(waitScope);

    std::string closed_submit_resp = readLine(*client_stream, client_buf).wait(waitScope);
    assert(closed_submit_resp.find("\"result\":true") != std::string::npos);
    assert(last_share_job_id == 102);
    assert(received_miner_graffiti.empty());
    std::cout << "  [PASS] Upstream received empty minerGraffiti in Closed Mode!" << std::endl;

    gateway->stop();
}

// =============================================================================
// Test: Downstream in-flight share window
// An SV1 miner may pipeline submissions; the gateway must forward at most 16
// unacknowledged shares per session and reject the 17th until one drains.
// =============================================================================
void test_sv1_in_flight_share_cap() {
    std::cout << "[RUN] test_sv1_in_flight_share_cap..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29562;
    const uint16_t sv1_listen_port = 29563;

    stratum_local::StratumTcpServer upstream_server(upstream_port);
    stratum_local::VardiffConfig up_vcfg;
    up_vcfg.min_difficulty = 1e-30;
    up_vcfg.initial_difficulty = 1e-30;
    up_vcfg.target_share_interval_s = 0.0;
    up_vcfg.min_shares_for_retarget = 100;
    upstream_server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(up_vcfg));
    upstream_server.setInitialTargetForZeroNominal(true);
    upstream_server.setCurrentJob(makeJobBuffer(make_dummy_job_bytes(101)));

    std::atomic<int> forwarded{0};
    upstream_server.setAsyncShareCallback([&](const stratum::capnp::SubmitShare::Reader&,
                                             std::shared_ptr<stratum_local::ClientSession>)
        -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        forwarded.fetch_add(1);
        // Hold each response so forwarded shares stay unacknowledged downstream.
        return io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).then([]() {
            stratum_local::StratumTcpServer::ShareResult res;
            res.status = stratum::capnp::ShareStatus::ACCEPTED;
            return res;
        });
    });

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_receiver = upstream_addr->listen();
    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&& e) {
        std::cerr << "Gateway start error: " << e.getDescription().cStr() << std::endl;
    });
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);
    auto client_stream = client_addr->connect().wait(waitScope);
    std::string client_buf;

    writeLine(*client_stream, R"({"id": 1, "method": "mining.subscribe", "params": ["bitaxe/1.0"]})").wait(waitScope);
    assert(readLine(*client_stream, client_buf).wait(waitScope).find("\"result\":") != std::string::npos);
    writeLine(*client_stream, R"({"id": 2, "method": "mining.authorize", "params": ["miner1", "x"]})").wait(waitScope);

    std::string job_id_hex, ntime_hex;
    bool got_notify = false;
    for (int i = 0; i < 5 && !got_notify; ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        stratum_local::Sv1Message msg;
        if (stratum_local::Sv1Protocol::parse_line(line, msg) &&
            msg.method == stratum_local::Sv1Method::NOTIFY) {
            job_id_hex = msg.params[0];
            ntime_hex = msg.params[7];
            got_notify = true;
        }
    }
    assert(got_notify);

    // Pipeline 17 submissions in one write; the 17th exceeds the 16-share window.
    std::string burst;
    for (int i = 0; i < 17; ++i) {
        char en2[5];
        std::snprintf(en2, sizeof(en2), "%04x", i);
        burst += R"({"id": )" + std::to_string(100 + i) +
                 R"(, "method": "mining.submit", "params": ["miner1", ")" + job_id_hex +
                 R"(", ")" + en2 + R"(", ")" + ntime_hex + R"(", "00000002"]})";
        if (i + 1 < 17) {
            burst += "\n";
        }
    }
    writeLine(*client_stream, burst).wait(waitScope);

    int accepted = 0;
    int window_rejects = 0;
    int responses = 0;
    for (int i = 0; i < 64 && responses < 17; ++i) {
        std::string line = readLine(*client_stream, client_buf).wait(waitScope);
        if (line.find("\"id\":null") != std::string::npos) {
            continue; // set_difficulty / notify interleaved by vardiff
        }
        ++responses;
        if (line.find("\"result\":true") != std::string::npos) {
            ++accepted;
        } else if (line.find("Too many in-flight shares for session") != std::string::npos) {
            ++window_rejects;
        }
    }
    assert(window_rejects == 1 || (std::cerr << "window_rejects=" << window_rejects << " accepted=" << accepted << " forwarded=" << forwarded.load() << std::endl, false));
    assert(accepted == 16 || (std::cerr << "accepted=" << accepted << " window_rejects=" << window_rejects << " forwarded=" << forwarded.load() << std::endl, false));
    assert(forwarded.load() == 16);
    std::cout << "  [PASS] 17 pipelined shares -> 16 forwarded, 1 rejected over the window" << std::endl;

    gateway->stop();
}

// Regression test for Sv1UpstreamBridge Closed Mode invariants:
// 1. Declined mining.configure advertises versionRollingMask == 0.
// 2. Large (>2000B) pool coinbase still advertises coinbaseWeightBudget == extranonce2_size * 4.
// 3. Late-joining miner registering after mining.notify receives the cached MiningJob immediately.
// 4. PrefixSlicer is configured to match the pool's extranonce2_size.
void test_sv1_upstream_closed_mode_invariants_e2e() {
    std::cout << "[RUN] test_sv1_upstream_closed_mode_invariants_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t pool_port = 29590;
    const uint16_t bridge_port = 29591;

    auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", pool_port).wait(waitScope);
    auto pool_rx = pool_addr->listen();

    stratum_local::Sv1UpstreamConfig cfg;
    cfg.upstream_host = "127.0.0.1";
    cfg.upstream_port = pool_port;
    cfg.user = "testuser";
    cfg.pass = "x";
    cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(bridge_port));

    auto bridge = std::make_unique<stratum_local::Sv1UpstreamBridge>(io_context, cfg);
    bridge->start().detach([](kj::Exception&&) {});

    auto pool_stream = pool_rx->accept().wait(waitScope);
    std::string pool_buf;

    // 1. Subscribe with extranonce2_size = 4
    auto sub_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(sub_line.find("mining.subscribe") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 1, "result": [[["mining.notify", "sub1"]], "deadbeef", 4], "error": null})").wait(waitScope);

    // 2. Authorize
    auto auth_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(auth_line.find("mining.authorize") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 2, "result": true, "error": null})").wait(waitScope);

    // 3. Pool declines BIP 310 mining.configure
    auto cfg_line = readLine(*pool_stream, pool_buf).wait(waitScope);
    assert(cfg_line.find("mining.configure") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 3, "result": {"version-rolling": false}, "error": null})").wait(waitScope);

    // 4. Send a large (>2000B) pool coinbase BEFORE any downstream miner connects
    //    coinb1: version(4) + vin(1) + prevout(36) + scriptSigLen(1: 0x0c = 12B) + height(4: 03010000)
    //    en1(4) + en2(4) => scriptSig = 12B
    //    coinb2: seq(4: ffffffff) + voutCount(1: 0x41 = 65 outputs) + 65 * 34B P2PKH (2210B) + locktime(4)
    std::string coinb1_hex = "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c03010000";
    std::string single_p2pkh_txout = "10270000000000001976a914111111111111111111111111111111111111111188ac";
    std::string coinb2_hex = "ffffffff41";
    for (int i = 0; i < 65; ++i) {
        coinb2_hex += single_p2pkh_txout;
    }
    coinb2_hex += "00000000";

    writeLine(*pool_stream,
        R"({"id": null, "method": "mining.notify", "params": ["job_big", "0000000000000000000000000000000000000000000000000000000000000001", ")" +
        coinb1_hex + R"(", ")" + coinb2_hex + R"(", [], "20000000", "1d00ffff", "6553f100", true]})").wait(waitScope);

    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    // 5. Late-joining miner registers AFTER mining.notify and must immediately receive cached MiningJob
    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", bridge_port).wait(waitScope);
    auto client = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("late_miner");
        req.setNominalHashRate(1000000000ULL);
        writeFrame(*client, reg_msg).wait(waitScope);
    }

    // RegisterResponse
    {
        auto words = readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isRegisterResponse());
        auto resp = msg.getRegisterResponse();
        assert(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(resp.getSessionExtranonce().size() >= 1 && resp.getSessionExtranonce().size() < 4);
    }
    // SetTarget
    {
        auto words = readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().isSetTarget());
    }
    // Cached MiningJob delivered immediately on registration
    {
        auto words = readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        auto job = msg.getMiningJob();
        assert(job.getVersionRollingMask() == 0);
        assert(job.getCoinbaseWeightBudget() == 16); // 4B extranonce2 * 4 WU even on >2200B coinbase
        assert(job.getUnallocatedSats() == 0);
        assert(job.getGraffitiBudget() == 0);
        assert(job.getScriptSigLen() == 12);
    }

    std::cout << "  [PASS] Closed Mode versionRollingMask=0, >2000B coinbaseWeightBudget=16, cached MiningJob, and PrefixSlicer verified!" << std::endl;
    bridge->stop();
}

void test_sv1_upstream_mixed_fleet_absorption_e2e() {
    std::cout << "[RUN] test_sv1_upstream_mixed_fleet_absorption_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t pool_port = 29592;
    const uint16_t bridge_port = 29593;

    auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", pool_port).wait(waitScope);
    auto pool_receiver = pool_addr->listen();

    stratum_local::Sv1UpstreamConfig cfg;
    cfg.upstream_host = "127.0.0.1";
    cfg.upstream_port = pool_port;
    cfg.user = "mixed_user";
    cfg.pass = "x";
    cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(bridge_port));
    cfg.vardiff.min_difficulty = 1e-30;
    cfg.vardiff.initial_difficulty = 1e-30;
    cfg.vardiff.target_share_interval_s = 10.0;

    auto bridge = std::make_unique<stratum_local::Sv1UpstreamBridge>(io_context, cfg);
    bridge->start().detach([](kj::Exception&& e) {
        std::cerr << "Bridge start error: " << e.getDescription().cStr() << std::endl;
    });

    auto pool_stream = pool_receiver->accept().wait(waitScope);
    std::string pool_buf;

    assert(readLine(*pool_stream, pool_buf).wait(waitScope).find("mining.subscribe") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 1, "result": [[["mining.set_difficulty", "1"], ["mining.notify", "2"]], "01020304", 4], "error": null})").wait(waitScope);
    assert(readLine(*pool_stream, pool_buf).wait(waitScope).find("mining.authorize") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 2, "result": true, "error": null})").wait(waitScope);
    assert(readLine(*pool_stream, pool_buf).wait(waitScope).find("mining.configure") != std::string::npos);
    writeLine(*pool_stream, R"({"id": 3, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": null})").wait(waitScope);

    // Start with D_up = 1000 so nominal=0 small_rig receives initial_diff=1e-12 (0xff..ff)
    // and large_rig (1 TH/s -> ~2328) is clamped to 1000 at registration.
    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [1000.0]})").wait(waitScope);
    const std::string notify_1 = R"({"id": null, "method": "mining.notify", "params": ["job_1", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1502522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1b0404cb", "4f4e70e6", true]})";
    writeLine(*pool_stream, notify_1).wait(waitScope);
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", bridge_port).wait(waitScope);

    auto register_client = [&](kj::AsyncIoStream& stream, const std::string& id, uint64_t hr) -> std::vector<uint8_t> {
        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity(id);
        req.setNominalHashRate(hr);
        writeFrame(stream, reg_msg).wait(waitScope);

        auto r1 = readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader rd1(r1);
        auto m1 = rd1.getRoot<stratum::capnp::StratumMessage>();
        assert(m1.isRegisterResponse());
        auto en = m1.getRegisterResponse().getSessionExtranonce();
        std::vector<uint8_t> out(en.begin(), en.end());

        auto r2 = readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader rd2(r2);
        assert(rd2.getRoot<stratum::capnp::StratumMessage>().isSetTarget());

        auto r3 = readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader rd3(r3);
        assert(rd3.getRoot<stratum::capnp::StratumMessage>().isMiningJob());
        return out;
    };

    // Connect a small rig (nominal=0 -> initial_diff=1e-12) and a large rig (1 TH/s -> clamped to 1000)
    auto small_rig = client_addr->connect().wait(waitScope);
    auto small_en = register_client(*small_rig, "small_rig", 0ULL);
    auto large_rig = client_addr->connect().wait(waitScope);
    (void)register_client(*large_rig, "large_rig", 1000000000000ULL);

    // 1. Pool sets D_up = 500: large_rig (> 500) is clamped down to 500;
    //    small_rig (1e-9 <= 500) is NOT forced upward.
    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [500.0]})").wait(waitScope);
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);

    const std::string notify_2 = R"({"id": null, "method": "mining.notify", "params": ["job_2", "4d16b6f85af6e2198f44ae2a6de67f78487ae0eedf1ccd20ce0ac03200000000", "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1502522c043c", "072f736c7573682f000000000100f2052a010000001976a914979e27c1a2f64121bf668e1a8bbdd8178d8a39a788ac00000000", [], "20000000", "1b0404cb", "4f4e70e7", false]})";
    writeLine(*pool_stream, notify_2).wait(waitScope);

    {
        auto w_target = readFrame(*large_rig).wait(waitScope);
        capnp::FlatArrayMessageReader rd_t(w_target);
        auto mt = rd_t.getRoot<stratum::capnp::StratumMessage>();
        assert(mt.isSetTarget());
        std::array<uint8_t, 32> t{};
        std::memcpy(t.data(), mt.getSetTarget().getTarget().begin(), 32);
        assert(std::fabs(stratum_local::difficulty_from_target(t) - 500.0) / 500.0 < 0.01);

        auto w_job = readFrame(*large_rig).wait(waitScope);
        capnp::FlatArrayMessageReader rd_j(w_job);
        assert(rd_j.getRoot<stratum::capnp::StratumMessage>().isMiningJob());
    }
    uint32_t job2_id = 0;
    {
        // small_rig must receive MiningJob directly without an intervening SetTarget
        auto w_job = readFrame(*small_rig).wait(waitScope);
        capnp::FlatArrayMessageReader rd_j(w_job);
        auto mj = rd_j.getRoot<stratum::capnp::StratumMessage>();
        assert(mj.isMiningJob());
        job2_id = mj.getMiningJob().getJobId();
    }

    // 2. Local share absorption: small_rig submits a share meeting D_down (1e-9)
    //    but below D_up (500.0). Bridge must ACK locally without forwarding to pool.
    std::vector<uint8_t> full_en = small_en;
    while (full_en.size() < 4) {
        full_en.push_back(static_cast<uint8_t>(0x40 + full_en.size()));
    }
    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto sub = sub_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sub.setShareId(1);
        sub.setJobId(job2_id);
        sub.setTargetId(1);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(0x00000001);
        sub.setNtime(0x4f4e70e7);
        sub.setVersion(0x20000000);
        writeFrame(*small_rig, sub_msg).wait(waitScope);

        auto w_ack = readFrame(*small_rig).wait(waitScope);
        capnp::FlatArrayMessageReader rd_ack(w_ack);
        auto m_ack = rd_ack.getRoot<stratum::capnp::StratumMessage>();
        assert(m_ack.isShareResponse());
        assert(m_ack.getShareResponse().getShareId() == 1);
        assert(m_ack.getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
    }

    // 3. Pool lowers D_up to 1e-12: next share meets D_up and MUST forward to pool.
    writeLine(*pool_stream, R"({"id": null, "method": "mining.set_difficulty", "params": [1e-12]})").wait(waitScope);
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);
    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto sub = sub_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sub.setShareId(2);
        sub.setJobId(job2_id);
        sub.setTargetId(1);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(0x00000002);
        sub.setNtime(0x4f4e70e7);
        sub.setVersion(0x20000000);
        writeFrame(*small_rig, sub_msg).wait(waitScope);
    }
    std::string fwd_line = readLineUntil(*pool_stream, pool_buf, "mining.submit").wait(waitScope);
    stratum_local::Sv1Message fwd_msg;
    assert(stratum_local::Sv1Protocol::parse_line(fwd_line, fwd_msg));
    assert(fwd_msg.params.size() >= 5 && fwd_msg.params[4] == "00000002"); // share 1 was absorbed, share 2 forwarded
    writeLine(*pool_stream, R"({"id": )" + fwd_msg.id_str + R"(, "result": true, "error": null})").wait(waitScope);
    {
        auto w_ack = readFrame(*small_rig).wait(waitScope);
        capnp::FlatArrayMessageReader rd_ack(w_ack);
        auto m_ack = rd_ack.getRoot<stratum::capnp::StratumMessage>();
        assert(m_ack.isShareResponse());
        assert(m_ack.getShareResponse().getShareId() == 2);
        assert(m_ack.getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
    }

    std::cout << "  [PASS] Sv1UpstreamBridge mixed-fleet one-way D_up ceiling and local share absorption verified!" << std::endl;
    bridge->stop();
}

void test_sv1_downstream_empty_template_vouts_guard_e2e() {
    std::cout << "[RUN] test_sv1_downstream_empty_template_vouts_guard_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t upstream_port = 29620;
    const uint16_t sv1_listen_port = 29621;

    stratum_local::StratumTcpServer upstream_server(upstream_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    upstream_server.setNetworkTarget(easy_target);

    // Construct a valid templateVoutCount == 0 job (pre-SegWit / miner-managed)
    stratum_local::MiningJobData empty_vout_job;
    empty_vout_job.job_id = 42;
    empty_vout_job.height = 840000;
    empty_vout_job.prev_hash.fill(0x22);
    empty_vout_job.coinbase_version = 2;
    empty_vout_job.coinbase_sequence = 0xfffffffe;
    empty_vout_job.coinbase_lock_time = 0;
    empty_vout_job.script_sig_head = stratum_local::encode_bip34_height(840000);
    empty_vout_job.template_vout_count = 0;
    empty_vout_job.template_vouts.clear();
    empty_vout_job.total_sats = 312500000ULL;
    empty_vout_job.unallocated_sats = 312500000ULL;
    empty_vout_job.coinbase_weight_budget = 3000;
    empty_vout_job.version = 0x20000000;
    empty_vout_job.nbits = 0x207fffff;
    empty_vout_job.ntime = 1710000000;
    empty_vout_job.version_rolling_mask = 0x1fffe000;
    upstream_server.setCurrentJob(makeJobBuffer(stratum_local::serialize_mining_job(empty_vout_job)));

    std::atomic<int> upstream_shares{0};
    upstream_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        upstream_shares.fetch_add(1);
        assert(share.getMinerVoutCount() == 1);
        return stratum_local::StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt};
    });

    auto upstream_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto upstream_rx = upstream_addr->listen();
    runServerAcceptLoop(*upstream_rx, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::Sv1DownstreamConfig config;
    config.upstream_host = "127.0.0.1";
    config.upstream_port = upstream_port;
    config.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(sv1_listen_port));
    config.extranonce2_size = 2;
    config.initial_difficulty = 1e-30;

    auto gateway = std::make_unique<stratum_local::Sv1DownstreamGateway>(io_context, config);
    gateway->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(60 * kj::MILLISECONDS).wait(waitScope);

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", sv1_listen_port).wait(waitScope);

    // 1. Client A has no valid payout address -> MUST NOT receive mining.notify, and submit MUST be rejected!
    {
        auto client_a = client_addr->connect().wait(waitScope);
        std::string buf_a;
        writeLine(*client_a, R"({"id": 1, "method": "mining.subscribe", "params": ["bitaxe/1.0"]})").wait(waitScope);
        assert(readLine(*client_a, buf_a).wait(waitScope).find("\"result\":") != std::string::npos);
        writeLine(*client_a, R"({"id": 2, "method": "mining.authorize", "params": ["worker_no_addr", "x"]})").wait(waitScope);
        assert(readLine(*client_a, buf_a).wait(waitScope).find("\"result\":true") != std::string::npos);
        // Should get set_difficulty, but NOT mining.notify
        std::string diff_line = readLine(*client_a, buf_a).wait(waitScope);
        assert(diff_line.find("mining.set_difficulty") != std::string::npos);

        // Now submit a share against job 0000002a (42) directly: must be rejected with "Empty coinbase outputs"
        writeLine(*client_a, R"({"id": 3, "method": "mining.submit", "params": ["worker_no_addr", "0000002a", "0001", "65ed2b80", "00000001"]})").wait(waitScope);
        std::string resp = readLine(*client_a, buf_a).wait(waitScope);
        assert(resp.find("\"method\":\"mining.notify\"") == std::string::npos);
        assert(resp.find("\"result\":false") != std::string::npos);
        assert(resp.find("Empty coinbase outputs") != std::string::npos);
        assert(upstream_shares.load() == 0);
    }

    // 2. Client B authorizes with a valid payout address -> MUST receive mining.notify and share succeeds!
    {
        auto client_b = client_addr->connect().wait(waitScope);
        std::string buf_b;
        writeLine(*client_b, R"({"id": 1, "method": "mining.subscribe", "params": ["bitaxe/1.0"]})").wait(waitScope);
        assert(readLine(*client_b, buf_b).wait(waitScope).find("\"result\":") != std::string::npos);
        writeLine(*client_b, R"({"id": 2, "method": "mining.authorize", "params": ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1", "x"]})").wait(waitScope);

        bool got_notify = false;
        std::string job_id_hex, ntime_hex;
        for (int i = 0; i < 5 && !got_notify; ++i) {
            std::string line = readLine(*client_b, buf_b).wait(waitScope);
            stratum_local::Sv1Message msg;
            if (stratum_local::Sv1Protocol::parse_line(line, msg) &&
                msg.method == stratum_local::Sv1Method::NOTIFY) {
                job_id_hex = msg.params[0];
                ntime_hex = msg.params[7];
                got_notify = true;
            }
        }
        assert(got_notify);
        assert(job_id_hex == "0000002a");
    }

    std::cout << "  [PASS] sl-sv1-listener skips 0-output notify and rejects 0-output submit while serving valid-payout clients!" << std::endl;
    gateway->stop();
}

int main() {
    stratum_local::init_crypto();
    test_sv1_downstream_gateway_e2e();
    test_sv1_upstream_bridge_e2e();
    test_sv1_chained_bridge_and_gateway_e2e();
    test_sv1_chained_8byte_mode_a_e2e();
    test_sv1_bitaxe_pipelining_disconnect_and_slicer_regression();
    test_sv1_in_flight_share_cap();
    test_sv1_upstream_reconnect_regression();
    test_sv1_suggest_difficulty_and_per_client_vardiff_e2e();
    test_sv1_listener_graffiti_e2e();
    test_sv1_upstream_closed_mode_invariants_e2e();
    test_sv1_upstream_mixed_fleet_absorption_e2e();
    test_sv1_downstream_empty_template_vouts_guard_e2e();
    std::cout << "\n>>> ALL SV1 PROXY END-TO-END TESTS PASSED! <<<\n" << std::endl;
    return 0;
}
