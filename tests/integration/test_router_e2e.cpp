#include "test_helpers.h"
#include "stratum-local/common.h"
#include "stratum-local/framing.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/router/stratum_router.h"
#include "stratum-local/tcp_server.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>

#include <cassert>
#include <cmath>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using stratum_local::makeJobBuffer;
using stratum_local::readFrame;
using stratum_local::writeFrame;
using stratum_local::runServerAcceptLoop;

std::unordered_map<uint32_t, stratum_local::MiningJobData> g_seen_jobs;

uint32_t mine_regtest_nonce(
    const stratum_local::MiningJobData& job,
    std::span<const uint8_t> miner_extranonce,
    std::span<const uint8_t> miner_graffiti,
    uint32_t start_nonce) {
    auto target = stratum_local::target_from_nbits(job.nbits);
    auto cb_tx = stratum_local::assemble_legacy_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        miner_extranonce,
        job.template_graffiti,
        miner_graffiti,
        {},
        0,
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time);
    auto cb_txid = stratum_local::sha256d(cb_tx);
    auto merkle_root = stratum_local::fold_merkle_root(cb_txid, job.merkle_path);
    auto header = stratum_local::assemble_block_header(
        job.version, job.prev_hash, merkle_root, job.ntime, job.nbits, start_nonce);
    for (uint32_t n = start_nonce;; ++n) {
        header[76] = static_cast<uint8_t>(n & 0xff);
        header[77] = static_cast<uint8_t>((n >> 8) & 0xff);
        header[78] = static_cast<uint8_t>((n >> 16) & 0xff);
        header[79] = static_cast<uint8_t>((n >> 24) & 0xff);
        if (stratum_local::check_target(stratum_local::sha256d(header), target)) {
            return n;
        }
    }
}

struct InitialJob {
    uint32_t job_id{0};
    uint64_t total_sats{0};
    std::vector<uint8_t> template_graffiti;
    std::vector<uint8_t> session_extranonce;
    uint8_t graffiti_budget{0};
};

std::vector<uint8_t> make_job_bytes(uint32_t job_id, uint64_t total_sats,
                                    uint8_t fill_byte = 0x11, uint32_t height = 840001,
                                    const std::vector<uint8_t>& template_graffiti = {},
                                    uint8_t graffiti_budget = 0,
                                    uint16_t script_sig_len = 0,
                                    uint32_t nbits = 0x207fffff) {
    ::capnp::MallocMessageBuilder msg;
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto job = root.initMiningJob();

    job.setJobId(job_id);
    job.setHeight(height);
    job.setVersion(0x20000000);
    std::array<uint8_t, 32> prevhash{};
    prevhash.fill(fill_byte);
    job.setPrevHash(capnp::Data::Reader(prevhash.data(), 32));
    job.setNbits(nbits);
    job.setNtime(1700000000);
    job.setTotalSats(total_sats);
    job.setCoinbaseVersion(2);
    job.setCoinbaseSequence(0xfffffffe);
    job.setCoinbaseLockTime(height > 0 ? height - 1 : 0);
    job.setTxCount(1);

    auto head = stratum_local::encode_bip34_height(height);
    head.push_back(0x42);
    job.setScriptSigHead(capnp::Data::Reader(head.data(), head.size()));
    if (!template_graffiti.empty()) {
        job.setTemplateGraffiti(capnp::Data::Reader(template_graffiti.data(), template_graffiti.size()));
    }

    std::vector<uint8_t> tvouts = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x19,
        0x76, 0xa9, 0x14,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x88, 0xac
    };
    for (int b = 0; b < 8; ++b) {
        tvouts[static_cast<size_t>(b)] = static_cast<uint8_t>((total_sats >> (8 * b)) & 0xff);
    }
    job.setTemplateVouts(capnp::Data::Reader(tvouts.data(), tvouts.size()));
    job.setTemplateVoutCount(1);
    job.setCoinbaseWeightBudget(4000);
    job.setGraffitiBudget(graffiti_budget);
    if (script_sig_len > 0) {
        job.setScriptSigLen(static_cast<uint8_t>(script_sig_len));
    }

    auto words = capnp::messageToFlatArray(msg);
    auto bytes = words.asBytes();
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

std::shared_ptr<stratum_local::VardiffEngine> make_easy_vardiff() {
    stratum_local::VardiffConfig cfg;
    cfg.initial_difficulty = 1e-30;
    cfg.min_difficulty = 1e-30;
    return std::make_shared<stratum_local::VardiffEngine>(cfg);
}

stratum_local::RouterUpstreamConfig upstream(const std::string& uri, double weight = 1.0) {
    return stratum_local::RouterUpstreamConfig{
        stratum_local::Endpoint::parse(uri), weight
    };
}

InitialJob register_miner(kj::AsyncIoStream& stream, const std::string& identity,
                          uint64_t nominal_hashrate, kj::WaitScope& wait_scope,
                          bool expect_target = true) {
    ::capnp::MallocMessageBuilder reg_builder;
    auto root = reg_builder.initRoot<stratum::capnp::StratumMessage>();
    auto req = root.initRegisterRequest();
    req.setUserIdentity(identity);
    req.setNominalHashRate(nominal_hashrate);
    writeFrame(stream, reg_builder).wait(wait_scope);

    auto reg_words = readFrame(stream).wait(wait_scope);
    capnp::FlatArrayMessageReader reg_reader(reg_words);
    auto reg_msg = reg_reader.getRoot<stratum::capnp::StratumMessage>();
    assert(reg_msg.isRegisterResponse());
    auto session_en = reg_msg.getRegisterResponse().getSessionExtranonce();
    std::vector<uint8_t> session_extranonce(session_en.begin(), session_en.end());

    // The server omits SetTarget when the client reports zero hashrate.
    if (expect_target) {
        auto target_words = readFrame(stream).wait(wait_scope);
        capnp::FlatArrayMessageReader target_reader(target_words);
        assert(target_reader.getRoot<stratum::capnp::StratumMessage>().isSetTarget());
    }

    auto job_words = readFrame(stream).wait(wait_scope);
    capnp::FlatArrayMessageReader job_reader(job_words);
    auto msg = job_reader.getRoot<stratum::capnp::StratumMessage>();
    assert(msg.isMiningJob());
    auto job = msg.getMiningJob();
    stratum_local::MiningJobData jd;
    stratum_local::unpack_mining_job(job, jd);
    g_seen_jobs[jd.job_id] = std::move(jd);
    auto tg = job.getTemplateGraffiti();
    return InitialJob{job.getJobId(), job.getTotalSats(),
                      std::vector<uint8_t>(tg.begin(), tg.end()),
                      std::move(session_extranonce),
                      job.getGraffitiBudget()};
}

// Reads frames until a MiningJob arrives, skipping SetTarget frames the router
// may interleave (upstream vardiff retargets).
std::pair<uint32_t, uint64_t> read_job(kj::AsyncIoStream& stream, kj::WaitScope& wait_scope) {
    for (;;) {
        auto words = readFrame(stream).wait(wait_scope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isSetTarget()) {
            continue;
        }
        assert(msg.isMiningJob());
        auto job = msg.getMiningJob();
        stratum_local::MiningJobData jd;
        stratum_local::unpack_mining_job(job, jd);
        g_seen_jobs[jd.job_id] = std::move(jd);
        return {job.getJobId(), job.getTotalSats()};
    }
}
stratum::capnp::ShareStatus submit_share_status(
    kj::AsyncIoStream& stream, uint32_t share_id, uint32_t job_id,
    kj::WaitScope& wait_scope, const uint8_t* extranonce = nullptr,
    size_t extranonce_size = 0, uint32_t nonce = 1,
    std::span<const uint8_t> graffiti = {},
    uint32_t coinbase_weight_need = 2000,
    std::string* out_reason = nullptr) {
    static constexpr uint8_t kDefaultExtranonce[2] = {0x00, 0x01};
    const uint8_t* en_ptr = (extranonce != nullptr && extranonce_size > 0) ? extranonce : kDefaultExtranonce;
    const size_t en_len = (extranonce != nullptr && extranonce_size > 0) ? extranonce_size : sizeof(kDefaultExtranonce);

    uint32_t solved_nonce = nonce;
    if (auto it = g_seen_jobs.find(job_id); it != g_seen_jobs.end()) {
        solved_nonce = mine_regtest_nonce(
            it->second, std::span<const uint8_t>(en_ptr, en_len), graffiti, nonce);
    }

    ::capnp::MallocMessageBuilder sub_msg;
    auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
    auto sub = root.initSubmitShare();
    sub.setShareId(static_cast<uint8_t>(share_id));
    sub.setJobId(job_id);
    sub.setTargetId(1);
    sub.setCoinbaseWeightNeed(coinbase_weight_need);
    sub.setMinerExtranonce(capnp::Data::Reader(en_ptr, en_len));
    if (!graffiti.empty()) {
        sub.setMinerGraffiti(capnp::Data::Reader(graffiti.data(), graffiti.size()));
    }
    sub.setNonce(solved_nonce);
    sub.setNtime(1700000000);
    sub.setVersion(0x20000000);
    writeFrame(stream, sub_msg).wait(wait_scope);

    for (;;) {
        auto words = readFrame(stream).wait(wait_scope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isSetTarget()) {
            continue;
        }
        assert(msg.isShareResponse());
        if (out_reason != nullptr) {
            *out_reason = msg.getShareResponse().getReason().cStr();
        }
        return msg.getShareResponse().getStatus();
    }
}

void submit_share(kj::AsyncIoStream& stream, uint32_t share_id, uint32_t job_id,
                  kj::WaitScope& wait_scope, const uint8_t* extranonce = nullptr,
                  size_t extranonce_size = 0, uint32_t nonce = 1,
                  std::span<const uint8_t> graffiti = {},
                  uint32_t coinbase_weight_need = 2000) {
    assert(submit_share_status(stream, share_id, job_id, wait_scope, extranonce,
                               extranonce_size, nonce, graffiti, coinbase_weight_need) ==
           stratum::capnp::ShareStatus::ACCEPTED);
}

} // anonymous namespace

void test_router_priority_e2e() {
    std::cout << "[RUN] test_router_priority_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t primary_port = 29770;
    const uint16_t backup_port = 29771;
    const uint16_t downstream_port = 29772;

    stratum_local::StratumTcpServer primary_server(primary_port);
    const std::vector<uint8_t> upstream_graffiti = {
        '/', 's', 'e', 'r', 'v', 'e', 'r', '/'
    };
    primary_server.setCurrentJob(makeJobBuffer(
        make_job_bytes(101, 312500000ULL, 0x11, 840001, upstream_graffiti, 32)));
    primary_server.setVardiffEngine(make_easy_vardiff());
    int primary_share_count = 0;
    std::vector<uint8_t> primary_received_extranonce;
    std::vector<uint8_t> primary_received_graffiti;
    uint32_t primary_received_need = 0;
    primary_server.setAsyncShareCallback([&primary_share_count, &primary_received_extranonce, &primary_received_graffiti, &primary_received_need](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        ++primary_share_count;
        assert(share.getJobId() == 101);
        primary_received_need = share.getCoinbaseWeightNeed();
        if (share.hasMinerExtranonce()) {
            auto extranonce = share.getMinerExtranonce();
            primary_received_extranonce.assign(extranonce.begin(), extranonce.end());
        }
        auto graf = share.getMinerGraffiti();
        assert(graf.size() <= 32);
        primary_received_graffiti.assign(graf.begin(), graf.end());
        stratum_local::StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::ACCEPTED;
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(result);
    });

    auto primary_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", primary_port).wait(wait_scope);
    auto primary_receiver = primary_addr->listen();
    runServerAcceptLoop(*primary_receiver, primary_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer backup_server(backup_port);
    backup_server.setCurrentJob(makeJobBuffer(make_job_bytes(202, 312500000ULL)));
    backup_server.setVardiffEngine(make_easy_vardiff());
    bool backup_share_received = false;
    backup_server.setAsyncShareCallback([&backup_share_received](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        backup_share_received = true;
        assert(share.getJobId() == 202 || share.getJobId() == 203);
        stratum_local::StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::ACCEPTED;
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(result);
    });

    auto backup_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", backup_port).wait(wait_scope);
    auto backup_receiver = backup_addr->listen();
    runServerAcceptLoop(*backup_receiver, backup_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(primary_port)),
        upstream("tcp://127.0.0.1:" + std::to_string(backup_port)),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(downstream_port))};
    config.mode = stratum_local::RouterMode::PRIORITY;
    config.graffiti = "/router/";

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&& e) {
        std::cerr << "Router start error: " << e.getDescription().cStr() << std::endl;
    });

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->isUpstreamConnected(0));
    assert(router->isUpstreamConnected(1));
    assert(router->activeUpstreamIndex() == 0);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", downstream_port).wait(wait_scope);
    auto client = client_addr->connect().wait(wait_scope);
    InitialJob initial = register_miner(*client, "miner_01", 500000000000ULL, wait_scope);
    assert(std::string(initial.template_graffiti.begin(), initial.template_graffiti.end())
           == "/server//router/");
    assert(initial.graffiti_budget == 24); // upstream 32 minus 8-byte "/router/"
    std::cout << "  [PASS] Router graffiti appended and deducted from downstream graffitiBudget" << std::endl;

    // A downstream miner using all 24 advertised bytes stays within upstream's 32-byte cap;
    // 25 bytes is rejected locally by the router before reaching upstream.
    const uint8_t en_112233[4] = {0x00, 0x11, 0x22, 0x33};
    const std::vector<uint8_t> max_miner_graf(24, 'm');
    submit_share(*client, 9, initial.job_id, wait_scope,
                 en_112233, sizeof(en_112233), 0x01, max_miner_graf, 2400);
    assert(primary_share_count == 1);
    assert(primary_received_graffiti.size() == 32);
    assert(std::string(primary_received_graffiti.begin(), primary_received_graffiti.begin() + 8) == "/router/");

    const std::vector<uint8_t> over_miner_graf(25, 'm');
    assert(submit_share_status(*client, 8, initial.job_id, wait_scope,
                               en_112233, sizeof(en_112233), 0x06,
                               over_miner_graf, 2400) == stratum::capnp::ShareStatus::REJECTED);
    assert(primary_share_count == 1);

    primary_share_count = 0;

    submit_share(*client, 10, initial.job_id, wait_scope,
                 en_112233, sizeof(en_112233), 0x02, {}, 2400);
    assert(primary_share_count == 1);
    assert(primary_received_need == 2400);
    assert(primary_received_extranonce.size() == 5);
    assert(primary_received_extranonce[0] == 0x00);
    assert(primary_received_extranonce[1] == 0x00);
    assert(primary_received_extranonce[2] == 0x11);
    assert(primary_received_extranonce[3] == 0x22);
    assert(primary_received_extranonce[4] == 0x33);
    std::cout << "  [PASS] Primary upstream verified share with associative extranonce chaining" << std::endl;

    // Duplicate shares (same header hash on the same tip) are rejected locally
    // by the router's per-tip duplicate filter without forwarding upstream.
    assert(submit_share_status(*client, 13, initial.job_id, wait_scope,
                               en_112233, sizeof(en_112233), 0x02) == stratum::capnp::ShareStatus::REJECTED);
    assert(primary_share_count == 1);
    // Distinct shares are forwarded and restate the largest need seen on this job.
    submit_share(*client, 14, initial.job_id, wait_scope,
                 en_112233, sizeof(en_112233), 0x100);
    assert(primary_share_count == 2);
    assert(primary_received_need == 2400);
    std::cout << "  [PASS] Duplicate shares rejected locally; distinct shares forwarded with need" << std::endl;

    primary_receiver = nullptr;
    primary_server.disconnectAllSessions();
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto [virtual_job_2, total_sats_2] = read_job(*client, wait_scope);
    assert(virtual_job_2 != initial.job_id);
    assert(total_sats_2 == 312500000ULL);
    std::cout << "  [PASS] Miner received failover job without reconnecting" << std::endl;

    const uint8_t en_556677[4] = {0x00, 0x55, 0x66, 0x77};
    submit_share(*client, 11, virtual_job_2, wait_scope,
                 en_556677, sizeof(en_556677), 0x04);
    assert(backup_share_received);

    backup_share_received = false;
    backup_server.queueBroadcast(makeJobBuffer(make_job_bytes(203, 312500000ULL, 0x22)));
    backup_server.processPendingBroadcasts();
    auto [virtual_job_3, total_sats_3] = read_job(*client, wait_scope);
    assert(virtual_job_3 != virtual_job_2);
    assert(total_sats_3 == 312500000ULL);
    const uint8_t en_998877[4] = {0x00, 0x99, 0x88, 0x77};
    submit_share(*client, 12, virtual_job_3, wait_scope,
                 en_998877, sizeof(en_998877), 0x05);
    assert(backup_share_received);
    std::cout << "  [PASS] Priority failover test completed successfully" << std::endl;

    router->stop();
}

void test_router_highest_reward_policy() {
    std::cout << "[RUN] test_router_highest_reward_policy..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t u1_port = 29773;
    const uint16_t u2_port = 29774;
    const uint16_t downstream_port = 29775;

    stratum_local::StratumTcpServer u1_server(u1_port);
    u1_server.setCurrentJob(makeJobBuffer(make_job_bytes(10, 314000000ULL, 0xaa)));
    u1_server.setVardiffEngine(make_easy_vardiff());
    auto u1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", u1_port).wait(wait_scope);
    auto u1_receiver = u1_addr->listen();

    stratum_local::StratumTcpServer u2_server(u2_port);
    u2_server.setCurrentJob(makeJobBuffer(make_job_bytes(20, 325000000ULL, 0xaa)));
    u2_server.setVardiffEngine(make_easy_vardiff());
    bool u2_share_received = false;
    u2_server.setAsyncShareCallback([&u2_share_received](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        u2_share_received = true;
        assert(share.getJobId() == 20);
        stratum_local::StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::ACCEPTED;
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(result);
    });
    auto u2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", u2_port).wait(wait_scope);
    auto u2_receiver = u2_addr->listen();

    runServerAcceptLoop(*u1_receiver, u1_server).detach([](kj::Exception&&) {});
    runServerAcceptLoop(*u2_receiver, u2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(u1_port)),
        upstream("tcp://127.0.0.1:" + std::to_string(u2_port)),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(downstream_port))};
    config.mode = stratum_local::RouterMode::HIGHEST_REWARD;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 1);
    std::cout << "  [PASS] Router selected the higher fee yield upstream" << std::endl;

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", downstream_port).wait(wait_scope);
    auto client = client_addr->connect().wait(wait_scope);
    InitialJob initial = register_miner(*client, "miner_reward", 500000000000ULL, wait_scope);
    assert(initial.total_sats == 325000000ULL);

    submit_share(*client, 1, initial.job_id, wait_scope);
    assert(u2_share_received);

    u1_server.queueBroadcast(makeJobBuffer(make_job_bytes(11, 312500000ULL, 0xbb, 840002)));
    u1_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 0);
    read_job(*client, wait_scope);

    u2_server.queueBroadcast(makeJobBuffer(make_job_bytes(21, 350000000ULL, 0xaa, 840001)));
    u2_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 0);

    u2_server.queueBroadcast(makeJobBuffer(make_job_bytes(22, 360000000ULL, 0xcc, 840002)));
    u2_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 0);

    u2_server.queueBroadcast(makeJobBuffer(make_job_bytes(23, 360000000ULL, 0xbb, 840002)));
    u2_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 1);
    auto [job_id, total_sats] = read_job(*client, wait_scope);
    (void)job_id;
    assert(total_sats == 360000000ULL);
    std::cout << "  [PASS] Highest reward policy test completed successfully" << std::endl;

    router->stop();
}

void test_router_network_magic_mismatch_rejection() {
    std::cout << "[RUN] test_router_network_magic_mismatch_rejection..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t primary_port = 29790;
    const uint16_t backup_port = 29791;
    const uint16_t downstream_port = 29792;

    stratum_local::StratumTcpServer primary_server(primary_port);
    primary_server.setNetworkMagic(0xD9B4BEF9);
    primary_server.setCurrentJob(makeJobBuffer(make_job_bytes(101, 312500000ULL)));
    auto primary_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", primary_port).wait(wait_scope);
    auto primary_receiver = primary_addr->listen();
    runServerAcceptLoop(*primary_receiver, primary_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer backup_server(backup_port);
    backup_server.setNetworkMagic(0x11223344);
    backup_server.setCurrentJob(makeJobBuffer(make_job_bytes(202, 312500000ULL)));
    auto backup_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", backup_port).wait(wait_scope);
    auto backup_receiver = backup_addr->listen();
    runServerAcceptLoop(*backup_receiver, backup_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(primary_port)),
        upstream("tcp://127.0.0.1:" + std::to_string(backup_port)),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(downstream_port))};
    config.mode = stratum_local::RouterMode::PRIORITY;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(150 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->isUpstreamConnected(0));
    assert(!router->isUpstreamConnected(1));
    std::cout << "  [PASS] Network magic mismatch across upstreams rejected" << std::endl;

    router->stop();
}

void test_router_weighted_rotation_e2e() {
    std::cout << "[RUN] test_router_weighted_rotation_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t p1_port = 29783;
    const uint16_t p2_port = 29784;
    const uint16_t router_port = 29785;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer p2_server(p2_port);
    p2_server.setCurrentJob(makeJobBuffer(make_job_bytes(2, 222000000ULL)));
    auto p2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p2_port).wait(wait_scope);
    auto p2_receiver = p2_addr->listen();
    runServerAcceptLoop(*p2_receiver, p2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port), 3.0),
        upstream("tcp://127.0.0.1:" + std::to_string(p2_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);

    std::vector<kj::Own<kj::AsyncIoStream>> miners;
    std::vector<InitialJob> initial_jobs;
    for (int i = 0; i < 4; ++i) {
        auto miner = client_addr->connect().wait(wait_scope);
        initial_jobs.push_back(register_miner(*miner, "worker_" + std::to_string(i),
                                              100000000000ULL, wait_scope));
        miners.push_back(kj::mv(miner));
    }

    // Every client must receive the same active job at any instant.
    size_t initial_active = router->activeUpstreamIndex();
    uint64_t initial_total = initial_jobs[0].total_sats;
    assert(initial_total == 111000000ULL || initial_total == 222000000ULL);
    for (const auto& job : initial_jobs) {
        assert(job.total_sats == initial_total);
        assert(job.job_id == initial_jobs[0].job_id);
    }
    assert(router->activeWorkersOnUpstream(initial_active) == 4);
    assert(router->activeWorkersOnUpstream(1 - initial_active) == 0);

    // The share interval scales to the smallest upstream's share of the split:
    // 10 s base * min_weight / total_weight, independent of the active one.
    assert(router->vardiffConfig().target_share_interval_s == 2.5);

    // Without delivered work every deficit is zero, so the forced rotations
    // alternate on the lowest-index tie-break.
    int selected_0 = 0;
    int selected_1 = 0;
    for (int tick = 0; tick < 8; ++tick) {
        size_t before = router->activeUpstreamIndex();
        router->rotateWeighted();
        size_t active = router->activeUpstreamIndex();
        assert(active == 0 || active == 1);
        assert(active != before);

        if (active == 0) {
            ++selected_0;
        } else {
            ++selected_1;
        }

        assert(router->activeWorkersOnUpstream(active) == 4);
        assert(router->activeWorkersOnUpstream(1 - active) == 0);
        assert(router->allocatedHashrateOnUpstream(active) == 400000000000ULL);
        assert(router->allocatedHashrateOnUpstream(1 - active) == 0);
        assert(router->vardiffConfig().target_share_interval_s == 2.5);

        if (active != before) {
            uint64_t expected_total = active == 0 ? 111000000ULL : 222000000ULL;
            std::vector<std::pair<uint32_t, uint64_t>> moved_jobs;
            for (auto& miner : miners) {
                moved_jobs.push_back(read_job(*miner, wait_scope));
            }
            for (const auto& [job_id, total_sats] : moved_jobs) {
                assert(total_sats == expected_total);
                assert(job_id == moved_jobs[0].first);
            }
        }
    }

    assert(selected_0 == 4);
    assert(selected_1 == 4);
    std::cout << "  [PASS] Weighted rotation multicast the same job and moved the whole fleet" << std::endl;

    router->stop();
}

void test_router_deficit_rotation_e2e() {
    std::cout << "[RUN] test_router_deficit_rotation_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t p1_port = 29803;
    const uint16_t p2_port = 29804;
    const uint16_t router_port = 29805;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer p2_server(p2_port);
    p2_server.setCurrentJob(makeJobBuffer(make_job_bytes(2, 222000000ULL)));
    auto p2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p2_port).wait(wait_scope);
    auto p2_receiver = p2_addr->listen();
    runServerAcceptLoop(*p2_receiver, p2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port), 3.0),
        upstream("tcp://127.0.0.1:" + std::to_string(p2_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);
    auto miner = client_addr->connect().wait(wait_scope);
    InitialJob initial = register_miner(*miner, "worker", 4294967296ULL, wait_scope);
    assert(initial.total_sats == 111000000ULL);
    assert(router->activeUpstreamIndex() == 0);
    assert(router->upstreamDeficit(0) == 0.0);
    assert(router->upstreamDeficit(1) == 0.0);

    // A fresh job on an upstream with no deficit does not move the fleet.
    p2_server.queueBroadcast(makeJobBuffer(make_job_bytes(3, 222000000ULL)));
    p2_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 0);

    // Work delivered to upstream 0 creates a deficit on upstream 1. Its cached
    // job is still fresh, so the next share moves the fleet.
    router->recordWeightedWork(1.0, 0);
    assert(router->activeUpstreamIndex() == 1);
    auto [switched_id, switched_total] = read_job(*miner, wait_scope);
    assert(switched_total == 222000000ULL);

    // Publishing cleared freshness, so work alone cannot switch straight back.
    router->recordWeightedWork(1.0, 1);
    assert(router->activeUpstreamIndex() == 1);
    assert(router->upstreamDeficit(0) == 0.5);
    assert(router->upstreamDeficit(1) == -0.5);

    // A new job on the owed upstream switches the fleet without a share.
    p1_server.queueBroadcast(makeJobBuffer(make_job_bytes(4, 111000000ULL)));
    p1_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->activeUpstreamIndex() == 0);
    auto [back_id, back_total] = read_job(*miner, wait_scope);
    assert(back_total == 111000000ULL);
    assert(back_id != switched_id);

    std::cout << "  [PASS] Owed upstreams receive the fleet on fresh jobs and shares" << std::endl;

    router->stop();
}

void test_router_weighted_work_ratio_e2e() {
    std::cout << "[RUN] test_router_weighted_work_ratio_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t p1_port = 29813;
    const uint16_t p2_port = 29814;
    const uint16_t router_port = 29815;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer p2_server(p2_port);
    p2_server.setCurrentJob(makeJobBuffer(make_job_bytes(2, 222000000ULL)));
    auto p2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p2_port).wait(wait_scope);
    auto p2_receiver = p2_addr->listen();
    runServerAcceptLoop(*p2_receiver, p2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port), 3.0),
        upstream("tcp://127.0.0.1:" + std::to_string(p2_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    // Replay the live rule without jobs: after each unit of work, switch only
    // when the idle upstream is genuinely owed. A 3:1 split must deliver three
    // times the work to upstream 0.
    auto start = std::chrono::steady_clock::now();
    size_t delivered[2] = {0, 0};
    for (int i = 0; i < 400; ++i) {
        size_t active = router->activeUpstreamIndex();
        ++delivered[active];
        router->recordWeightedWork(1.0, active, start + std::chrono::seconds(i * 10));
        size_t other = 1 - active;
        if (router->upstreamDeficit(other) > router->upstreamDeficit(active)) {
            router->rotateWeighted();
        }
    }

    std::cout << "  delivered " << delivered[0] << "/" << delivered[1] << std::endl;
    assert(delivered[0] > 285 && delivered[0] < 315);
    assert(delivered[0] + delivered[1] == 400);
    std::cout << "  [PASS] Delivered work follows the 3:1 weight ratio" << std::endl;

    router->stop();
}

void test_router_weighted_catch_up_cap_e2e() {
    std::cout << "[RUN] test_router_weighted_catch_up_cap_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t router_port = 29816;

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:29817"),
        upstream("tcp://127.0.0.1:29818"),
        upstream("tcp://127.0.0.1:29819"),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);

    auto t0 = std::chrono::steady_clock::now();
    router->recordWeightedWork(300.0, 1, t0);
    router->recordWeightedWork(300.0, 2, t0);
    // Within a second the cap is far above the owed share, so it does not clip.
    assert(std::fabs(router->upstreamDeficit(0) - 200.0) < 0.01);

    // An hour later the mean rate bounds catch-up to ten minutes of fleet work,
    // so a long outage cannot hand one upstream an hour-long turn.
    router->recordWeightedWork(1.0, 1, t0 + std::chrono::hours(1));
    double owed = router->upstreamDeficit(0);
    double idle = router->upstreamDeficit(1);
    assert(owed > 99.0 && owed < 101.0);
    assert(idle > -101.0 && idle < -99.0);
    std::cout << "  [PASS] Catch-up is capped at ten minutes of mean fleet work" << std::endl;

    router->stop();
}

void test_router_closed_job_scriptsig_length_e2e() {
    std::cout << "[RUN] test_router_closed_job_scriptsig_length_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t upstream_port = 29840;
    const uint16_t router_port = 29841;

    stratum_local::StratumTcpServer upstream_server(upstream_port);
    upstream_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL)));
    upstream_server.setVardiffEngine(make_easy_vardiff());
    int forwarded = 0;
    upstream_server.setAsyncShareCallback([&forwarded](
        const stratum::capnp::SubmitShare::Reader&,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        ++forwarded;
        stratum_local::StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::ACCEPTED;
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(result);
    });
    auto upstream_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", upstream_port).wait(wait_scope);
    auto upstream_receiver = upstream_addr->listen();
    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {upstream("tcp://127.0.0.1:" + std::to_string(upstream_port))};
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);
    auto miner = client_addr->connect().wait(wait_scope);
    InitialJob initial = register_miner(*miner, "worker", 500000000000ULL, wait_scope);

    // A closed job asks for the exact pool scriptSig length, which the router
    // extends with the upstream and session extranonces. Leave room for a
    // 4-byte miner extranonce and nothing else. The client only learns its
    // session extranonce from the register response, so the job is sent after.
    auto head = stratum_local::encode_bip34_height(840001);
    head.push_back(0x42);
    uint16_t exact_len = static_cast<uint16_t>(
        head.size() + 1 + initial.session_extranonce.size() + 4);
    upstream_server.queueBroadcast(makeJobBuffer(
        make_job_bytes(2, 111000000ULL, 0x11, 840001, {}, 0, exact_len)));
    upstream_server.processPendingBroadcasts();
    auto [job_id, total] = read_job(*miner, wait_scope);
    assert(total == 111000000ULL);

    std::vector<uint8_t> full_en = initial.session_extranonce;
    full_en.insert(full_en.end(), {0x11, 0x22, 0x33, 0x44});
    assert(submit_share_status(*miner, 20, job_id, wait_scope, full_en.data(),
                               full_en.size(), 0x02) ==
           stratum::capnp::ShareStatus::ACCEPTED);
    assert(forwarded == 1);

    // One extra graffiti byte overruns the pool's fixed scriptSig.
    const uint8_t one = '/';
    assert(submit_share_status(*miner, 21, job_id, wait_scope, full_en.data(),
                               full_en.size(), 0x03, std::span<const uint8_t>(&one, 1)) ==
           stratum::capnp::ShareStatus::REJECTED);
    assert(forwarded == 1);

    // Closed Mode forbids non-empty minerGraffiti even if minerExtranonce is shortened (BIP §4.1).
    full_en.pop_back();
    assert(submit_share_status(*miner, 22, job_id, wait_scope, full_en.data(),
                               full_en.size(), 0x04, std::span<const uint8_t>(&one, 1)) ==
           stratum::capnp::ShareStatus::REJECTED);
    assert(forwarded == 1);
    std::cout << "  [PASS] Closed-job scriptSig length and empty-graffiti rules enforced" << std::endl;

    router->stop();
}

void test_router_weighted_mid_session_failover_e2e() {
    std::cout << "[RUN] test_router_weighted_mid_session_failover_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t p1_port = 29793;
    const uint16_t p2_port = 29794;
    const uint16_t router_port = 29795;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL, 0x11)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer p2_server(p2_port);
    p2_server.setCurrentJob(makeJobBuffer(make_job_bytes(2, 222000000ULL, 0x22)));
    bool p2_share_received = false;
    p2_server.setAsyncShareCallback([&p2_share_received](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        p2_share_received = true;
        assert(share.getJobId() == 2);
        stratum_local::StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::ACCEPTED;
        return kj::Promise<stratum_local::StratumTcpServer::ShareResult>(result);
    });
    auto p2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p2_port).wait(wait_scope);
    auto p2_receiver = p2_addr->listen();
    runServerAcceptLoop(*p2_receiver, p2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port), 1.0),
        upstream("tcp://127.0.0.1:" + std::to_string(p2_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);

    auto miner_a = client_addr->connect().wait(wait_scope);
    InitialJob job_a = register_miner(*miner_a, "worker_a", 100000000000ULL, wait_scope);
    assert(job_a.total_sats == 111000000ULL);

    auto miner_b = client_addr->connect().wait(wait_scope);
    InitialJob job_b = register_miner(*miner_b, "worker_b", 100000000000ULL, wait_scope);
    assert(job_b.total_sats == 111000000ULL);
    assert(job_b.job_id == job_a.job_id);

    assert(router->activeWorkersOnUpstream(0) == 2);
    assert(router->activeWorkersOnUpstream(1) == 0);
    assert(router->allocatedHashrateOnUpstream(0) == 200000000000ULL);
    assert(router->allocatedHashrateOnUpstream(1) == 0);

    p1_receiver = nullptr;
    p1_server.disconnectAllSessions();
    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto [moved_job_id, moved_total_sats] = read_job(*miner_a, wait_scope);
    auto [moved_job_id_b, moved_total_sats_b] = read_job(*miner_b, wait_scope);
    assert(moved_job_id != job_a.job_id);
    assert(moved_job_id_b == moved_job_id);
    assert(moved_total_sats == 222000000ULL);
    assert(moved_total_sats_b == 222000000ULL);
    assert(router->activeWorkersOnUpstream(0) == 0);
    assert(router->activeWorkersOnUpstream(1) == 2);
    assert(router->allocatedHashrateOnUpstream(0) == 0);
    assert(router->allocatedHashrateOnUpstream(1) == 200000000000ULL);

    const uint8_t en_010203[4] = {0x00, 0x01, 0x02, 0x03};
    submit_share(*miner_a, 20, moved_job_id, wait_scope,
                 en_010203, sizeof(en_010203), 0x07);
    assert(p2_share_received);
    std::cout << "  [PASS] Weighted fleet moved to the backup upstream on disconnect" << std::endl;

    router->stop();
}

void test_router_downstream_decoupled_from_upstream_target_e2e() {
    std::cout << "[RUN] test_router_downstream_decoupled_from_upstream_target_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;

    const uint16_t upstream_port = 29796;
    const uint16_t downstream_port = 29797;

    stratum_local::StratumTcpServer upstream_server(upstream_port);
    upstream_server.setCurrentJob(makeJobBuffer(make_job_bytes(401, 312500000ULL, 0x11, 840001, {}, 0, 0, 0x1b0404cb)));
    auto upstream_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", upstream_port).wait(wait_scope);
    auto upstream_receiver = upstream_addr->listen();
    runServerAcceptLoop(*upstream_receiver, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {upstream("tcp://127.0.0.1:" + std::to_string(upstream_port))};
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(downstream_port))};
    config.mode = stratum_local::RouterMode::PRIORITY;
    config.vardiff.target_share_interval_s = 10.0;
    config.vardiff.min_difficulty = 1.0;
    config.vardiff.max_difficulty = 1e12;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&& e) {
        std::cerr << "Router start error: " << e.getDescription().cStr() << std::endl;
    });

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);
    assert(router->isUpstreamConnected(0));

    // Upstream announces a very low target (e.g., 1e-6) before miners connect.
    upstream_server.setTargetForAll(1e-6, stratum_local::target_from_difficulty(1e-6));
    upstream_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", downstream_port).wait(wait_scope);

    // Zero-nominal downstream (e.g., a pool) gets RegisterResponse + MiningJob directly
    // without being forced to D_up = 1e-6.
    auto zero_nom = client_addr->connect().wait(wait_scope);
    {
        ::capnp::MallocMessageBuilder reg_builder;
        auto root = reg_builder.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("pool_01");
        req.setNominalHashRate(0);
        writeFrame(*zero_nom, reg_builder).wait(wait_scope);
        auto reg_words = readFrame(*zero_nom).wait(wait_scope);
        capnp::FlatArrayMessageReader reg_reader(reg_words);
        assert(reg_reader.getRoot<stratum::capnp::StratumMessage>().isRegisterResponse());
        auto [z_job_id, z_sats] = read_job(*zero_nom, wait_scope);
        (void)z_job_id;
        assert(z_sats == 312500000ULL);
    }

    // Small miner (~10 GH/s -> initial diff ~23.3) and large miner (~1 TH/s -> initial diff ~2328)
    // must receive their own nominalHashRate-derived targets, unaffected by D_up = 1e-6.
    auto small_miner = client_addr->connect().wait(wait_scope);
    register_miner(*small_miner, "small_rig", 10000000000ULL, wait_scope);
    auto large_miner = client_addr->connect().wait(wait_scope);
    register_miner(*large_miner, "large_rig", 1000000000000ULL, wait_scope);

    // 1. Upstream changes D_up to 500: neither miner is clamped or forced upward.
    upstream_server.setTargetForAll(500.0, stratum_local::target_from_difficulty(500.0));
    upstream_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);

    // Broadcast a job: both miners must receive MiningJob directly (no SetTarget clamp).
    upstream_server.queueBroadcast(makeJobBuffer(make_job_bytes(402, 312500000ULL, 0x22, 840002, {}, 0, 0, 0x1b0404cb)));
    upstream_server.processPendingBroadcasts();

    auto [large_job_id, large_sats] = read_job(*large_miner, wait_scope);
    auto [small_job_id, small_sats] = read_job(*small_miner, wait_scope);
    (void)large_job_id;
    (void)small_job_id;
    assert(large_sats == 312500000ULL);
    assert(small_sats == 312500000ULL);

    // 2. Upstream lowers D_up to 10: neither miner is clamped down.
    upstream_server.setTargetForAll(10.0, stratum_local::target_from_difficulty(10.0));
    upstream_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(wait_scope);
    upstream_server.queueBroadcast(makeJobBuffer(make_job_bytes(403, 312500000ULL, 0x33, 840003, {}, 0, 0, 0x1b0404cb)));
    upstream_server.processPendingBroadcasts();

    auto [small_job2, small_sats2] = read_job(*small_miner, wait_scope);
    auto [large_job2, large_sats2] = read_job(*large_miner, wait_scope);
    (void)small_job2;
    (void)large_job2;
    assert(small_sats2 == 312500000ULL);
    assert(large_sats2 == 312500000ULL);

    std::cout << "  [PASS] Downstream vardiff stays decoupled from upstream D_up changes"
              << std::endl;
    router->stop();
}

void test_router_silent_primary_watchdog_failover_e2e() {
    std::cout << "[RUN] test_router_silent_primary_watchdog_failover_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    const uint16_t p1_port = 29842;
    const uint16_t p2_port = 29843;
    const uint16_t router_port = 29844;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 111000000ULL)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer p2_server(p2_port);
    p2_server.setCurrentJob(makeJobBuffer(make_job_bytes(2, 222000000ULL)));
    auto p2_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p2_port).wait(wait_scope);
    auto p2_receiver = p2_addr->listen();
    runServerAcceptLoop(*p2_receiver, p2_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port)),
        upstream("tcp://127.0.0.1:" + std::to_string(p2_port)),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::PRIORITY;
    config.upstream_timeout_seconds = 1;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    timer.afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);
    auto miner = client_addr->connect().wait(wait_scope);

    // Initially routed to primary p1 (111000000 sats)
    auto init_job = register_miner(*miner, "watchdog_miner", 100000000000ULL, wait_scope);
    assert(init_job.total_sats == 111000000ULL);

    // Keep backup p2 alive with periodic jobs while primary p1 stays silent
    timer.afterDelay(500 * kj::MILLISECONDS).wait(wait_scope);
    p2_server.queueBroadcast(makeJobBuffer(make_job_bytes(3, 222000000ULL)));
    p2_server.processPendingBroadcasts();

    timer.afterDelay(700 * kj::MILLISECONDS).wait(wait_scope);
    p2_server.queueBroadcast(makeJobBuffer(make_job_bytes(4, 222000000ULL)));
    p2_server.processPendingBroadcasts();

    // Primary p1's 1s watchdog should have fired, failing the miner over to p2
    auto [failover_job_id, failover_sats] = read_job(*miner, wait_scope);
    (void)failover_job_id;
    assert(failover_sats == 222000000ULL);
    std::cout << "  [PASS] Silent primary upstream triggered watchdog disconnect and failover to backup"
              << std::endl;

    router->stop();
}

void test_router_self_loop_e2e() {
    std::cout << "[RUN] test_router_self_loop_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    const uint16_t p1_port = 29830;
    const uint16_t router_port = 29831;

    stratum_local::StratumTcpServer p1_server(p1_port);
    p1_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 312500000ULL)));
    auto p1_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", p1_port).wait(wait_scope);
    auto p1_receiver = p1_addr->listen();
    runServerAcceptLoop(*p1_receiver, p1_server).detach([](kj::Exception&&) {});

    // Misconfigured router: upstream 0 is a real server, upstream 1 points to the router's own downstream port!
    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(p1_port), 1.0),
        upstream("tcp://127.0.0.1:" + std::to_string(router_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    timer.afterDelay(2300 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);
    auto miner = client_addr->connect().wait(wait_scope);
    auto init_job = register_miner(*miner, "loop_observer", 100000000000ULL, wait_scope);
    std::cout << "  Initial job id=" << init_job.job_id << " sats=" << init_job.total_sats
              << " active_upstream=" << router->activeUpstreamIndex() << std::endl;

    // Trigger rotation to upstream 1 (the self-loop!)
    router->recordWeightedWork(1.0, 0);
    std::cout << "  After recordWeightedWork: active_upstream=" << router->activeUpstreamIndex() << std::endl;

    // Let the event loop run for 400ms and read whatever jobs arrive on the miner
    size_t jobs_seen = 0;
    size_t max_scriptsig_head = 0;
    uint32_t min_budget = UINT32_MAX;
    bool timed_out = false;
    while (!timed_out && jobs_seen < 200) {
        auto frame_or_timeout = readFrame(*miner).exclusiveJoin(
            timer.afterDelay(300 * kj::MILLISECONDS).then([]() -> kj::Array<capnp::word> { return nullptr; })
        ).wait(wait_scope);
        if (frame_or_timeout.size() == 0) {
            timed_out = true;
            break;
        }
        capnp::FlatArrayMessageReader reader(frame_or_timeout.asPtr());
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isMiningJob()) {
            auto j = msg.getMiningJob();
            ++jobs_seen;
            max_scriptsig_head = std::max(max_scriptsig_head, j.getScriptSigHead().size());
            min_budget = std::min(min_budget, j.getCoinbaseWeightBudget());
        }
    }
    std::cout << "  Loop observation: jobs_seen=" << jobs_seen
              << " looped_rejected=" << router->loopedJobsRejected()
              << " max_scriptsig_head=" << max_scriptsig_head
              << " min_budget=" << min_budget
              << " active_upstream=" << router->activeUpstreamIndex() << std::endl;

    // Hop-1 loop detection drops the echoed job on Upstream[1] before it can
    // ever be cached or broadcast downstream, keeping miners on Upstream[0].
    assert(router->loopedJobsRejected() >= 1);
    assert(jobs_seen == 0);
    assert(router->activeUpstreamIndex() == 0);
    std::cout << "  [PASS] Router detected self-loop on hop 1 and kept downstream miners clean"
              << std::endl;

    router->stop();
}

void test_router_stale_prevhash_rejection_e2e() {
    std::cout << "[RUN] test_router_stale_prevhash_rejection_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    const uint16_t upstream_port = 29832;
    const uint16_t router_port = 29833;

    stratum_local::StratumTcpServer upstream_server(upstream_port);
    upstream_server.setCurrentJob(makeJobBuffer(make_job_bytes(1, 312500000ULL, 0x11, 840001)));
    auto up_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(wait_scope);
    auto up_rx = up_addr->listen();
    runServerAcceptLoop(*up_rx, upstream_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {upstream("tcp://127.0.0.1:" + std::to_string(upstream_port), 1.0)};
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::WEIGHTED;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    timer.afterDelay(100 * kj::MILLISECONDS).wait(wait_scope);

    auto client_addr = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope);
    auto miner = client_addr->connect().wait(wait_scope);
    auto job1 = register_miner(*miner, "stale_checker", 100000000000ULL, wait_scope);

    // Advance upstream to a new prevhash/height.
    upstream_server.queueBroadcast(makeJobBuffer(make_job_bytes(2, 312500000ULL, 0x22, 840002)));
    upstream_server.processPendingBroadcasts();
    auto [job2_id, job2_sats] = read_job(*miner, wait_scope);
    (void)job2_sats;
    assert(job2_id != job1.job_id);

    // Submitting against job1 (previous tip) must be rejected as STALE / stale-prevhash.
    const uint8_t en[3] = {0x00, 0x11, 0x22};
    std::string reason;
    auto st = submit_share_status(
        *miner, 1, job1.job_id, wait_scope, en, sizeof(en), 0x10, {}, 2000, &reason);
    assert(st == stratum::capnp::ShareStatus::STALE);
    assert(reason == "stale-prevhash");
    std::cout << "  [PASS] Router evicted prior-tip virtual jobs and returned STALE (stale-prevhash)" << std::endl;

    router->stop();
}

void test_router_off_chain_job_failover_and_recovery_e2e() {
    std::cout << "[RUN] test_router_off_chain_job_failover_and_recovery_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    const uint16_t up0_port = 29834;
    const uint16_t up1_port = 29835;
    const uint16_t router_port = 29836;

    // Mainnet-scale nBits (~100T) vs altcoin fork nBits (~16k) vs legitimate 2x retarget (~50T)
    constexpr uint32_t kBtcNbits = 0x17034219;
    constexpr uint32_t kBtcHalfDiffNbits = 0x17068432;
    constexpr uint32_t kAltcoinNbits = 0x1b0404cb;

    stratum_local::StratumTcpServer up0_server(up0_port);
    up0_server.setCurrentJob(makeJobBuffer(
        make_job_bytes(1, 315000000ULL, 0x11, 890000, {}, 0, 0, kBtcNbits)));
    auto up0_rx = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", up0_port).wait(wait_scope)->listen();
    runServerAcceptLoop(*up0_rx, up0_server).detach([](kj::Exception&&) {});

    stratum_local::StratumTcpServer up1_server(up1_port);
    up1_server.setCurrentJob(makeJobBuffer(
        make_job_bytes(10, 313000000ULL, 0x11, 890000, {}, 0, 0, kBtcNbits)));
    auto up1_rx = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", up1_port).wait(wait_scope)->listen();
    runServerAcceptLoop(*up1_rx, up1_server).detach([](kj::Exception&&) {});

    stratum_local::RouterConfig config;
    config.upstreams = {
        upstream("tcp://127.0.0.1:" + std::to_string(up0_port), 1.0),
        upstream("tcp://127.0.0.1:" + std::to_string(up1_port), 1.0),
    };
    config.listen_endpoints = {stratum_local::Endpoint::parse(
        "tcp://127.0.0.1:" + std::to_string(router_port))};
    config.mode = stratum_local::RouterMode::PRIORITY;

    auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
    router->start().detach([](kj::Exception&&) {});
    timer.afterDelay(120 * kj::MILLISECONDS).wait(wait_scope);

    auto miner = io_context.provider->getNetwork()
        .parseAddress("127.0.0.1", router_port).wait(wait_scope)->connect().wait(wait_scope);
    auto init_job = register_miner(*miner, "guard_miner", 100000000000ULL, wait_scope);
    assert(router->activeUpstreamIndex() == 0);
    assert(init_job.total_sats == 315000000ULL);
    assert(router->offChainJobsRejected() == 0);

    // Primary FPPS pool suddenly mixes in an altcoin job with much lower nBits.
    up0_server.queueBroadcast(makeJobBuffer(
        make_job_bytes(2, 312500000ULL, 0xaa, 940000, {}, 0, 0, kAltcoinNbits)));
    up0_server.processPendingBroadcasts();

    // Miner should immediately fail over to backup upstream1's Bitcoin job and never see 312500000.
    auto [failover_id, failover_sats] = read_job(*miner, wait_scope);
    (void)failover_id;
    assert(failover_sats == 313000000ULL);
    assert(router->activeUpstreamIndex() == 1);
    assert(router->isUpstreamConnected(0)); // connection kept open for auto-recovery
    assert(router->offChainJobsRejected() == 1);

    // Primary switches back to Bitcoin: router automatically returns to upstream0.
    up0_server.queueBroadcast(makeJobBuffer(
        make_job_bytes(3, 316000000ULL, 0x22, 890001, {}, 0, 0, kBtcNbits)));
    up0_server.processPendingBroadcasts();

    auto [recovered_id, recovered_sats] = read_job(*miner, wait_scope);
    (void)recovered_id;
    assert(recovered_sats == 316000000ULL);
    assert(router->activeUpstreamIndex() == 0);
    assert(router->offChainJobsRejected() == 1);

    // Legitimate 2x downward Bitcoin retarget (within 4x consensus bound) must be accepted.
    up0_server.queueBroadcast(makeJobBuffer(
        make_job_bytes(4, 317000000ULL, 0x33, 890002, {}, 0, 0, kBtcHalfDiffNbits)));
    up0_server.processPendingBroadcasts();

    auto [retarget_id, retarget_sats] = read_job(*miner, wait_scope);
    (void)retarget_id;
    assert(retarget_sats == 317000000ULL);
    assert(router->activeUpstreamIndex() == 0);
    assert(router->offChainJobsRejected() == 1);

    std::cout << "  [PASS] Off-chain job rejected with immediate failover and automatic recovery" << std::endl;
    router->stop();
}

void test_router_off_chain_cold_start_and_min_diff_floor_e2e() {
    std::cout << "[RUN] test_router_off_chain_cold_start_and_min_diff_floor_e2e..." << std::endl;

    constexpr uint32_t kBtcNbits = 0x17034219;
    constexpr uint32_t kAltcoinNbits = 0x1b0404cb;

    // Part A: Explicit min_network_difficulty floor blocks cold-start altcoin jobs.
    {
        auto io_context = kj::setupAsyncIo();
        auto& wait_scope = io_context.waitScope;
        auto& timer = io_context.provider->getTimer();

        const uint16_t up0_port = 29837;
        const uint16_t up1_port = 29838;
        const uint16_t router_port = 29839;

        stratum_local::StratumTcpServer up0_server(up0_port);
        up0_server.setCurrentJob(makeJobBuffer(
            make_job_bytes(1, 312500000ULL, 0xaa, 940000, {}, 0, 0, kAltcoinNbits)));
        auto up0_rx = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", up0_port).wait(wait_scope)->listen();
        runServerAcceptLoop(*up0_rx, up0_server).detach([](kj::Exception&&) {});

        stratum_local::StratumTcpServer up1_server(up1_port);
        up1_server.setCurrentJob(makeJobBuffer(
            make_job_bytes(10, 314000000ULL, 0x11, 890000, {}, 0, 0, kBtcNbits)));
        auto up1_rx = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", up1_port).wait(wait_scope)->listen();
        runServerAcceptLoop(*up1_rx, up1_server).detach([](kj::Exception&&) {});

        stratum_local::RouterConfig config;
        config.upstreams = {
            upstream("tcp://127.0.0.1:" + std::to_string(up0_port), 1.0),
            upstream("tcp://127.0.0.1:" + std::to_string(up1_port), 1.0),
        };
        config.listen_endpoints = {stratum_local::Endpoint::parse(
            "tcp://127.0.0.1:" + std::to_string(router_port))};
        config.mode = stratum_local::RouterMode::PRIORITY;
        config.min_network_difficulty = 1e9;

        auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
        router->start().detach([](kj::Exception&&) {});
        timer.afterDelay(120 * kj::MILLISECONDS).wait(wait_scope);

        auto miner = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", router_port).wait(wait_scope)->connect().wait(wait_scope);
        auto init_job = register_miner(*miner, "floor_miner", 100000000000ULL, wait_scope);
        assert(router->offChainJobsRejected() >= 1);
        assert(router->activeUpstreamIndex() == 1);
        assert(init_job.total_sats == 314000000ULL);
        router->stop();
    }

    // Part B: Without an explicit floor, if primary cold-starts on an altcoin job and
    // backup later delivers a Bitcoin job, the higher difficulty evicts primary's cached job.
    {
        auto io_context = kj::setupAsyncIo();
        auto& wait_scope = io_context.waitScope;
        auto& timer = io_context.provider->getTimer();

        const uint16_t up0_port = 29840;
        const uint16_t up1_port = 29841;
        const uint16_t router_port = 29842;

        stratum_local::StratumTcpServer up0_server(up0_port);
        up0_server.setCurrentJob(makeJobBuffer(
            make_job_bytes(1, 312500000ULL, 0xaa, 940000, {}, 0, 0, kAltcoinNbits)));
        auto up0_rx = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", up0_port).wait(wait_scope)->listen();
        runServerAcceptLoop(*up0_rx, up0_server).detach([](kj::Exception&&) {});

        // Start up1 with no initial job so up0 cold-starts first.
        stratum_local::StratumTcpServer up1_server(up1_port);
        auto up1_rx = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", up1_port).wait(wait_scope)->listen();
        runServerAcceptLoop(*up1_rx, up1_server).detach([](kj::Exception&&) {});

        stratum_local::RouterConfig config;
        config.upstreams = {
            upstream("tcp://127.0.0.1:" + std::to_string(up0_port), 1.0),
            upstream("tcp://127.0.0.1:" + std::to_string(up1_port), 1.0),
        };
        config.listen_endpoints = {stratum_local::Endpoint::parse(
            "tcp://127.0.0.1:" + std::to_string(router_port))};
        config.mode = stratum_local::RouterMode::PRIORITY;

        auto router = std::make_unique<stratum_local::StratumRouter>(io_context, config);
        router->start().detach([](kj::Exception&&) {});
        timer.afterDelay(120 * kj::MILLISECONDS).wait(wait_scope);

        auto miner = io_context.provider->getNetwork()
            .parseAddress("127.0.0.1", router_port).wait(wait_scope)->connect().wait(wait_scope);
        auto cold_job = register_miner(*miner, "selfheal_miner", 100000000000ULL, wait_scope);
        assert(cold_job.total_sats == 312500000ULL);
        assert(router->activeUpstreamIndex() == 0);

        // Now backup delivers a real Bitcoin job: router evicts up0's cold-start altcoin job and switches.
        up1_server.queueBroadcast(makeJobBuffer(
            make_job_bytes(10, 314500000ULL, 0x11, 890000, {}, 0, 0, kBtcNbits)));
        up1_server.processPendingBroadcasts();

        auto [healed_id, healed_sats] = read_job(*miner, wait_scope);
        (void)healed_id;
        assert(healed_sats == 314500000ULL);
        assert(router->activeUpstreamIndex() == 1);
        assert(router->offChainJobsRejected() == 1);
        router->stop();
    }

    std::cout << "  [PASS] Explicit min-network-diff floor and cold-start self-healing verified" << std::endl;
}

int main() {
    test_router_priority_e2e();
    test_router_highest_reward_policy();
    test_router_network_magic_mismatch_rejection();
    test_router_weighted_rotation_e2e();
    test_router_deficit_rotation_e2e();
    test_router_weighted_work_ratio_e2e();
    test_router_weighted_catch_up_cap_e2e();
    test_router_closed_job_scriptsig_length_e2e();
    test_router_weighted_mid_session_failover_e2e();
    test_router_downstream_decoupled_from_upstream_target_e2e();
    test_router_silent_primary_watchdog_failover_e2e();
    test_router_self_loop_e2e();
    test_router_stale_prevhash_rejection_e2e();
    test_router_off_chain_job_failover_and_recovery_e2e();
    test_router_off_chain_cold_start_and_min_diff_floor_e2e();
    std::cout << "\n>>> ALL ROUTER TESTS PASSED! <<<\n" << std::endl;
    return 0;
}
