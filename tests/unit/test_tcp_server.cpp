#include "stratum-local/tcp_server.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/upstream_connection.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cassert>
#include <iostream>
#include <thread>

#include "stratum-local/framing.h"

namespace {

using stratum_local::makeJobBuffer;
using stratum_local::readExact;

} // anonymous namespace

void test_tcp_server_lifecycle() {
    std::cout << "[RUN] test_tcp_server_lifecycle..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumTcpServer server(3332);
    assert(server.activeClientCount() == 0);

    // Prepare a mock mining job template
    {
        ::capnp::MallocMessageBuilder job_msg;
        auto root = job_msg.initRoot<stratum::capnp::StratumMessage>();
        auto job = root.initMiningJob();
        job.setJobId(101);
        job.setHeight(840000);
        auto words = capnp::messageToFlatArray(job_msg);
        auto bytes = words.asBytes();
        server.setCurrentJob(makeJobBuffer(std::vector<uint8_t>(bytes.begin(), bytes.end())));
    }

    // Connect via in-memory two-way pipe
    auto pipe = io_context.provider->newTwoWayPipe();
    auto server_stream = kj::mv(pipe.ends[0]);
    auto client_stream = kj::mv(pipe.ends[1]);

    auto server_promise = server.acceptSession(kj::mv(server_stream)).eagerlyEvaluate(nullptr);

    // 1. Client sends framed RegisterRequest
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("axe-01");
        req.setNominalHashRate(500000000000ULL);
        req.setUserAgent("Bitaxe Ultra");

        stratum_local::writeFrame(*client_stream, reg_msg).wait(waitScope);

        // 2. Client receives framed RegisterResponse
        auto resp_words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader reg_reader(resp_words);
        auto reg_msg_read = reg_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(reg_msg_read.isRegisterResponse());
        auto reg_resp = reg_msg_read.getRegisterResponse();
        assert(reg_resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(reg_resp.getServerAgent() == "sl-server/" STRATUM_LOCAL_VERSION);
        assert(reg_resp.hasSessionExtranonce());
        assert(reg_resp.getSessionExtranonce().size() >= 1);
        std::cout << "  [PASS] Received framed RegisterResponse: agent=" << reg_resp.getServerAgent().cStr() << std::endl;

        // 3. Client receives initial SetTarget immediately after RegisterResponse
        auto target_words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader target_reader(target_words);
        auto target_msg_read = target_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(target_msg_read.isSetTarget());
        assert(target_msg_read.getSetTarget().getTarget().size() == 32);
        std::cout << "  [PASS] Received initial framed SetTarget (32 bytes)" << std::endl;

        // 4. Client receives cached MiningJob immediately after SetTarget
        auto job_words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader job_reader(job_words);
        auto job_msg_read = job_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(job_msg_read.isMiningJob());
        auto job_read = job_msg_read.getMiningJob();
        assert(job_read.getJobId() == 101);
        assert(job_read.getHeight() == 840000);
        std::cout << "  [PASS] Received framed MiningJob: height=" << job_read.getHeight() << std::endl;

        // 4. Client submits framed SubmitShare
        ::capnp::MallocMessageBuilder share_msg;
        auto share_root = share_msg.initRoot<stratum::capnp::StratumMessage>();
        auto submit = share_root.initSubmitShare();
        submit.setShareId(42);
        submit.setJobId(101);
        submit.setCoinbaseWeightNeed(2000);
        submit.setNonce(0x12345678);
        submit.setNtime(1700000000);
        submit.setVersion(0x20000000);

        stratum_local::writeFrame(*client_stream, share_msg).wait(waitScope);

        // 5. Client receives framed ShareResponse
        auto share_resp_words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader share_resp_reader(share_resp_words);
        auto sresp_msg = share_resp_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(sresp_msg.isShareResponse());
        auto sresp = sresp_msg.getShareResponse();
        assert(sresp.getShareId() == 42);
        assert(sresp.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        assert(sresp.getReason().size() == 0);
        std::cout << "  [PASS] Received framed ShareResponse: status=ACCEPTED" << std::endl;
    }

    std::cout << "  [PASS] TCP server lifecycle roundtrip completed." << std::endl;
}

void test_tcp_server_hashrate_cap() {
    std::cout << "[RUN] test_tcp_server_hashrate_cap..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumTcpServer server(3332);
    // Cap pool at 1 TH/s
    server.setMaxHashrate(1000000000000ULL);

    auto pipe = io_context.provider->newTwoWayPipe();
    auto server_stream = kj::mv(pipe.ends[0]);
    auto client_stream = kj::mv(pipe.ends[1]);

    auto server_promise = server.acceptSession(kj::mv(server_stream)).eagerlyEvaluate(nullptr);

    // Client registers with 5 TH/s (exceeding 1 TH/s pool cap)
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("whale-miner");
        req.setUserAgent("Antminer/S19");
        req.setNominalHashRate(5000000000000ULL);

        stratum_local::writeFrame(*client_stream, reg_msg).wait(waitScope);

        // Read RegisterResponse
        auto resp_words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader resp_reader(resp_words);
        auto msg = resp_reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isRegisterResponse());
        auto resp = msg.getRegisterResponse();
        assert(resp.getStatus() == stratum::capnp::RegisterStatus::REJECTED);
        assert(std::string(resp.getRejectReason().cStr()) == "nominal-hashrate-exceeds-pool-cap");

        // BIP §2.1: server MUST close the connection after sending REJECTED.
        uint8_t probe = 0;
        assert(client_stream->tryRead(&probe, 1, 1).wait(waitScope) == 0);
        server_promise.wait(waitScope);
        std::cout << "  [PASS] Excessive nominal hashrate rejected by pool cap and connection closed" << std::endl;
    }

    // Extranonce exhaustion must also send REJECTED ("extranonce-exhausted") and close.
    {
        server.setMaxHashrate(0);
        server.slicer().set_base({}, 2, 2, 1); // 0 available slots
        auto pipe2 = io_context.provider->newTwoWayPipe();
        auto server_promise2 = server.acceptSession(kj::mv(pipe2.ends[0])).eagerlyEvaluate(nullptr);
        auto& client2 = pipe2.ends[1];

        ::capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("exhausted-miner");
        req.setNominalHashRate(0);
        stratum_local::writeFrame(*client2, reg_msg).wait(waitScope);

        auto resp_words = stratum_local::readFrame(*client2).wait(waitScope);

        capnp::FlatArrayMessageReader resp_reader(resp_words);
        auto resp = resp_reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        assert(resp.getStatus() == stratum::capnp::RegisterStatus::REJECTED);
        assert(std::string(resp.getRejectReason().cStr()) == "extranonce-exhausted");

        uint8_t probe = 0;
        assert(client2->tryRead(&probe, 1, 1).wait(waitScope) == 0);
        server_promise2.wait(waitScope);
        std::cout << "  [PASS] Extranonce exhaustion rejected and connection closed" << std::endl;
    }
}

void test_stratum_server_6_layer_validation() {
    std::cout << "[RUN] test_stratum_server_6_layer_validation..." << std::endl;

    stratum_local::init_crypto();
    stratum_local::StratumServer::resetClientIdCounter(1);
    stratum_local::StratumServer server(3332);

    auto validator = server.getValidator();
    assert(validator != nullptr);
    validator->setAllowUnallocated(true);
    validator->setMinDifficulty(0.0);

    // Configure an easy worker target (0xFFFF...FF) so any valid header meets PoW
    std::array<uint8_t, 32> easy_target{};
    easy_target.fill(0xFF);
    stratum_local::VardiffConfig vcfg;
    vcfg.min_difficulty = 1e-12;
    vcfg.initial_difficulty = 1e-12;
    auto vardiff = std::make_shared<stratum_local::VardiffEngine>(vcfg);
    server.setVardiffEngine(vardiff);
    server.setNetworkTarget(easy_target);

    stratum_local::MiningJobData job;
    job.job_id = 500;
    job.version = 0x20000000;
    job.version_rolling_mask = 0x1fffffe0;
    job.prev_hash.fill(0xAA);
    job.nbits = 0x207fffff;
    job.ntime = 1700000000;
    job.height = 840000;
    job.unallocated_sats = 312500000;
    job.script_sig_head = {0x03, 0x00, 0xd1, 0x0c};
    job.template_vouts = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x6a};
    job.template_vout_count = 1;
    job.graffiti_budget = 16;
    job.coinbase_weight_budget = 4000;
    job.root_context.emplace().max_coinbase_weight = 8000;
    validator->upsertAndPruneJobs(job);
    assert(validator->isEnabled());

    std::vector<uint8_t> session_extranonce = {0x01};
    std::vector<uint8_t> valid_miner_en = {0x01, 0x11, 0x22, 0x33, 0x44};

    auto make_share = [&](uint32_t job_id, std::span<const uint8_t> miner_en, uint32_t version, uint32_t ntime, uint32_t nonce) {
        auto msg = std::make_unique<capnp::MallocMessageBuilder>();
        auto root = msg->initRoot<stratum::capnp::StratumMessage>();
        auto s = root.initSubmitShare();
        s.setShareId(1);
        s.setJobId(job_id);
        s.setMinerExtranonce(capnp::Data::Reader(miner_en.data(), miner_en.size()));
        s.setVersion(version);
        s.setNtime(ntime);
        s.setNonce(nonce);
        return msg;
    };

    // Layer 1: Stale job
    {
        auto msg = make_share(999, valid_miner_en, job.version, job.ntime, 1);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::STALE);
        assert(res.reason == "stale-job");
    }

    // Layer 2a: Invalid session extranonce prefix
    {
        std::vector<uint8_t> invalid_en = {0x02, 0x11, 0x22}; // prefix 0x02 != session_extranonce 0x01
        auto msg = make_share(500, invalid_en, job.version, job.ntime, 1);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "invalid-extranonce-prefix");
    }

    // Layer 2b: Invalid BIP 323 version mask
    {
        auto msg = make_share(500, valid_miner_en, job.version ^ 0x00000004U, job.ntime, 1);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "invalid-version-mask");
    }

    // Layer 2c: Invalid ntime (time-too-old)
    {
        auto msg = make_share(500, valid_miner_en, job.version, job.ntime - 10, 1);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "time-too-old");
    }

    // Layers 3-5: Valid share accepted
    {
        auto msg = make_share(500, valid_miner_en, job.version, job.ntime, 0x42424242U);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::ACCEPTED);
        assert(res.reason.empty());
    }

    // Observed coinbase weight: the validator reports the measured weight for
    // every share it assembles, accepted or rejected, so the server can keep
    // the reservation at or above what a session actually builds.
    {
        stratum_local::ClientSession session;
        session.session_id = 7;
        std::vector<std::pair<uint32_t, uint32_t>> observed;
        validator->setObservedCoinbaseWeightCallback(
            [&](uint32_t session_id, uint32_t coinbase_weight) {
                observed.emplace_back(session_id, coinbase_weight);
            });

        auto msg = make_share(500, valid_miner_en, job.version, job.ntime, 0x42424243U);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr, 0, &session);
        assert(res.status == stratum::capnp::ShareStatus::ACCEPTED);
        assert(res.coinbase_weight > 0);
        assert(observed.size() == 1);
        assert(observed[0].first == 7);
        assert(observed[0].second == res.coinbase_weight);

        // A PoW-valid share whose coinbase is above the published ceiling is rejected,
        // and its measured weight still reaches the callback.
        auto tight_job = job;
        tight_job.job_id = 503;
        tight_job.root_context.emplace().max_coinbase_weight = res.coinbase_weight - 1;
        validator->upsertAndPruneJobs(tight_job);
        auto over_msg = make_share(503, valid_miner_en, job.version, job.ntime, 0x43434343U);
        auto over = validator->validateShare(
            over_msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr, 0, &session);
        assert(over.status == stratum::capnp::ShareStatus::REJECTED);
        assert(over.reason == "coinbase-weight-exceeded");
        assert(observed.size() == 2);
        assert(observed[1].first == 7);
        assert(observed[1].second == over.coinbase_weight);
        assert(over.coinbase_weight == res.coinbase_weight);

        // An invalid-PoW share (whether within or above the ceiling) must NOT
        // trigger the observed coinbase weight callback.
        std::array<uint8_t, 32> impossible_target{};
        auto hard_job = job;
        hard_job.job_id = 504;
        hard_job.nbits = 0x1d00ffffU;
        validator->upsertAndPruneJobs(hard_job);
        auto bad_pow_msg = make_share(504, valid_miner_en, hard_job.version, hard_job.ntime, 0x44444444U);
        auto bad_pow = validator->validateShare(
            bad_pow_msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, impossible_target, nullptr, nullptr, 0, &session);
        assert(bad_pow.status == stratum::capnp::ShareStatus::REJECTED);
        assert(observed.size() == 2);

        auto hard_tight_job = hard_job;
        hard_tight_job.job_id = 505;
        hard_tight_job.root_context.emplace().max_coinbase_weight = res.coinbase_weight - 1;
        validator->upsertAndPruneJobs(hard_tight_job);
        auto bad_pow_over_msg = make_share(505, valid_miner_en, hard_tight_job.version, hard_tight_job.ntime, 0x45454545U);
        auto bad_pow_over = validator->validateShare(
            bad_pow_over_msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, impossible_target, nullptr, nullptr, 0, &session);
        assert(bad_pow_over.status == stratum::capnp::ShareStatus::REJECTED);
        assert(bad_pow_over.reason == "coinbase-weight-exceeded");
        assert(observed.size() == 2);

        validator->setObservedCoinbaseWeightCallback(nullptr);
    }

    // Layer 2d: Graffiti budget exceeded
    {
        auto msg = make_share(500, valid_miner_en, job.version, job.ntime, 2);
        std::vector<uint8_t> big_graffiti(job.graffiti_budget + 1, 0x41);
        msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare().setMinerGraffiti(
            capnp::Data::Reader(big_graffiti.data(), big_graffiti.size()));
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "graffiti-budget-exceeded");
    }

    // Layer 2e: Closed Mode scriptSigLen exact match
    {
        auto closed_job = job;
        closed_job.job_id = 501;
        closed_job.script_sig_len = 12; // 4 (head) + 5 (valid_miner_en) = 9 != 12
        validator->upsertAndPruneJobs(closed_job);

        auto msg = make_share(501, valid_miner_en, job.version, job.ntime, 3);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "invalid-scriptsig-length");

        // Now supply 8 bytes of minerExtranonce: 4 (head) + 8 (en) = 12 == script_sig_len
        std::vector<uint8_t> exact_miner_en = {0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
        auto msg_ok = make_share(501, exact_miner_en, job.version, job.ntime, 4);
        auto res_ok = validator->validateShare(
            msg_ok->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_ok.status == stratum::capnp::ShareStatus::ACCEPTED);
    }

    // Layer 4b: Coinbase sigops ceiling & "SL\xff" push-wrapper immunity
    {
        std::vector<uint8_t> slot0_session = {0x00}; // OP_0 does not skip following bytes
        std::vector<uint8_t> toxic_en = {0x00, 0xae, 0xae, 0xae, 0xae, 0xae, 0xae}; // 6 * 80 = 480 > 400

        // Unwrapped scriptSigHead: rejected by StratumValidator sigop guard
        auto msg_bad = make_share(500, toxic_en, job.version, job.ntime, 5);
        auto res_bad = validator->validateShare(
            msg_bad->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            slot0_session, easy_target, nullptr, nullptr);
        assert(res_bad.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res_bad.reason == "coinbase-sigops-exceeded");

        // With "SL\xff" push-wrapper in scriptSigHead: 0 sigops even with 0xae extranonce + graffiti
        auto wrapped_job = job;
        wrapped_job.job_id = 502;
        wrapped_job.script_sig_head.insert(wrapped_job.script_sig_head.end(), {0x53, 0x4c, 0xff});
        validator->upsertAndPruneJobs(wrapped_job);

        auto msg_wrapped = make_share(502, toxic_en, job.version, job.ntime, 6);
        std::vector<uint8_t> toxic_graffiti(16, 0xaf);
        msg_wrapped->getRoot<stratum::capnp::StratumMessage>().getSubmitShare().setMinerGraffiti(
            capnp::Data::Reader(toxic_graffiti.data(), toxic_graffiti.size()));
        auto res_wrapped = validator->validateShare(
            msg_wrapped->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            slot0_session, easy_target, nullptr, nullptr);
        assert(res_wrapped.status == stratum::capnp::ShareStatus::ACCEPTED);

        // Non-standard payout mode: sigop-stuffed minerVouts still caught by sigop ceiling
        auto nonstd_validator = std::make_shared<stratum_local::StratumValidator>();
        nonstd_validator->setMinDifficulty(0.00001);
        nonstd_validator->setAllowUnallocated(true);
        nonstd_validator->setAllowNonStandardPayouts(true);
        nonstd_validator->upsertAndPruneJobs(wrapped_job);

        std::vector<uint8_t> multisig_spk(6, 0xae); // 6 * 80 = 480 > 400
        std::vector<uint8_t> toxic_vouts;
        uint64_t val_sats = 1000;
        for (int b = 0; b < 8; ++b) toxic_vouts.push_back(static_cast<uint8_t>((val_sats >> (8 * b)) & 0xff));
        stratum_local::write_compact_size(multisig_spk.size(), toxic_vouts);
        toxic_vouts.insert(toxic_vouts.end(), multisig_spk.begin(), multisig_spk.end());

        auto msg_vout = make_share(502, valid_miner_en, job.version, job.ntime, 7);
        auto s_builder = msg_vout->getRoot<stratum::capnp::StratumMessage>().getSubmitShare();
        s_builder.setMinerVoutCount(1);
        s_builder.setMinerVouts(capnp::Data::Reader(toxic_vouts.data(), toxic_vouts.size()));
        auto res_vout = nonstd_validator->validateShare(
            msg_vout->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_vout.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res_vout.reason == "coinbase-sigops-exceeded");
    }

    // Layer 1b: Tip change evicts old-tip jobs and classifies late shares as stale-prevhash
    {
        auto next_tip_job = job;
        next_tip_job.job_id = 600;
        next_tip_job.prev_hash.fill(0x22);
        validator->upsertAndPruneJobs(next_tip_job);

        // Superseded-tip job 500 -> stale-prevhash
        auto msg_old_tip = make_share(500, valid_miner_en, job.version, job.ntime, 8);
        auto res_old_tip = validator->validateShare(
            msg_old_tip->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_old_tip.status == stratum::capnp::ShareStatus::STALE);
        assert(res_old_tip.reason == "stale-prevhash");

        // Never-seen job 999 -> stale-job
        auto msg_unknown = make_share(999, valid_miner_en, job.version, job.ntime, 9);
        auto res_unknown = validator->validateShare(
            msg_unknown->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_unknown.status == stratum::capnp::ShareStatus::STALE);
        assert(res_unknown.reason == "stale-job");
    }

    // Layer 2f: scriptSigLen = 1 is never a valid job declaration
    {
        auto bad_job = job;
        bad_job.job_id = 502;
        bad_job.script_sig_len = 1;
        validator->upsertAndPruneJobs(bad_job);

        auto msg = make_share(502, valid_miner_en, job.version, job.ntime, 5);
        auto res = validator->validateShare(
            msg->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res.reason == "invalid-scriptsig-length");
    }

    // Layer 4b: Pre-SegWit Open Mode (template_vout_count == 0) requires minerVoutCount >= 1
    {
        auto pre_segwit_job = job;
        pre_segwit_job.job_id = 503;
        pre_segwit_job.prev_hash.fill(0x22);
        pre_segwit_job.template_vouts.clear();
        pre_segwit_job.template_vout_count = 0;
        pre_segwit_job.total_sats = 5000000000ULL;
        pre_segwit_job.unallocated_sats = 5000000000ULL;
        validator->upsertAndPruneJobs(pre_segwit_job);

        // Zero miner outputs + zero template outputs -> rejected with empty-coinbase-vouts
        auto msg_empty = make_share(503, valid_miner_en, pre_segwit_job.version, pre_segwit_job.ntime, 10);
        auto res_empty = validator->validateShare(
            msg_empty->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_empty.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res_empty.reason == "empty-coinbase-vouts");

        // template_vout_count == 0 with minerVoutCount == 0 and non-empty minerVouts -> unexpected-miner-vouts
        {
            auto msg_unexp = make_share(503, valid_miner_en, pre_segwit_job.version, pre_segwit_job.ntime, 12);
            auto s_unexp = msg_unexp->getRoot<stratum::capnp::StratumMessage>().getSubmitShare();
            const uint8_t junk[4] = {0xde, 0xad, 0xbe, 0xef};
            s_unexp.setMinerVoutCount(0);
            s_unexp.setMinerVouts(capnp::Data::Reader(junk, sizeof(junk)));
            auto res_unexp = validator->validateShare(
                msg_unexp->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
                session_extranonce, easy_target, nullptr, nullptr);
            assert(res_unexp.status == stratum::capnp::ShareStatus::REJECTED);
            assert(res_unexp.reason == "unexpected-miner-vouts");
        }

        // Adding 1 valid P2PKH miner output satisfies templateVoutCount + minerVoutCount >= 1
        auto msg_paid = make_share(503, valid_miner_en, pre_segwit_job.version, pre_segwit_job.ntime, 11);
        auto s_builder = msg_paid->getRoot<stratum::capnp::StratumMessage>().getSubmitShare();
        std::vector<uint8_t> payout(34, 0);
        uint64_t val = 5000000000ULL;
        for (size_t b = 0; b < 8; ++b) {
            payout[b] = static_cast<uint8_t>((val >> (8 * b)) & 0xFF);
        }
        payout[8] = 25;    // CompactSize scriptPubKey length (25 bytes)
        payout[9] = 0x76;  // OP_DUP
        payout[10] = 0xa9; // OP_HASH160
        payout[11] = 0x14; // PUSH 20
        for (size_t b = 0; b < 20; ++b) {
            payout[12 + b] = 0x33;
        }
        payout[32] = 0x88; // OP_EQUALVERIFY
        payout[33] = 0xac; // OP_CHECKSIG
        s_builder.setMinerVoutCount(1);
        s_builder.setMinerVouts(capnp::Data::Reader(payout.data(), payout.size()));
        auto res_paid = validator->validateShare(
            msg_paid->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            session_extranonce, easy_target, nullptr, nullptr);
        assert(res_paid.status == stratum::capnp::ShareStatus::ACCEPTED);
    }

    // Layer 2g: Empty scriptSigHead + 1-byte minerExtranonce in Open Mode -> invalid-scriptsig-length
    {
        auto pre_bip34_job = job;
        pre_bip34_job.job_id = 504;
        pre_bip34_job.prev_hash.fill(0x23);
        pre_bip34_job.script_sig_len = 0;
        pre_bip34_job.script_sig_head.clear();
        pre_bip34_job.script_sig_tail.clear();
        pre_bip34_job.template_graffiti.clear();
        validator->upsertAndPruneJobs(pre_bip34_job);

        const std::vector<uint8_t> one_byte_en = {0x01};
        auto msg_1b = make_share(504, one_byte_en, pre_bip34_job.version, pre_bip34_job.ntime, 13);
        auto res_1b = validator->validateShare(
            msg_1b->getRoot<stratum::capnp::StratumMessage>().getSubmitShare(),
            one_byte_en, easy_target, nullptr, nullptr);
        assert(res_1b.status == stratum::capnp::ShareStatus::REJECTED);
        assert(res_1b.reason == "invalid-scriptsig-length");
    }

    std::cout << "  [PASS] 6-layer protocol share validation & duplicate detection verified." << std::endl;
}

void test_tcp_server_zero_hashrate_inactivity_exemption() {
    std::cout << "[RUN] test_tcp_server_zero_hashrate_inactivity_exemption..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    stratum_local::StratumTcpServer server(3335);
    server.setNetworkTarget(stratum_local::target_from_difficulty(1000.0));
    stratum_local::VardiffConfig vcfg;
    vcfg.target_share_interval_s = 0.2;
    vcfg.vardiff_trigger_interval_s = 1.0;
    vcfg.min_difficulty = 1.0;
    server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(vcfg));
    server.setTimer(&timer);
    server.setInactivityTimeout(1); // 1-second timeout

    // Client A: nominalHashRate = 0 (Observer / proxy)
    auto pipeA = io_context.provider->newTwoWayPipe();
    auto server_promiseA = server.acceptSession(kj::mv(pipeA.ends[0])).eagerlyEvaluate(nullptr);

    // Client B: nominalHashRate > 0 (Miner)
    auto pipeB = io_context.provider->newTwoWayPipe();
    auto server_promiseB = server.acceptSession(kj::mv(pipeB.ends[0])).eagerlyEvaluate(nullptr);

    auto register_client = [&](kj::AsyncIoStream& client, uint64_t hashrate, const char* name) {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity(name);
        req.setNominalHashRate(hashrate);
        req.setUserAgent("TestAgent");

        stratum_local::writeFrame(client, reg_msg).wait(waitScope);

        // Read RegisterResponse
        auto resp_words = stratum_local::readFrame(client).wait(waitScope);
        (void)resp_words;

        // Read SetTarget ONLY if hashrate > 0 (non-mining clients do not receive SetTarget)
        if (hashrate > 0) {
            auto target_words = stratum_local::readFrame(client).wait(waitScope);
            capnp::FlatArrayMessageReader target_reader(target_words);
            auto target_msg = target_reader.getRoot<stratum::capnp::StratumMessage>();
            assert(target_msg.isSetTarget());
        }
    };

    register_client(*pipeA.ends[1], 0, "observer-01");
    register_client(*pipeB.ends[1], 25000000000ULL, "miner-01");

    assert(server.activeClientCount() == 2);

    // 1. Miner (pipeB) receives a Vardiff lifeline SetTarget frame after 1s of silence
    auto lifeline_words = stratum_local::readFrame(*pipeB.ends[1]).wait(waitScope);
    capnp::FlatArrayMessageReader lifeline_reader(lifeline_words);
    auto lifeline_msg = lifeline_reader.getRoot<stratum::capnp::StratumMessage>();
    assert(lifeline_msg.isSetTarget());
    std::cout << "  [PASS] Miner received Vardiff lifeline SetTarget on drought." << std::endl;

    // 2. Silence persists for another interval at minimum difficulty floor: miner disconnects!
    timer.afterDelay(1500 * kj::MILLISECONDS).wait(waitScope);

    // Miner (pipeB) should be timed out and disconnected at diff floor
    // Observer (pipeA, nominalHashRate == 0) should remain connected!
    assert(server.activeClientCount() == 1);
    std::cout << "  [PASS] Observer with nominalHashRate=0 remained connected; miner timed out at diff floor." << std::endl;
}

void test_unix_domain_socket_session() {
    std::cout << "[RUN] test_unix_domain_socket_session..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    std::string sock_path = "/tmp/test_stratum_local_" + std::to_string(getpid()) + ".sock";
    unlink(sock_path.c_str());

    stratum_local::StratumTcpServer server(0);
    assert(server.activeClientCount() == 0);

    auto ep = stratum_local::Endpoint::parse("unix://" + sock_path);
    auto receiver = ep.listen(io_context).wait(waitScope);

    // Accept loop promise
    auto accept_promise = receiver->accept().then([&server](kj::Own<kj::AsyncIoStream> stream) {
        return server.acceptSession(kj::mv(stream));
    }).eagerlyEvaluate(nullptr);

    // Connect client via UNIX domain socket Endpoint
    auto client_stream = ep.connect(io_context).wait(waitScope);

    // Send framed RegisterRequest from client
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("unix_worker");
        req.setNominalHashRate(100e9f);
        req.setUserAgent("unix-test/0.1");

        stratum_local::writeFrame(*client_stream, reg_msg).wait(waitScope);
    }

    // Read RegisterResponse from server
    {
        auto words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isRegisterResponse());
        assert(msg.getRegisterResponse().getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
    }

    // Read SetTarget
    {
        auto words = stratum_local::readFrame(*client_stream).wait(waitScope);

        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isSetTarget());
    }

    assert(server.activeClientCount() == 1);

    // Disconnect and clean up
    client_stream = nullptr;
    unlink(sock_path.c_str());

    std::cout << "  [PASS] UNIX domain socket session established, registered, and validated." << std::endl;
}

void test_zero_hashrate_registration_skips_set_target() {
    std::cout << "[RUN] test_zero_hashrate_registration_skips_set_target..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    stratum_local::StratumTcpServer server(3336);
    auto pipe = io_context.provider->newTwoWayPipe();
    auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);

    // Provide a cached job
    {
        ::capnp::MallocMessageBuilder job_msg;
        auto root = job_msg.initRoot<stratum::capnp::StratumMessage>();
        auto job = root.initMiningJob();
        job.setJobId(101);
        job.setHeight(840000);
        auto words = capnp::messageToFlatArray(job_msg);
        auto bytes = words.asBytes();
        server.setCurrentJob(makeJobBuffer(std::vector<uint8_t>(bytes.begin(), bytes.end())));
    }

    auto& client = *pipe.ends[1];

    // Send RegisterRequest with nominalHashRate = 0
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("proxy-downstream-01");
        req.setNominalHashRate(0);
        req.setUserAgent("DownstreamProxy/1.0");

        stratum_local::writeFrame(client, reg_msg).wait(waitScope);
    }

    // Read RegisterResponse
    {
        auto words = stratum_local::readFrame(client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isRegisterResponse());
        assert(msg.getRegisterResponse().getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(msg.getRegisterResponse().getSessionExtranonce().size() >= 1);
    }

    // Next message MUST be MiningJob directly (SetTarget is skipped for nominalHashRate = 0
    // until a real floor is known).
    {
        auto words = stratum_local::readFrame(client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        assert(msg.getMiningJob().getJobId() == 101);
        std::cout << "  [PASS] Verified nominalHashRate=0 receives MiningJob directly without SetTarget." << std::endl;
    }
}

void test_multi_worker_shared_prefix_slicer() {
    std::cout << "[TEST] Multi-worker shared PrefixSlicer uniqueness..." << std::endl;

    auto ioContext = kj::setupAsyncIo();
    auto& waitScope = ioContext.waitScope;
    auto& network = ioContext.provider->getNetwork();

    auto shared_slicer = std::make_shared<stratum_local::PrefixSlicer>(std::vector<uint8_t>{}, 8, 1, 0);

    stratum_local::StratumServer worker0(0);
    stratum_local::StratumServer worker1(0);
    stratum_local::ServerInitOptions init_opts;
    init_opts.slicer = shared_slicer;
    init_opts.enable_mining_ticker = false;
    stratum_local::init_stratum_server(worker0, init_opts);
    stratum_local::init_stratum_server(worker1, init_opts);

    auto rx0 = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
    auto rx1 = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
    auto port0 = rx0->getPort();
    auto port1 = rx1->getPort();

    auto accept0 = rx0->accept().then([&](kj::Own<kj::AsyncIoStream> s) { return worker0.acceptSession(kj::mv(s)); });
    auto accept1 = rx1->accept().then([&](kj::Own<kj::AsyncIoStream> s) { return worker1.acceptSession(kj::mv(s)); });
    accept0.detach([](kj::Exception&&) {});
    accept1.detach([](kj::Exception&&) {});

    auto client0 = network.parseAddress("127.0.0.1", port0).wait(waitScope)->connect().wait(waitScope);
    auto client1 = network.parseAddress("127.0.0.1", port1).wait(waitScope)->connect().wait(waitScope);

    auto register_and_get_en = [&](kj::AsyncIoStream& stream, const char* name) {
        capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity(name);
        req.setNominalHashRate(0);
        stratum_local::writeFrame(stream, reg_msg).wait(waitScope);

        auto resp_words = stratum_local::readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(resp_words);
        auto resp = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        assert(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        auto en = resp.getSessionExtranonce();
        return std::vector<uint8_t>(en.begin(), en.end());
    };

    auto en0 = register_and_get_en(*client0, "worker0_miner");
    auto en1 = register_and_get_en(*client1, "worker1_miner");
    assert(!en0.empty());
    assert(!en1.empty());
    assert(en0 != en1);
    std::cout << "  [PASS] Multi-worker sessions received distinct sessionExtranonce prefixes." << std::endl;
}

void test_serialized_concurrent_writes() {
    std::cout << "[TEST] Serialized concurrent outbound writes on ClientSession..." << std::endl;

    auto ioContext = kj::setupAsyncIo();
    auto& waitScope = ioContext.waitScope;
    auto& network = ioContext.provider->getNetwork();

    stratum_local::StratumServer server(0);
    auto rx = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
    auto port = rx->getPort();
    auto accept = rx->accept().then([&](kj::Own<kj::AsyncIoStream> s) { return server.acceptSession(kj::mv(s)); });
    accept.detach([](kj::Exception&&) {});

    auto client = network.parseAddress("127.0.0.1", port).wait(waitScope)->connect().wait(waitScope);

    // Register
    {
        capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("burst_miner");
        req.setNominalHashRate(0);
        stratum_local::writeFrame(*client, reg_msg).wait(waitScope);

        auto resp_words = stratum_local::readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(resp_words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().isRegisterResponse());
    }

    // Queue a rapid burst of large jobs and SetTargets concurrently to force overlapping write pressure.
    constexpr uint32_t kBurstJobs = 20;
    for (uint32_t i = 1; i <= kBurstJobs; ++i) {
        capnp::MallocMessageBuilder job_msg(8192); // Pre-size Segment 0 for 32 KiB single-segment job
        auto job = job_msg.initRoot<stratum::capnp::StratumMessage>().initMiningJob();
        job.setJobId(i);
        job.setHeight(840000 + i);
        job.setTxCount(1);
        std::vector<uint8_t> big_vouts(32768, static_cast<uint8_t>(i & 0xff));
        job.setTemplateVouts(capnp::Data::Reader(big_vouts.data(), big_vouts.size()));
        auto words = capnp::messageToFlatArray(job_msg);
        auto bytes = words.asBytes();
        server.queueBroadcast(stratum_local::makeJobBuffer(
            std::vector<uint8_t>(bytes.begin(), bytes.end())));
    }
    server.setTargetForAll(2.0, stratum_local::target_from_difficulty(2.0));
    server.processPendingBroadcasts();

    // Every single frame must arrive intact and in exact FIFO order without interleaving.
    for (uint32_t i = 1; i <= kBurstJobs; ++i) {
        auto words = stratum_local::readFrame(*client).wait(waitScope);
        assert(words.size() * sizeof(capnp::word) > 32768);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        assert(msg.getMiningJob().getJobId() == i);
    }

    {
        auto words = stratum_local::readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().isSetTarget());
    }

    std::cout << "  [PASS] Burst of 20 large MiningJobs + SetTarget delivered in strict FIFO order without corruption." << std::endl;
}

void test_unregistered_session_guards() {
    std::cout << "[TEST] Unregistered session prefix/broadcast/share guards..." << std::endl;

    auto ioContext = kj::setupAsyncIo();
    auto& waitScope = ioContext.waitScope;
    auto& network = ioContext.provider->getNetwork();

    stratum_local::StratumServer server(0);
    bool callback_invoked = false;
    server.setAsyncShareCallback([&](const stratum::capnp::SubmitShare::Reader&,
                                     std::shared_ptr<stratum_local::ClientSession>)
                                     -> kj::Promise<stratum_local::StratumServer::ShareResult> {
        callback_invoked = true;
        return stratum_local::StratumServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt};
    });

    auto rx = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
    auto port = rx->getPort();
    auto accept = rx->accept().then([&](kj::Own<kj::AsyncIoStream> s) { return server.acceptSession(kj::mv(s)); });
    accept.detach([](kj::Exception&&) {});

    auto client = network.parseAddress("127.0.0.1", port).wait(waitScope)->connect().wait(waitScope);
    ioContext.provider->getTimer().afterDelay(20 * kj::MILLISECONDS).wait(waitScope);

    // 1. Unregistered connection must NOT allocate a PrefixSlicer slot.
    assert(server.slicer().active_count() == 0);

    // 2. Broadcast MiningJob must NOT be sent to unregistered sessions.
    {
        capnp::MallocMessageBuilder job_msg;
        auto job = job_msg.initRoot<stratum::capnp::StratumMessage>().initMiningJob();
        job.setJobId(77);
        job.setHeight(840000);
        job.setTxCount(1);
        auto words = capnp::messageToFlatArray(job_msg);
        auto bytes = words.asBytes();
        server.queueBroadcast(stratum_local::makeJobBuffer(
            std::vector<uint8_t>(bytes.begin(), bytes.end())));
        server.processPendingBroadcasts();
    }

    // 3. SubmitShare before RegisterRequest must be rejected with "invalid-session"
    //    and be the very first frame received (proving no MiningJob was leaked).
    {
        capnp::MallocMessageBuilder sub_msg;
        auto sh = sub_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sh.setShareId(9);
        sh.setJobId(77);
        sh.setNonce(1);
        sh.setNtime(1700000000);
        sh.setVersion(0x20000000);
        sh.setCoinbaseWeightNeed(800);
        uint8_t en[2] = {0x00, 0x01};
        sh.setMinerExtranonce(capnp::Data::Reader(en, sizeof(en)));
        stratum_local::writeFrame(*client, sub_msg).wait(waitScope);

        auto resp_words = stratum_local::readFrame(*client).wait(waitScope);
        capnp::FlatArrayMessageReader reader(resp_words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isShareResponse());
        auto sr = msg.getShareResponse();
        assert(sr.getShareId() == 9);
        assert(sr.getJobId() == 77);
        assert(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        assert(std::string(sr.getReason().cStr()) == "invalid-session");
        assert(!callback_invoked);
    }

    assert(server.slicer().active_count() == 0);
    std::cout << "  [PASS] Unregistered session blocked from slots, broadcasts, and shares." << std::endl;
}

static void test_invalid_frames_close_connection() {
    std::cout << "[RUN] test_invalid_frames_close_connection..." << std::endl;
    auto ioContext = kj::setupAsyncIo();
    auto& waitScope = ioContext.waitScope;

    auto send_and_expect_close = [&](std::vector<uint8_t> payload) {
        stratum_local::StratumServer server(0);
        auto pipe = ioContext.provider->newTwoWayPipe();
        auto server_promise = server.acceptSession(kj::mv(pipe.ends[0])).eagerlyEvaluate(nullptr);
        auto& client = pipe.ends[1];

        client->write(payload.data(), payload.size()).wait(waitScope);

        // Server must close the connection (EOF or RST if it failed closed on the 8-byte header).
        uint8_t probe = 0;
        bool closed = false;
        try {
            size_t n = client->tryRead(&probe, 1, 1).wait(waitScope);
            closed = (n == 0);
        } catch (const kj::Exception& e) {
            closed = (e.getType() == kj::Exception::Type::DISCONNECTED);
        }
        assert(closed);
        server_promise.wait(waitScope);
    };

    auto serialize = [](capnp::MallocMessageBuilder& msg) -> std::vector<uint8_t> {
        auto words = capnp::messageToFlatArray(msg);
        auto bytes = words.asBytes();
        return std::vector<uint8_t>(bytes.begin(), bytes.end());
    };

    // 1. SubmitShare with coinbaseWeightNeed == 0
    {
        capnp::MallocMessageBuilder msg;
        auto sh = msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sh.setShareId(1);
        sh.setJobId(1);
        sh.setCoinbaseWeightNeed(0);
        send_and_expect_close(serialize(msg));
    }

    // 2. SubmitShare with coinbaseWeightNeed > 4,000,000
    {
        capnp::MallocMessageBuilder msg;
        auto sh = msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sh.setShareId(2);
        sh.setJobId(1);
        sh.setCoinbaseWeightNeed(4000001);
        send_and_expect_close(serialize(msg));
    }

    // 3. Unexpected server-only message type from client (SetTarget)
    {
        capnp::MallocMessageBuilder msg;
        auto st = msg.initRoot<stratum::capnp::StratumMessage>().initSetTarget();
        std::array<uint8_t, 32> t{};
        t[31] = 0xff;
        st.setTarget(capnp::Data::Reader(t.data(), t.size()));
        send_and_expect_close(serialize(msg));
    }

    // 4. Unknown StratumMessage union discriminant (tamper tag word to 99)
    {
        capnp::MallocMessageBuilder msg;
        msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        auto bytes = serialize(msg);
        // Segment 0 starts at byte 8 (after 8-byte segment table), root struct pointer at bytes 8..15,
        // root data section starts at byte 16; union discriminant is the first uint16_t (bytes 16..17).
        assert(bytes.size() >= 18);
        uint16_t bad_tag = 99;
        std::memcpy(bytes.data() + 16, &bad_tag, sizeof(bad_tag));
        send_and_expect_close(std::move(bytes));
    }

    // 5. Multi-segment Cap'n Proto frame (BIP §1.1 prohibits > 1 segment)
    {
        capnp::MallocMessageBuilder msg(2, capnp::AllocationStrategy::FIXED_SIZE);
        auto req = msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("multi-segment-client-identity-exceeding-two-words");
        req.setUserAgent("multi-segment-client-agent-exceeding-two-words");
        assert(msg.getSegmentsForOutput().size() > 1);
        send_and_expect_close(serialize(msg));
    }

    std::cout << "  [PASS] Invalid frames, bad coinbaseWeightNeed, unexpected types, unknown union tags, and multi-segment streams close TCP connections." << std::endl;
}

void test_validator_outage_clear_and_hard_expiry() {
    std::cout << "[RUN] test_validator_outage_clear_and_hard_expiry..." << std::endl;

    stratum_local::StratumValidator validator;
    validator.setEnabled(true);
    validator.setMaxJobAge(std::chrono::seconds(60));

    stratum_local::MiningJobData job;
    job.job_id = 77;
    job.prev_hash.fill(0x42);
    job.nbits = 0x1d00ffff;
    job.ntime = 1700000000;
    job.created_at = std::chrono::steady_clock::now();
    validator.upsertAndPruneJobs(job);
    assert(validator.getJob(77).has_value());

    // 1. clearJobs() immediately purges active jobs so shares reject as stale-job
    validator.clearJobs();
    assert(!validator.getJob(77).has_value());

    ::capnp::MallocMessageBuilder share_msg;
    auto share = share_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
    share.setJobId(77);
    share.setShareId(1);
    std::array<uint8_t, 32> easy_target{};
    easy_target.fill(0xff);
    auto res1 = validator.validateShare(share.asReader(), {}, easy_target, nullptr, nullptr);
    assert(res1.status == stratum::capnp::ShareStatus::STALE);
    assert(res1.reason == "stale-job");

    // 2. Hard max job age rejects even the latest job if created_at exceeds max_job_age
    stratum_local::MiningJobData aged_job = job;
    aged_job.job_id = 78;
    aged_job.created_at = std::chrono::steady_clock::now() - std::chrono::seconds(120);
    validator.upsertAndPruneJobs(aged_job);
    assert(validator.getJob(78).has_value());

    share.setJobId(78);
    auto res2 = validator.validateShare(share.asReader(), {}, easy_target, nullptr, nullptr);
    assert(res2.status == stratum::capnp::ShareStatus::STALE);
    assert(res2.reason == "stale-job");

    // 3. Same-tip retention starts when a job is superseded, not from created_at.
    validator.clearJobs();
    stratum_local::MiningJobData old_active = job;
    old_active.job_id = 80;
    old_active.created_at = std::chrono::steady_clock::now() - std::chrono::seconds(50);
    validator.upsertAndPruneJobs(old_active, std::chrono::seconds(2));

    stratum_local::MiningJobData newer_same_tip = job;
    newer_same_tip.job_id = 81;
    newer_same_tip.created_at = std::chrono::steady_clock::now();
    validator.upsertAndPruneJobs(newer_same_tip, std::chrono::seconds(2));
    assert(validator.getJob(80).has_value());
    assert(validator.getJob(81).has_value());

    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    stratum_local::MiningJobData third_same_tip = job;
    third_same_tip.job_id = 82;
    third_same_tip.created_at = std::chrono::steady_clock::now();
    validator.upsertAndPruneJobs(third_same_tip, std::chrono::seconds(0));
    assert(!validator.getJob(80).has_value());
    assert(validator.getJob(81).has_value());
    assert(validator.getJob(82).has_value());

    // 4. Optional max_ntime ceiling rejects rolled timestamps past nBits validity window
    validator.clearJobs();
    const uint32_t now_u32 = static_cast<uint32_t>(std::time(nullptr));
    stratum_local::MiningJobData capped_job = job;
    capped_job.job_id = 79;
    capped_job.ntime = now_u32;
    capped_job.max_ntime = now_u32 + 60;
    capped_job.created_at = std::chrono::steady_clock::now();
    capped_job.script_sig_head = {0x03, 0x20, 0xd1, 0x0c};
    validator.upsertAndPruneJobs(capped_job);

    ::capnp::MallocMessageBuilder cap_msg;
    auto cap_share = cap_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
    cap_share.setJobId(79);
    cap_share.setShareId(2);
    const kj::byte cap_en[1] = {0x01};
    cap_share.setMinerExtranonce(kj::arrayPtr(cap_en, sizeof(cap_en)));
    cap_share.setNtime(now_u32 + 61);
    auto res3 = validator.validateShare(cap_share.asReader(), {}, easy_target, nullptr, nullptr);
    assert(res3.status == stratum::capnp::ShareStatus::REJECTED);
    assert(res3.reason == "time-too-new");

    cap_share.setNtime(now_u32 + 60);
    auto res4 = validator.validateShare(cap_share.asReader(), {}, easy_target, nullptr, nullptr);
    assert(res4.reason != "time-too-new");

    std::cout << "  [PASS] StratumValidator clearJobs(), hard max job age, supersession retention, and max_ntime verified." << std::endl;
}

void test_upstream_connection_silence_watchdog() {
    std::cout << "[RUN] test_upstream_connection_silence_watchdog..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    auto& timer = io_context.provider->getTimer();

    auto ep = stratum_local::Endpoint::parse("inproc://watchdog-silence-test");
    auto receiver = ep.listen(io_context).wait(waitScope);

    // Silent server: accepts connections and keeps the stream open without sending anything.
    std::vector<kj::Own<kj::AsyncIoStream>> server_streams;
    kj::Function<kj::Promise<void>()> accept_loop;
    accept_loop = [&]() -> kj::Promise<void> {
        return receiver->accept().then([&](kj::Own<kj::AsyncIoStream> s) {
            server_streams.push_back(kj::mv(s));
            return accept_loop();
        });
    };
    auto accept_task = accept_loop().eagerlyEvaluate([](kj::Exception&&) {});

    // 1. Silent upstream triggers watchdog disconnect
    {
        int disconnects = 0;
        bool saw_was_connected = false;
        stratum_local::UpstreamConnection conn(
            io_context,
            ep,
            stratum_local::UpstreamConnection::Callbacks{
                .display_name = []() { return "silent-peer"; },
                .on_connect = [](kj::AsyncIoStream&) { return kj::READY_NOW; },
                .read_loop = [](kj::AsyncIoStream& stream) {
                    auto buf = kj::heapArray<uint8_t>(64);
                    auto ptr = buf.begin();
                    return stream.read(ptr, 1, 64)
                        .attach(kj::mv(buf))
                        .then([](size_t) {});
                },
                .on_disconnect = [&](bool was_connected) {
                    ++disconnects;
                    if (was_connected) {
                        saw_was_connected = true;
                    }
                },
            },
            50 * kj::MILLISECONDS,
            150 * kj::MILLISECONDS);

        conn.start();
        timer.afterDelay(320 * kj::MILLISECONDS).wait(waitScope);
        conn.stop();

        assert(disconnects >= 1);
        assert(saw_was_connected);
    }

    // 2. Active upstream calling notifyActivity() stays connected past the watchdog timeout
    {
        int mid_run_disconnects = 0;
        bool stopping = false;
        stratum_local::UpstreamConnection conn(
            io_context,
            ep,
            stratum_local::UpstreamConnection::Callbacks{
                .display_name = []() { return "active-peer"; },
                .on_connect = [](kj::AsyncIoStream&) { return kj::READY_NOW; },
                .read_loop = [](kj::AsyncIoStream& stream) {
                    auto buf = kj::heapArray<uint8_t>(64);
                    auto ptr = buf.begin();
                    return stream.read(ptr, 1, 64)
                        .attach(kj::mv(buf))
                        .then([](size_t) {});
                },
                .on_disconnect = [&](bool was_connected) {
                    if (!stopping && was_connected) {
                        ++mid_run_disconnects;
                    }
                },
            },
            50 * kj::MILLISECONDS,
            180 * kj::MILLISECONDS);

        conn.start();
        for (int i = 0; i < 4; ++i) {
            timer.afterDelay(80 * kj::MILLISECONDS).wait(waitScope);
            conn.notifyActivity();
        }
        assert(conn.isConnected());
        assert(mid_run_disconnects == 0);
        stopping = true;
        conn.stop();
    }

    accept_task = kj::READY_NOW;
    server_streams.clear();
    receiver = nullptr;

    std::cout << "  [PASS] UpstreamConnection read-silence watchdog disconnects silent peers and preserves active peers." << std::endl;
}

void test_connection_cap_and_from_hex() {
    std::cout << "[RUN] test_connection_cap_and_from_hex..." << std::endl;

    // 1. Strict non-throwing from_hex validation
    assert(stratum_local::from_hex(" f").empty());
    assert(stratum_local::from_hex("+f").empty());
    assert(stratum_local::from_hex("-1").empty());
    assert(stratum_local::from_hex("zz").empty());
    assert(stratum_local::from_hex("0").empty());
    auto ok = stratum_local::from_hex("0a1B");
    assert(ok.size() == 2 && ok[0] == 0x0a && ok[1] == 0x1b);

    // 1b. Duplicate filter: a share on another tip must not reopen a replay window,
    // and one generation rollover must not forget recent shares.
    {
        stratum_local::DuplicateShareFilter filter(2);
        std::array<uint8_t, 32> a{}, b{}, c{};
        a[0] = 1; b[0] = 2; c[0] = 3;
        assert(filter.checkAndInsert(a));
        assert(filter.checkAndInsert(b));
        assert(filter.checkAndInsert(c)); // rolls the generation
        assert(!filter.checkAndInsert(a));
        assert(!filter.checkAndInsert(b));
        assert(!filter.checkAndInsert(c));
    }

    // 1c. Rate-limited logger helper fires immediately once, then suppresses within the window.
    {
        std::atomic<int64_t> last_warn{-1};
        assert(stratum_local::should_log_rate_limited(last_warn, 60));
        assert(!stratum_local::should_log_rate_limited(last_warn, 60));
    }

    // 2. Hard connection cap drops excess idle connections without killing the listener
    auto io_context = kj::setupAsyncIo();
    auto& wait_scope = io_context.waitScope;
    stratum_local::StratumServer server(0);
    server.setTimer(&io_context.provider->getTimer());
    server.setMaxConnections(2);

    auto pipe1 = io_context.provider->newTwoWayPipe();
    auto pipe2 = io_context.provider->newTwoWayPipe();
    auto pipe3 = io_context.provider->newTwoWayPipe();

    auto t1 = server.acceptSession(kj::mv(pipe1.ends[0])).eagerlyEvaluate([](kj::Exception&&) {});
    auto t2 = server.acceptSession(kj::mv(pipe2.ends[0])).eagerlyEvaluate([](kj::Exception&&) {});
    // 3rd connection exceeds cap=2 and must be dropped immediately
    server.acceptSession(kj::mv(pipe3.ends[0])).wait(wait_scope);
    uint8_t probe = 0;
    assert(pipe3.ends[1]->tryRead(&probe, 1, 1).wait(wait_scope) == 0);

    // Closing one of the first two frees a slot for a new connection
    pipe1.ends[1] = nullptr;
    io_context.provider->getTimer().afterDelay(20 * kj::MILLISECONDS).wait(wait_scope);
    auto pipe4 = io_context.provider->newTwoWayPipe();
    auto t4 = server.acceptSession(kj::mv(pipe4.ends[0])).eagerlyEvaluate([](kj::Exception&&) {});
    pipe2.ends[1] = nullptr;
    pipe4.ends[1] = nullptr;
    io_context.provider->getTimer().afterDelay(20 * kj::MILLISECONDS).wait(wait_scope);
    t1 = kj::READY_NOW;
    t2 = kj::READY_NOW;
    t4 = kj::READY_NOW;
    std::cout << "  [PASS] Connection cap and strict from_hex verified." << std::endl;
}

int main() {
    test_tcp_server_lifecycle();
    test_tcp_server_hashrate_cap();
    test_stratum_server_6_layer_validation();
    test_tcp_server_zero_hashrate_inactivity_exemption();
    test_unix_domain_socket_session();
    test_zero_hashrate_registration_skips_set_target();
    test_multi_worker_shared_prefix_slicer();
    test_serialized_concurrent_writes();
    test_unregistered_session_guards();
    test_invalid_frames_close_connection();
    test_validator_outage_clear_and_hard_expiry();
    test_upstream_connection_silence_watchdog();
    test_connection_cap_and_from_hex();
    std::cout << "[SUCCESS] test_tcp_server completed successfully." << std::endl;
    return 0;
}
