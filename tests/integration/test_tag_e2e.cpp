#include "stratum-local/tag/stratum_tag.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/validator.h"
#include "stratum-local/framing.h"
#include "stratum-local/common.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

using stratum_local::makeJobBuffer;
using stratum_local::writeFrame;
using stratum_local::readFrame;
using stratum_local::runServerAcceptLoop;

stratum_local::MiningJobData make_upstream_job_data(
    uint32_t job_id,
    uint64_t total_sats,
    uint64_t server_payout_sats,
    uint32_t weight_budget_wu = 4000) {

    stratum_local::MiningJobData job;
    job.job_id = job_id;
    job.height = 840100;
    job.version = 0x20000000;
    job.version_rolling_mask = 0x1fffffe0;
    job.prev_hash.fill(0x44);
    job.nbits = 0x207fffff;
    job.ntime = 1700000000;
    job.total_sats = total_sats;
    job.unallocated_sats = (total_sats > server_payout_sats) ? (total_sats - server_payout_sats) : 0;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xfffffffe;
    job.coinbase_lock_time = 840099;
    job.tx_count = 1;
    job.graffiti_budget = 32;
    job.script_sig_len = 0;
    job.coinbase_weight_budget = weight_budget_wu;
    job.root_context.emplace().max_coinbase_weight = 8000 - stratum_local::kCoinbaseEnvelopeWeightWu;

    job.script_sig_head = stratum_local::encode_bip34_height(840100);
    job.script_sig_head.push_back(0x53);
    job.script_sig_head.push_back(0x4c);
    job.script_sig_head.push_back(0xff);

    if (server_payout_sats > 0) {
        std::vector<uint8_t> spk(22, 0x22);
        spk[0] = 0x00;
        spk[1] = 0x14;
        uint8_t buf[64];
        size_t len = build_coinbase_output(buf, sizeof(buf), server_payout_sats, spk.data(), spk.size());
        job.template_vouts.insert(job.template_vouts.end(), buf, buf + len);
        job.template_vout_count++;
    }

    // SegWit commitment output (must remain last)
    std::vector<uint8_t> segwit_script = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    segwit_script.resize(38, 0xaa);
    uint8_t segwit_buf[128];
    size_t segwit_len = build_coinbase_output(
        segwit_buf, sizeof(segwit_buf), 0, segwit_script.data(), segwit_script.size());
    job.template_vouts.insert(job.template_vouts.end(), segwit_buf, segwit_buf + segwit_len);
    job.template_vout_count++;

    return job;
}

uint32_t mine_valid_nonce(
    const stratum_local::MiningJobData& job,
    std::span<const uint8_t> full_extranonce,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    const std::array<uint8_t, 32>& target) {

    auto cb_tx = stratum_local::assemble_legacy_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        full_extranonce,
        job.template_graffiti,
        {},
        miner_vouts,
        miner_vout_count,
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time);
    auto cb_txid = stratum_local::sha256d(cb_tx);
    auto merkle_root = stratum_local::fold_merkle_root(cb_txid, job.merkle_path);
    auto header = stratum_local::assemble_block_header(
        job.version, job.prev_hash, merkle_root, job.ntime, job.nbits, 0);

    for (uint32_t nonce = 0;; ++nonce) {
        header[76] = static_cast<uint8_t>(nonce & 0xff);
        header[77] = static_cast<uint8_t>((nonce >> 8) & 0xff);
        header[78] = static_cast<uint8_t>((nonce >> 16) & 0xff);
        header[79] = static_cast<uint8_t>((nonce >> 24) & 0xff);
        auto hash = stratum_local::sha256d(header);
        if (stratum_local::check_target(hash, target)) {
            return nonce;
        }
    }
}

void register_miner(
    kj::AsyncIoStream& stream,
    kj::WaitScope& waitScope,
    std::vector<uint8_t>& out_session_extranonce,
    std::array<uint8_t, 32>& out_target,
    stratum_local::MiningJobData& out_job) {

    ::capnp::MallocMessageBuilder reg_msg;
    auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
    auto req = root.initRegisterRequest();
    req.setUserIdentity("test-miner");
    req.setUserAgent("test-miner/0.1");
    req.setNominalHashRate(1000000);
    writeFrame(stream, reg_msg).wait(waitScope);

    bool got_reg = false;
    bool got_target = false;
    bool got_job = false;
    while (!got_reg || !got_target || !got_job) {
        auto frame = readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(frame);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isRegisterResponse()) {
            auto rr = msg.getRegisterResponse();
            assert(rr.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
            auto en = rr.getSessionExtranonce();
            out_session_extranonce.assign(en.begin(), en.end());
            got_reg = true;
        } else if (msg.isSetTarget()) {
            auto t = msg.getSetTarget().getTarget();
            assert(t.size() == 32);
            std::memcpy(out_target.data(), t.begin(), 32);
            got_target = true;
        } else if (msg.isMiningJob()) {
            stratum_local::unpack_mining_job(msg.getMiningJob(), out_job);
            got_job = true;
        }
    }
}

stratum::capnp::ShareStatus submit_and_read_response(
    kj::AsyncIoStream& stream,
    kj::WaitScope& waitScope,
    uint8_t share_id,
    const stratum_local::MiningJobData& job,
    const std::vector<uint8_t>& miner_extranonce,
    const std::vector<uint8_t>& miner_vouts,
    uint16_t miner_vout_count,
    uint32_t nonce,
    std::string& out_reason) {

    auto cb_tx = stratum_local::assemble_legacy_coinbase(
        job.coinbase_version,
        job.script_sig_head,
        job.script_sig_tail,
        miner_extranonce,
        job.template_graffiti,
        {},
        miner_vouts,
        miner_vout_count,
        job.template_vouts,
        job.template_vout_count,
        job.coinbase_sequence,
        job.coinbase_lock_time);
    std::array<uint8_t, 32> witness_reserved{};
    uint32_t need_wu = static_cast<uint32_t>(
        stratum_local::compute_coinbase_weight(cb_tx.size(), witness_reserved));

    ::capnp::MallocMessageBuilder msg;
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto sh = root.initSubmitShare();
    sh.setShareId(share_id);
    sh.setJobId(job.job_id);
    sh.setTargetId(1);
    sh.setNonce(nonce);
    sh.setNtime(job.ntime);
    sh.setVersion(job.version);
    sh.setMinerExtranonce(capnp::Data::Reader(miner_extranonce.data(), miner_extranonce.size()));
    sh.setMinerVoutCount(miner_vout_count);
    if (!miner_vouts.empty()) {
        sh.setMinerVouts(capnp::Data::Reader(miner_vouts.data(), miner_vouts.size()));
    }
    sh.setCoinbaseWeightNeed(need_wu);
    writeFrame(stream, msg).wait(waitScope);

    while (true) {
        auto frame = readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(frame);
        auto resp = reader.getRoot<stratum::capnp::StratumMessage>();
        if (resp.isShareResponse()) {
            auto sr = resp.getShareResponse();
            assert(sr.getShareId() == share_id);
            out_reason = sr.getReason().cStr();
            return sr.getStatus();
        }
    }
}

} // namespace

// Test 1: Server-managed payouts (unallocatedSats == 0) + static text & hex OP_RETURN
// Validated end-to-end against real StratumValidator on upstream!
void test_tag_server_managed_payouts_e2e() {
    std::cout << "[RUN] test_tag_server_managed_payouts_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29860;
    const uint16_t tag_port = 29861;

    stratum_local::StratumTcpServer node_server(node_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    node_server.setNetworkTarget(easy_target);
    stratum_local::VardiffConfig easy_vcfg;
    easy_vcfg.min_difficulty = 1e-12;
    easy_vcfg.initial_difficulty = 1e-12;
    easy_vcfg.target_share_interval_s = 0.0;
    easy_vcfg.min_shares_for_retarget = 100;
    auto node_vardiff = std::make_shared<stratum_local::VardiffEngine>(easy_vcfg);
    node_server.setVardiffEngine(node_vardiff);

    auto validator = std::make_shared<stratum_local::StratumValidator>();
    validator->setAllowUnallocated(false);
    validator->setAllowNonStandardPayouts(false);

    const uint64_t total_sats = 312500000ULL;
    auto up_job = make_upstream_job_data(1, total_sats, total_sats, 4000); // unallocatedSats = 0
    validator->upsertAndPruneJobs(up_job);
    node_server.setCurrentJob(makeJobBuffer(stratum_local::serialize_mining_job(up_job)));

    bool upstream_accepted = false;
    uint16_t upstream_vout_count = 0;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession> sess) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        auto vres = validator->validateShare(
            share, sess->session_extranonce, easy_target, &sess->vardiff_state, node_vardiff, 0, sess.get());
        if (vres.status == stratum::capnp::ShareStatus::ACCEPTED) {
            upstream_accepted = true;
            upstream_vout_count = share.getMinerVoutCount();
        }
        return stratum_local::StratumTcpServer::ShareResult{vres.status, vres.reason, false, std::nullopt};
    });

    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();
    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    stratum_local::TagConfig tag_cfg;
    tag_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    tag_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(tag_port));
    tag_cfg.vardiff = easy_vcfg;
    std::string text_tag = "StratumLocal";
    tag_cfg.payloads.emplace_back(text_tag.begin(), text_tag.end());
    tag_cfg.payloads.push_back({0xca, 0xfe, 0xba, 0xbe});

    auto tag = std::make_unique<stratum_local::StratumTag>(io_context, tag_cfg);
    tag->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(tag->isUpstreamConnected());

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", tag_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);

    std::vector<uint8_t> session_en;
    std::array<uint8_t, 32> miner_target{};
    stratum_local::MiningJobData down_job;
    register_miner(*miner, waitScope, session_en, miner_target, down_job);

    // Downstream job has base(2) + 2 OP_RETURN = 4 outputs, unallocatedSats == 0
    assert(down_job.template_vout_count == 4);
    assert(down_job.unallocated_sats == 0);

    std::vector<uint8_t> expected_txout1, expected_txout2;
    std::string err;
    assert(stratum_local::build_op_return_txout(tag_cfg.payloads[0], false, expected_txout1, err));
    assert(stratum_local::build_op_return_txout(tag_cfg.payloads[1], false, expected_txout2, err));
    const size_t expected_tag_bytes = expected_txout1.size() + expected_txout2.size();
    // Deducts upstream 1-byte sessionExtranonce (4 WU) plus the two injected OP_RETURN outputs.
    assert(down_job.coinbase_weight_budget == 4000 - 4 - expected_tag_bytes * 4);
    assert(down_job.template_vouts.size() == expected_tag_bytes + up_job.template_vouts.size());
    assert(std::equal(expected_txout1.begin(), expected_txout1.end(), down_job.template_vouts.begin()));
    assert(std::equal(expected_txout2.begin(), expected_txout2.end(),
                      down_job.template_vouts.begin() + static_cast<std::ptrdiff_t>(expected_txout1.size())));

    std::vector<uint8_t> miner_en = session_en;
    miner_en.push_back(0x01);
    const auto regtest_target = stratum_local::target_from_nbits(down_job.nbits);
    uint32_t nonce = mine_valid_nonce(down_job, miner_en, {}, 0, regtest_target);

    std::string reason;
    auto status = submit_and_read_response(*miner, waitScope, 1, down_job, miner_en, {}, 0, nonce, reason);
    assert(status == stratum::capnp::ShareStatus::ACCEPTED);
    assert(upstream_accepted);
    assert(upstream_vout_count == 2);

    tag->stop();
    std::cout << "[PASS] test_tag_server_managed_payouts_e2e" << std::endl;
}

// Test 2: Miner-managed payouts (unallocatedSats > 0) + dynamic watched file reload
// Verifies associative composition (V_miner || V_tag || T_up) AND in-flight share survival across reload!
void test_tag_dynamic_file_and_miner_vouts_e2e() {
    std::cout << "[RUN] test_tag_dynamic_file_and_miner_vouts_e2e..." << std::endl;

    const std::string tag_file = "/tmp/test_sl_tag_e2e.txt";
    {
        std::ofstream out(tag_file);
        out << "hex:0102030405060708\n";
    }

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29862;
    const uint16_t tag_port = 29863;

    stratum_local::StratumTcpServer node_server(node_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    node_server.setNetworkTarget(easy_target);
    stratum_local::VardiffConfig easy_vcfg;
    easy_vcfg.min_difficulty = 1e-12;
    easy_vcfg.initial_difficulty = 1e-12;
    easy_vcfg.target_share_interval_s = 0.0;
    easy_vcfg.min_shares_for_retarget = 100;
    auto node_vardiff = std::make_shared<stratum_local::VardiffEngine>(easy_vcfg);
    node_server.setVardiffEngine(node_vardiff);

    auto validator = std::make_shared<stratum_local::StratumValidator>();
    validator->setAllowUnallocated(false);
    validator->setAllowNonStandardPayouts(false);

    const uint64_t total_sats = 312500000ULL;
    auto up_job = make_upstream_job_data(10, total_sats, 0, 4000); // 100% unallocated for miner
    validator->upsertAndPruneJobs(up_job);
    node_server.setCurrentJob(makeJobBuffer(stratum_local::serialize_mining_job(up_job)));

    int upstream_accepted_count = 0;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession> sess) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        auto vres = validator->validateShare(
            share, sess->session_extranonce, easy_target, &sess->vardiff_state, node_vardiff, 0, sess.get());
        if (vres.status == stratum::capnp::ShareStatus::ACCEPTED) {
            assert(share.getMinerVoutCount() == 2); // 1 miner payout + 1 OP_RETURN
            upstream_accepted_count++;
        }
        return stratum_local::StratumTcpServer::ShareResult{vres.status, vres.reason, false, std::nullopt};
    });

    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();
    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    stratum_local::TagConfig tag_cfg;
    tag_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    tag_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(tag_port));
    tag_cfg.vardiff = easy_vcfg;
    tag_cfg.payload_file = tag_file;
    tag_cfg.poll_interval_ms = 50;

    auto tag = std::make_unique<stratum_local::StratumTag>(io_context, tag_cfg);
    tag->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(tag->isUpstreamConnected());

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", tag_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);

    std::vector<uint8_t> session_en;
    std::array<uint8_t, 32> miner_target{};
    stratum_local::MiningJobData job1;
    register_miner(*miner, waitScope, session_en, miner_target, job1);
    assert(job1.template_vout_count == 2); // 1 OP_RETURN + 1 SegWit commitment
    assert(job1.unallocated_sats == total_sats);

    // Update the watched file -> triggers automatic re-synthesis & broadcast of job2
    {
        std::ofstream out(tag_file);
        out << "hex:ffeeddccbbaa99887766\n";
    }

    stratum_local::MiningJobData job2;
    {
        auto frame = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(frame);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        stratum_local::unpack_mining_job(msg.getMiningJob(), job2);
    }
    assert(job2.job_id != job1.job_id);
    assert(job2.template_vout_count == 2);
    assert(job2.template_vouts != job1.template_vouts);

    // Build a miner payout TxOut claiming 100% of unallocated_sats
    std::vector<uint8_t> miner_spk(22, 0x77);
    miner_spk[0] = 0x00;
    miner_spk[1] = 0x14;
    uint8_t miner_vout_buf[64];
    size_t miner_vout_len = build_coinbase_output(
        miner_vout_buf, sizeof(miner_vout_buf), total_sats, miner_spk.data(), miner_spk.size());
    std::vector<uint8_t> miner_vouts(miner_vout_buf, miner_vout_buf + miner_vout_len);

    // 1. Submit in-flight share for OLD job1 -> still accepted with old OP_RETURN!
    const auto regtest_target = stratum_local::target_from_nbits(job1.nbits);
    std::vector<uint8_t> en1 = session_en;
    en1.push_back(0x11);
    uint32_t nonce1 = mine_valid_nonce(job1, en1, miner_vouts, 1, regtest_target);
    std::string reason;
    assert(submit_and_read_response(*miner, waitScope, 1, job1, en1, miner_vouts, 1, nonce1, reason)
           == stratum::capnp::ShareStatus::ACCEPTED);

    // 2. Submit share for NEW job2 -> accepted with new OP_RETURN!
    std::vector<uint8_t> en2 = session_en;
    en2.push_back(0x22);
    uint32_t nonce2 = mine_valid_nonce(job2, en2, miner_vouts, 1, regtest_target);
    assert(submit_and_read_response(*miner, waitScope, 2, job2, en2, miner_vouts, 1, nonce2, reason)
           == stratum::capnp::ShareStatus::ACCEPTED);

    assert(upstream_accepted_count == 2);

    tag->stop();
    std::remove(tag_file.c_str());
    std::cout << "[PASS] test_tag_dynamic_file_and_miner_vouts_e2e" << std::endl;
}

// Test 3: coinbaseWeightBudget == 0 guard, miner claim reserve when unallocatedSats > 0,
// and clean cancellation of filePollLoop() on destruction.
void test_tag_budget_guards_and_poll_cancellation_e2e() {
    std::cout << "[RUN] test_tag_budget_guards_and_poll_cancellation_e2e..." << std::endl;

    const std::string tag_file = "/tmp/test_sl_tag_cancel_e2e.txt";
    {
        std::ofstream out(tag_file);
        out << "StratumLocal\n";
    }

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29864;
    const uint16_t tag_port = 29865;

    stratum_local::StratumTcpServer node_server(node_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    node_server.setNetworkTarget(easy_target);
    stratum_local::VardiffConfig easy_vcfg;
    easy_vcfg.min_difficulty = 1e-12;
    easy_vcfg.initial_difficulty = 1e-12;
    easy_vcfg.target_share_interval_s = 0.0;
    easy_vcfg.min_shares_for_retarget = 100;
    auto node_vardiff = std::make_shared<stratum_local::VardiffEngine>(easy_vcfg);
    node_server.setVardiffEngine(node_vardiff);

    const uint64_t total_sats = 312500000ULL;
    // Job 1: server-managed payouts (unallocatedSats == 0), coinbaseWeightBudget == 0
    auto zero_budget_job = make_upstream_job_data(20, total_sats, total_sats, 0);
    node_server.setCurrentJob(makeJobBuffer(stratum_local::serialize_mining_job(zero_budget_job)));

    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();
    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    stratum_local::TagConfig tag_cfg;
    tag_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    tag_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(tag_port));
    tag_cfg.vardiff = easy_vcfg;
    tag_cfg.payload_file = tag_file;
    tag_cfg.poll_interval_ms = 50;

    auto tag = std::make_unique<stratum_local::StratumTag>(io_context, tag_cfg);
    tag->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(tag->isUpstreamConnected());

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", tag_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);

    std::vector<uint8_t> session_en;
    std::array<uint8_t, 32> miner_target{};
    stratum_local::MiningJobData down_zero_job;
    register_miner(*miner, waitScope, session_en, miner_target, down_zero_job);

    // Must NOT inject OP_RETURN when upstream coinbaseWeightBudget == 0
    assert(down_zero_job.template_vout_count == zero_budget_job.template_vout_count);
    assert(down_zero_job.template_vouts == zero_budget_job.template_vouts);
    assert(down_zero_job.coinbase_weight_budget == 0);

    // Job 2: unallocatedSats > 0 with budget 260 WU (enough for 92 WU OP_RETURN alone,
    // but NOT enough to also leave 244 WU miner claim reserve).
    auto tight_job = make_upstream_job_data(21, total_sats, 0, 260);
    auto tight_buf = makeJobBuffer(stratum_local::serialize_mining_job(tight_job));
    node_server.setCurrentJob(tight_buf);
    node_server.queueBroadcast(tight_buf);
    node_server.processPendingBroadcasts();

    stratum_local::MiningJobData down_tight_job;
    {
        auto frame = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(frame);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        stratum_local::unpack_mining_job(msg.getMiningJob(), down_tight_job);
    }
    // Must pass through without OP_RETURN injection so miner keeps its claim headroom
    assert(down_tight_job.template_vout_count == tight_job.template_vout_count);
    assert(down_tight_job.template_vouts == tight_job.template_vouts);
    assert(down_tight_job.coinbase_weight_budget == 260 - 4); // only upstream 1B extranonce deducted

    // Destroy StratumTag while filePollLoop timer is armed and spin past poll_interval_ms
    // to verify kj::TaskSet cancels the timer cleanly (no UAF).
    tag.reset();
    io_context.provider->getTimer().afterDelay(120 * kj::MILLISECONDS).wait(waitScope);

    std::remove(tag_file.c_str());
    std::cout << "[PASS] test_tag_budget_guards_and_poll_cancellation_e2e" << std::endl;
}

int main() {
    test_tag_server_managed_payouts_e2e();
    test_tag_dynamic_file_and_miner_vouts_e2e();
    test_tag_budget_guards_and_poll_cancellation_e2e();
    std::cout << "ALL TAG E2E TESTS PASSED!" << std::endl;
    return 0;
}
