#include "test_helpers.h"
#include "stratum-local/pool/stratum_pool.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/validator.h"
#include "stratum-local/framing.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/common.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>
#include <arpa/inet.h>

#include <atomic>
#include <iostream>
#include <cassert>
#include <cstring>
#include <span>
#include <vector>

namespace {

using stratum_local::makeJobBuffer;
using stratum_local::readExact;
using stratum_local::writeFrame;
using stratum_local::readFrame;
using stratum_local::runServerAcceptLoop;

std::vector<uint8_t> make_node_template_bytes(
    uint32_t job_id,
    uint64_t total_sats,
    uint64_t upstream_fee_sats = 0,
    uint8_t prevhash_fill = 0x33,
    uint32_t weight_budget_wu = 4000,
    uint32_t nbits = 0x1d00ffff) {
    ::capnp::MallocMessageBuilder msg;
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto job = root.initMiningJob();

    job.setJobId(job_id);
    job.setHeight(840002);
    job.setVersion(0x20000000);
    std::array<uint8_t, 32> prevhash{};
    prevhash.fill(prevhash_fill);
    job.setPrevHash(capnp::Data::Reader(prevhash.data(), 32));
    job.setNbits(nbits);
    job.setNtime(1700000000);
    job.setTotalSats(total_sats);
    job.setCoinbaseVersion(2);
    job.setCoinbaseSequence(0xfffffffe);
    job.setCoinbaseLockTime(840001);
    job.setTxCount(1);

    auto head = stratum_local::encode_bip34_height(840002);
    head.push_back(0x42);
    job.setScriptSigHead(capnp::Data::Reader(head.data(), head.size()));

    std::vector<uint8_t> vouts_bytes;
    uint16_t vout_count = 0;

    if (upstream_fee_sats > 0) {
        // Upstream node operator fee output (P2WPKH)
        std::vector<uint8_t> fee_spk(22, 0x11);
        fee_spk[0] = 0x00;
        fee_spk[1] = 0x14;
        uint8_t fee_buf[64];
        size_t fee_len = build_coinbase_output(fee_buf, sizeof(fee_buf), upstream_fee_sats, fee_spk.data(), fee_spk.size());
        vouts_bytes.insert(vouts_bytes.end(), fee_buf, fee_buf + fee_len);
        vout_count++;
    }

    // SegWit commitment output in templateVouts
    std::vector<uint8_t> segwit_script = { 0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed };
    segwit_script.resize(38, 0xaa);
    uint8_t txout_buf[128];
    size_t txout_len = build_coinbase_output(txout_buf, sizeof(txout_buf), 0, segwit_script.data(), segwit_script.size());
    vouts_bytes.insert(vouts_bytes.end(), txout_buf, txout_buf + txout_len);
    vout_count++;

    job.setTemplateVouts(capnp::Data::Reader(vouts_bytes.data(), vouts_bytes.size()));
    job.setTemplateVoutCount(vout_count);
    job.setCoinbaseWeightBudget(weight_budget_wu);
    job.setUnallocatedSats(total_sats > upstream_fee_sats ? (total_sats - upstream_fee_sats) : 0);

    auto words = capnp::messageToFlatArray(msg);
    auto bytes = words.asBytes();
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

uint32_t mine_nonce_matching(
    const stratum_local::MiningJobData& job,
    std::span<const uint8_t> full_extranonce,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    const std::array<uint8_t, 32>& target,
    uint32_t start_nonce,
    bool want_match) {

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
        job.version, job.prev_hash, merkle_root, job.ntime, job.nbits, start_nonce);

    for (uint32_t nonce = start_nonce;; ++nonce) {
        header[76] = static_cast<uint8_t>(nonce & 0xff);
        header[77] = static_cast<uint8_t>((nonce >> 8) & 0xff);
        header[78] = static_cast<uint8_t>((nonce >> 16) & 0xff);
        header[79] = static_cast<uint8_t>((nonce >> 24) & 0xff);
        auto hash = stratum_local::sha256d(header);
        if (stratum_local::check_target(hash, target) == want_match) {
            return nonce;
        }
    }
}

} // anonymous namespace

void test_pool_pplns_onchain_payouts_e2e() {
    std::cout << "[RUN] test_pool_pplns_onchain_payouts_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29820;
    const uint16_t upstream_port = 29821;

    // 1. Mock Bitcoin Core Node upstream
    stratum_local::StratumTcpServer node_server(node_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    node_server.setNetworkTarget(easy_target);
    stratum_local::VardiffConfig easy_vcfg;
    easy_vcfg.min_difficulty = 1e-12;
    easy_vcfg.initial_difficulty = 1e-12;
    easy_vcfg.target_share_interval_s = 0.0;
    easy_vcfg.min_shares_for_retarget = 100;
    node_server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(easy_vcfg));
    node_server.setCurrentJob(makeJobBuffer(make_node_template_bytes(1, 312500000ULL))); // 3.125 BTC
    bool upstream_share_received = false;
    uint16_t upstream_received_vout_count = 0;
    uint32_t upstream_received_need = 0;
    std::vector<uint8_t> upstream_received_extranonce;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& up_share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        if (up_share.getJobId() == 2) {
            upstream_share_received = true;
            upstream_received_vout_count = up_share.getMinerVoutCount();
            upstream_received_need = up_share.getCoinbaseWeightNeed();
            if (up_share.hasMinerExtranonce()) {
                auto en = up_share.getMinerExtranonce();
                upstream_received_extranonce.assign(en.begin(), en.end());
            }
        }
        return stratum_local::StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", true, std::nullopt};
    });
    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();

    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    // 2. Start StratumPool with PPLNS configuration
    stratum_local::PoolConfig pool_cfg;
    pool_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    pool_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(upstream_port));
    pool_cfg.pplns.pool_fee_percent = 1.0; // 1% pool fee
    pool_cfg.pplns.pool_fee_address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"; // Pool treasury
    pool_cfg.pplns.window_total_difficulty = 1000000.0;
    pool_cfg.vardiff_min_diff = 1e-6;
    pool_cfg.vardiff.min_difficulty = 1e-6;
    pool_cfg.vardiff.initial_difficulty = 1e-6;
    pool_cfg.vardiff.target_share_interval_s = 0.0; // Keep difficulty constant across rapid unit-test loop for exact 1:3 ratio
    pool_cfg.vardiff.min_shares_for_retarget = 100;

    auto pool = std::make_unique<stratum_local::StratumPool>(io_context, pool_cfg);
    pool->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->isUpstreamConnected());

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);

    // 3. Connect Miner Alice (plain worker identity "alice_rig1" — NO address in userIdentity!)
    std::string alice_clean;
    std::vector<uint8_t> alice_script;
    assert(stratum_local::PplnsLedger::parseAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", alice_clean, alice_script));
    auto alice_miner = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("alice_rig1");
        req.setNominalHashRate(500000000000ULL);
        writeFrame(*alice_miner, reg_msg).wait(waitScope);
    }
    std::vector<uint8_t> alice_en;
    {
        auto words = readFrame(*alice_miner).wait(waitScope); // RegResp
        capnp::FlatArrayMessageReader reader(words);
        auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
        alice_en.assign(en.begin(), en.end());
    }
    readFrame(*alice_miner).wait(waitScope); // SetTarget
    uint64_t job1_unallocated_sats = 0;
    stratum_local::MiningJobData job1_data;
    {
        auto words = readFrame(*alice_miner).wait(waitScope); // Job 1
        capnp::FlatArrayMessageReader reader(words);
        auto job1 = reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob();
        stratum_local::unpack_mining_job(job1, job1_data);
        job1_unallocated_sats = job1.getUnallocatedSats();
        // On cold start (0 shares in window), 99% of 312.5M = 309,375,000 sats is left in unallocatedSats!
        assert(job1_unallocated_sats == 309375000ULL);
    }

    // 4. Connect Miner Bob (plain worker identity "bob_rig2" — NO address in userIdentity!)
    std::string bob_clean;
    std::vector<uint8_t> bob_script;
    assert(stratum_local::PplnsLedger::parseAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", bob_clean, bob_script));
    auto bob_miner = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("bob_rig2");
        req.setNominalHashRate(500000000000ULL);
        writeFrame(*bob_miner, reg_msg).wait(waitScope);
    }
    std::vector<uint8_t> bob_en;
    {
        auto words = readFrame(*bob_miner).wait(waitScope); // RegResp
        capnp::FlatArrayMessageReader reader(words);
        auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
        bob_en.assign(en.begin(), en.end());
    }
    readFrame(*bob_miner).wait(waitScope); // SetTarget
    readFrame(*bob_miner).wait(waitScope); // Job 1

    const auto share_target = stratum_local::target_from_difficulty(1e-6);

    // 5. Alice submits 1 share with Alice's scriptPubKey in SubmitShare.minerVouts,
    //    Bob submits 3 shares with Bob's scriptPubKey in SubmitShare.minerVouts
    //    (PPLNS score: Alice = 25%, Bob = 75%)
    {
        uint8_t alice_vout[64];
        size_t alice_vout_len = build_coinbase_output(
            alice_vout, sizeof(alice_vout), job1_unallocated_sats, alice_script.data(), alice_script.size());
        std::vector<uint8_t> full_en = alice_en;
        full_en.push_back(0x01);
        uint32_t nonce = mine_nonce_matching(
            job1_data, full_en, std::span<const uint8_t>(alice_vout, alice_vout_len), 1, share_target, 1, true);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(1);
        sub.setJobId(1);
        sub.setTargetId(1);
        sub.setNonce(nonce);
        sub.setNtime(job1_data.ntime);
        sub.setVersion(job1_data.version);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(alice_vout, alice_vout_len));
        writeFrame(*alice_miner, sub_msg).wait(waitScope);

        auto words = readFrame(*alice_miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);

        // Replay the exact same locally absorbed share -> MUST be rejected as duplicate
        // and must NOT be double-credited in the PPLNS ledger!
        sub.setShareId(2);
        writeFrame(*alice_miner, sub_msg).wait(waitScope);
        auto dup_words = readFrame(*alice_miner).wait(waitScope);
        capnp::FlatArrayMessageReader dup_reader(dup_words);
        auto dup_resp = dup_reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(dup_resp.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        assert(std::string(dup_resp.getReason().cStr()) == "duplicate");

        // A 16-byte downstream minerExtranonce would become 17 bytes after prepending
        // the 1-byte upstream sessionExtranonce -> MUST be rejected locally.
        std::vector<uint8_t> max_en = alice_en;
        max_en.resize(stratum_local::MAX_MINER_EXTRANONCE_LEN, 0x55);
        sub.setShareId(3);
        sub.setMinerExtranonce(capnp::Data::Reader(max_en.data(), max_en.size()));
        writeFrame(*alice_miner, sub_msg).wait(waitScope);
        auto long_words = readFrame(*alice_miner).wait(waitScope);
        capnp::FlatArrayMessageReader long_reader(long_words);
        auto long_resp = long_reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(long_resp.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        assert(std::string(long_resp.getReason().cStr()) == "invalid-extranonce-prefix");
    }
    for (int i = 0; i < 3; ++i) {
        uint8_t bob_vout[64];
        size_t bob_vout_len = build_coinbase_output(
            bob_vout, sizeof(bob_vout), job1_unallocated_sats, bob_script.data(), bob_script.size());
        std::vector<uint8_t> full_en = bob_en;
        full_en.push_back(static_cast<uint8_t>(0x10 + i));
        uint32_t nonce = mine_nonce_matching(
            job1_data, full_en, std::span<const uint8_t>(bob_vout, bob_vout_len), 1, share_target, 1 + static_cast<uint32_t>(i * 100), true);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(static_cast<uint8_t>(2 + i));
        sub.setJobId(1);
        sub.setTargetId(1);
        sub.setNonce(nonce);
        sub.setNtime(job1_data.ntime);
        sub.setVersion(job1_data.version);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(bob_vout, bob_vout_len));
        writeFrame(*bob_miner, sub_msg).wait(waitScope);

        auto words = readFrame(*bob_miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
    }

    assert(pool->ledger().shareCount() == 4);
    assert(pool->ledger().activeContributorCount() == 2);
    std::cout << "  [PASS] Accountless shares recorded in pool PPLNS ledger via SubmitShare.minerVouts!" << std::endl;

    // 6. Upstream Bitcoin Node delivers new block template (Job 2) with a 2% upstream server fee (6,250,000 sats)
    node_server.setTargetForAll(1e-6, share_target);
    auto job2_bytes = make_node_template_bytes(2, 312500000ULL, 6250000ULL);
    node_server.queueBroadcast(makeJobBuffer(job2_bytes));
    node_server.processPendingBroadcasts();

    // 7. Verify Alice receives synthesized Job 2 with associative V_pool || T_up + finder unallocatedSats
    std::vector<uint8_t> alice_job2_bytes;
    stratum_local::MiningJobData job2_data;
    {
        auto words = readFrame(*alice_miner).wait(waitScope);
        auto raw = words.asBytes();
        alice_job2_bytes.assign(raw.begin(), raw.end());
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        auto job = msg.getMiningJob();
        stratum_local::unpack_mining_job(job, job2_data);
        assert(job.getJobId() == 2);
        assert(job.getTotalSats() == 312500000ULL);
        assert(job.getUnallocatedSats() == pool_cfg.pplns.finder_reward_sats); // 546 sats reserved for active share's minerVouts
        // 5 outputs (V_pool || T_up): [0] Bob (75%), [1] Alice (25%), [2] Pool fee (1%), [3] Upstream fee (6.25M), [4] SegWit commitment (0)
        assert(job.getTemplateVoutCount() == 5);
        std::cout << "  [PASS] Miner received synthesized PPLNS block template with "
                  << job.getTemplateVoutCount() << " on-chain coinbase outputs and "
                  << job.getUnallocatedSats() << " sats finder unallocatedSats!" << std::endl;
    }

    // 8. Verify Bob also receives byte-identical Job 2
    {
        auto words = readFrame(*bob_miner).wait(waitScope);
        auto raw = words.asBytes();
        std::vector<uint8_t> bob_job2_bytes(raw.begin(), raw.end());
        assert(alice_job2_bytes == bob_job2_bytes);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isMiningJob());
        assert(msg.getMiningJob().getJobId() == 2);
    }

    // 8b. Alice submits a share on Job 2 claiming the 546-sat finder reward.
    {
        uint8_t finder_vout[64];
        size_t finder_vout_len = build_coinbase_output(
            finder_vout, sizeof(finder_vout), pool_cfg.pplns.finder_reward_sats, alice_script.data(), alice_script.size());
        std::vector<uint8_t> full_en = alice_en;
        full_en.insert(full_en.end(), {0x11, 0x00, 0x00, 0x05});
        uint32_t nonce = mine_nonce_matching(
            job2_data, full_en, std::span<const uint8_t>(finder_vout, finder_vout_len), 1, share_target, 1, true);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(10);
        sub.setJobId(2);
        sub.setTargetId(1);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(nonce);
        sub.setNtime(job2_data.ntime);
        sub.setVersion(job2_data.version);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(finder_vout, finder_vout_len));
        sub.setCoinbaseWeightNeed(30000);
        writeFrame(*alice_miner, sub_msg).wait(waitScope);

        auto words = readFrame(*alice_miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);

        io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);
        assert(upstream_share_received);
        assert(upstream_received_vout_count == 4); // 1 finder output + 3 pool PPLNS outputs (Bob, Alice, Pool fee)
        // Default strict mode (allow_multi_output_shares == false) clamps the
        // miner's inflated coinbaseWeightNeed (30000) to the actual assembled
        // single-output coinbase weight so downstream cannot inflate reserve.
        assert(upstream_received_need > 0 && upstream_received_need < 2000);
        assert(!upstream_received_extranonce.empty());
        std::cout << "  [PASS] Pool forwarded upstream-qualifying share with associative V_miner || V_pool ("
                  << upstream_received_vout_count << " outputs)!" << std::endl;
    }

    // 9. Upstream sends Job 3 with 100% allocated upstream (unallocatedSats == 0) -> Pool MUST reject it!
    assert(pool->rejectedUpstreamJobs() == 0);
    auto job3_fully_allocated = make_node_template_bytes(3, 312500000ULL, 312500000ULL);
    node_server.queueBroadcast(makeJobBuffer(job3_fully_allocated));
    node_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->rejectedUpstreamJobs() == 1);
    std::cout << "  [PASS] Pool rejected upstream template with unallocatedSats == 0!" << std::endl;

    // 10. Upstream sends Job 4 with coinbaseWeightBudget == 0 and Job 5 with too little budget
    //     for any pool payout -> Pool MUST fail closed and reject both!
    auto job4_zero_budget = make_node_template_bytes(4, 312500000ULL, 0, 0x33, 0);
    node_server.queueBroadcast(makeJobBuffer(job4_zero_budget));
    node_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->rejectedUpstreamJobs() == 2);

    auto job5_tiny_budget = make_node_template_bytes(5, 312500000ULL, 0, 0x33, 120);
    node_server.queueBroadcast(makeJobBuffer(job5_tiny_budget));
    node_server.processPendingBroadcasts();
    io_context.provider->getTimer().afterDelay(50 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->rejectedUpstreamJobs() == 3);
    std::cout << "  [PASS] Pool failed closed on upstream templates with insufficient coinbaseWeightBudget!" << std::endl;

    pool->stop();
    std::cout << "  [PASS] Micro-pool PPLNS end-to-end test passed successfully!" << std::endl;
}

void test_pool_vardiff_e2e() {
    std::cout << "[RUN] test_pool_vardiff_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29822;
    const uint16_t upstream_port = 29823;

    stratum_local::StratumTcpServer node_server(node_port);
    node_server.setCurrentJob(makeJobBuffer(make_node_template_bytes(1, 312500000ULL, 0, 0x33, 4000, 0x1b0404cb)));
    // The pool registers with nominalHashRate 0 and vardiffs itself, so the
    // node must push the session target that stands in for a pool difficulty.
    node_server.setInitialTargetForZeroNominal(true);
    bool node_received_low_diff_share = false;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader&,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        node_received_low_diff_share = true;
        return stratum_local::StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt};
    });
    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();

    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    stratum_local::PoolConfig pool_cfg;
    pool_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    pool_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(upstream_port));
    pool_cfg.vardiff_min_diff = 1e-8;
    pool_cfg.vardiff.min_difficulty = 1e-8;
    // The pool's own session target, much harder than the miner target below,
    // so a share can miss both and exercise the low-difficulty rejection.
    pool_cfg.vardiff.initial_difficulty = 1000000.0;

    auto pool = std::make_unique<stratum_local::StratumPool>(io_context, pool_cfg);
    pool->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->isUpstreamConnected());

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);

    std::string miner_clean;
    std::vector<uint8_t> miner_script;
    assert(stratum_local::PplnsLedger::parseAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", miner_clean, miner_script));

    // 1. Verify 500 GH/s nominal registration derives ~1164 initial difficulty and rejects sub-target PoW
    {
        auto high_miner = client_addr->connect().wait(waitScope);
        {
            ::capnp::MallocMessageBuilder reg_msg;
            auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
            auto req = root.initRegisterRequest();
            req.setUserIdentity("bitaxe_500gh");
            req.setNominalHashRate(500000000000ULL); // 500 GH/s -> initial diff ~1164
            writeFrame(*high_miner, reg_msg).wait(waitScope);
        }

        std::vector<uint8_t> high_en1;
        {
            auto words = readFrame(*high_miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
            high_en1.assign(en.begin(), en.end());
        }

        std::array<uint8_t, 32> high_target{};
        {
            auto words = readFrame(*high_miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
            assert(msg.isSetTarget());
            auto tgt = msg.getSetTarget().getTarget();
            assert(tgt.size() == 32);
            std::memcpy(high_target.data(), tgt.begin(), 32);
            double high_diff = stratum_local::difficulty_from_target(high_target);
            assert(high_diff > 1150.0 && high_diff < 1180.0);
        }

        stratum_local::MiningJobData high_job;
        {
            auto words = readFrame(*high_miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            stratum_local::unpack_mining_job(
                reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob(), high_job);
        }

        uint8_t vout[64];
        size_t vout_len = build_coinbase_output(
            vout, sizeof(vout), high_job.unallocated_sats, miner_script.data(), miner_script.size());

        std::vector<uint8_t> full_en = high_en1;
        full_en.push_back(0x01);
        // Failing the harder pool session target also fails the miner target.
        const auto pool_target = stratum_local::target_from_difficulty(1000000.0);
        uint32_t bad_nonce = mine_nonce_matching(
            high_job, full_en, std::span<const uint8_t>(vout, vout_len), 1, pool_target, 0, false);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(1);
        sub.setJobId(high_job.job_id);
        sub.setTargetId(1);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(bad_nonce);
        sub.setNtime(high_job.ntime);
        sub.setVersion(high_job.version);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(vout, vout_len));
        writeFrame(*high_miner, sub_msg).wait(waitScope);

        auto resp_words = readFrame(*high_miner).wait(waitScope);
        capnp::FlatArrayMessageReader resp_reader(resp_words);
        auto sr = resp_reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        assert(pool->ledger().shareCount() == 0);
        assert(pool->ledger().totalSharesRejected() == 1);
        std::cout << "  [PASS] Pool rejected sub-target low-difficulty share without crediting PPLNS ledger!" << std::endl;
    }

    // 2. Connect fast scaled worker (43 H/s -> initial diff ~1e-7) and mine real SHA-256d shares
    //    to verify local absorption + PPLNS accounting + Vardiff step-up
    auto miner = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("bitaxe_worker");
        req.setNominalHashRate(43ULL); // 43 H/s -> initial diff ~1e-7 (~430 hashes per share)
        writeFrame(*miner, reg_msg).wait(waitScope);
    }

    std::vector<uint8_t> session_en;
    {
        auto words = readFrame(*miner).wait(waitScope); // RegisterResponse
        capnp::FlatArrayMessageReader reader(words);
        auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
        session_en.assign(en.begin(), en.end());
    }

    std::array<uint8_t, 32> worker_target{};
    double initial_diff = 0.0;
    {
        auto words = readFrame(*miner).wait(waitScope); // Initial SetTarget
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(msg.isSetTarget());
        auto tgt = msg.getSetTarget().getTarget();
        assert(tgt.size() == 32);
        std::memcpy(worker_target.data(), tgt.begin(), 32);
        initial_diff = stratum_local::difficulty_from_target(worker_target);
        assert(initial_diff > 9e-8 && initial_diff < 1.1e-7);
    }

    stratum_local::MiningJobData job_data;
    {
        auto words = readFrame(*miner).wait(waitScope); // Initial MiningJob
        capnp::FlatArrayMessageReader reader(words);
        stratum_local::unpack_mining_job(
            reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob(), job_data);
    }

    // Mine rapid valid SHA-256d shares to trigger Vardiff step-up SetTarget frame
    uint8_t vout[64];
    size_t vout_len = build_coinbase_output(
        vout, sizeof(vout), job_data.unallocated_sats, miner_script.data(), miner_script.size());

    std::vector<uint8_t> full_en = session_en;
    full_en.push_back(0x01);
    uint32_t next_nonce = 0;

    bool received_retarget = false;
    double new_diff = 0.0;
    size_t accepted_shares = 0;
    for (int i = 1; i <= 4; ++i) {
        uint32_t valid_nonce = mine_nonce_matching(
            job_data, full_en, std::span<const uint8_t>(vout, vout_len), 1, worker_target, next_nonce, true);
        next_nonce = valid_nonce + 1;

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(static_cast<uint8_t>(i));
        sub.setJobId(job_data.job_id);
        sub.setTargetId(1);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(valid_nonce);
        sub.setNtime(job_data.ntime);
        sub.setVersion(job_data.version);
        sub.setCoinbaseWeightNeed(2000);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(vout, vout_len));
        writeFrame(*miner, sub_msg).wait(waitScope);

        auto words = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isSetTarget()) {
            received_retarget = true;
            auto tgt = msg.getSetTarget().getTarget();
            std::memcpy(worker_target.data(), tgt.begin(), 32);
            new_diff = stratum_local::difficulty_from_target(worker_target);
            // Read the following ShareResponse frame
            auto ack_words = readFrame(*miner).wait(waitScope);
            capnp::FlatArrayMessageReader ack_reader(ack_words);
            assert(ack_reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            ++accepted_shares;
            break;
        } else {
            assert(msg.isShareResponse());
            assert(msg.getShareResponse().getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            ++accepted_shares;
        }
    }

    assert(received_retarget);
    assert(new_diff > initial_diff * 3.5);
    assert(!node_received_low_diff_share);
    assert(pool->ledger().shareCount() == accepted_shares);
    std::cout << "  [PASS] Pool Vardiff & local absorption verified: initial diff=" << initial_diff
              << " stepped up to diff=" << new_diff << " on " << accepted_shares << " real PoW shares!" << std::endl;

    pool->stop();
}

void test_pool_job_history_and_upstream_response_e2e() {
    std::cout << "[RUN] test_pool_job_history_and_upstream_response_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29824;
    const uint16_t upstream_port = 29825;

    stratum_local::StratumTcpServer node_server(node_port);
    std::array<uint8_t, 32> easy_target;
    easy_target.fill(0xff);
    node_server.setNetworkTarget(easy_target);
    stratum_local::VardiffConfig easy_vcfg;
    easy_vcfg.min_difficulty = 1e-12;
    easy_vcfg.initial_difficulty = 1e-12;
    easy_vcfg.target_share_interval_s = 0.0;
    easy_vcfg.min_shares_for_retarget = 100;
    node_server.setVardiffEngine(std::make_shared<stratum_local::VardiffEngine>(easy_vcfg));
    node_server.setCurrentJob(makeJobBuffer(make_node_template_bytes(1, 312500000ULL, 0, 0x33, 4000, 0x207fffff)));

    uint32_t last_forwarded_job_id = 0;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& up_share,
        std::shared_ptr<stratum_local::ClientSession>) -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        last_forwarded_job_id = up_share.getJobId();
        if (up_share.getJobId() == 2) {
            return stratum_local::StratumTcpServer::ShareResult{
                stratum::capnp::ShareStatus::REJECTED, "duplicate-share", false, std::nullopt};
        }
        return stratum_local::StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt};
    });

    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();
    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    stratum_local::PoolConfig pool_cfg;
    pool_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    pool_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(upstream_port));
    pool_cfg.vardiff.target_share_interval_s = 0.0;
    pool_cfg.vardiff.min_shares_for_retarget = 100;

    auto pool = std::make_unique<stratum_local::StratumPool>(io_context, pool_cfg);
    pool->start().detach([](kj::Exception&&) {});

    io_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(pool->isUpstreamConnected());

    std::string miner_clean;
    std::vector<uint8_t> miner_script;
    assert(stratum_local::PplnsLedger::parseAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", miner_clean, miner_script));

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", upstream_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("history_worker");
        req.setNominalHashRate(500000000000ULL);
        writeFrame(*miner, reg_msg).wait(waitScope);
    }
    std::vector<uint8_t> miner_en;
    {
        auto words = readFrame(*miner).wait(waitScope); // RegResp
        capnp::FlatArrayMessageReader reader(words);
        auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
        miner_en.assign(en.begin(), en.end());
    }
    readFrame(*miner).wait(waitScope); // SetTarget

    uint64_t job1_unallocated = 0;
    stratum_local::MiningJobData job1_data;
    {
        auto words = readFrame(*miner).wait(waitScope); // Job 1
        capnp::FlatArrayMessageReader reader(words);
        auto j1 = reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob();
        stratum_local::unpack_mining_job(j1, job1_data);
        assert(j1.getJobId() == 1);
        job1_unallocated = j1.getUnallocatedSats();
    }

    // 1. Upstream broadcasts Job 2 on the SAME block tip (prevhash 0x33)
    node_server.queueBroadcast(makeJobBuffer(make_node_template_bytes(2, 313000000ULL, 0, 0x33, 4000, 0x207fffff)));
    node_server.processPendingBroadcasts();
    uint64_t job2_unallocated = 0;
    stratum_local::MiningJobData job2_data;
    {
        auto words = readFrame(*miner).wait(waitScope); // Job 2
        capnp::FlatArrayMessageReader reader(words);
        auto j2 = reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob();
        stratum_local::unpack_mining_job(j2, job2_data);
        assert(j2.getJobId() == 2);
        job2_unallocated = j2.getUnallocatedSats();
    }

    const auto regtest_target = stratum_local::target_from_nbits(job1_data.nbits);

    // 2. Miner submits an in-flight share against previous same-tip Job 1 -> MUST be accepted & forwarded!
    {
        uint8_t vout[64];
        size_t vout_len = build_coinbase_output(
            vout, sizeof(vout), job1_unallocated, miner_script.data(), miner_script.size());
        std::vector<uint8_t> full_en = miner_en;
        full_en.push_back(0x11);
        uint32_t nonce = mine_nonce_matching(
            job1_data, full_en, std::span<const uint8_t>(vout, vout_len), 1, regtest_target, 1, true);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(1);
        sub.setJobId(1);
        sub.setTargetId(1);
        sub.setCoinbaseWeightNeed(2000);
        sub.setNonce(nonce);
        sub.setNtime(job1_data.ntime);
        sub.setVersion(job1_data.version);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(vout, vout_len));
        writeFrame(*miner, sub_msg).wait(waitScope);

        auto words = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        assert(last_forwarded_job_id == 1);
        assert(pool->ledger().shareCount() == 1);
        std::cout << "  [PASS] In-flight share on previous same-tip job accepted via bounded job cache!" << std::endl;
    }

    // 3. Upstream rejects a forwarded share on Job 2 -> rejection MUST propagate without crediting PPLNS ledger!
    {
        uint8_t vout[64];
        size_t vout_len = build_coinbase_output(
            vout, sizeof(vout), job2_unallocated, miner_script.data(), miner_script.size());
        std::vector<uint8_t> full_en = miner_en;
        full_en.push_back(0x22);
        uint32_t nonce = mine_nonce_matching(
            job2_data, full_en, std::span<const uint8_t>(vout, vout_len), 1, regtest_target, 1, true);

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(2);
        sub.setJobId(2);
        sub.setTargetId(1);
        sub.setCoinbaseWeightNeed(2000);
        sub.setNonce(nonce);
        sub.setNtime(job2_data.ntime);
        sub.setVersion(job2_data.version);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(vout, vout_len));
        writeFrame(*miner, sub_msg).wait(waitScope);

        auto words = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        assert(std::string(sr.getReason().cStr()) == "duplicate-share");
        assert(last_forwarded_job_id == 2);
        assert(pool->ledger().shareCount() == 1);
        assert(pool->ledger().totalSharesRejected() == 1);
        std::cout << "  [PASS] Upstream ShareResponse rejection correlated via UpstreamShareTracker without ledger credit!" << std::endl;
    }

    // 4. Upstream broadcasts Job 3 on a NEW block tip (prevhash 0x44) -> old-tip Job 1 MUST be evicted as STALE!
    node_server.queueBroadcast(makeJobBuffer(make_node_template_bytes(3, 312500000ULL, 0, 0x44)));
    node_server.processPendingBroadcasts();
    {
        auto words = readFrame(*miner).wait(waitScope); // Job 3
        capnp::FlatArrayMessageReader reader(words);
        assert(reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob().getJobId() == 3);
    }

    {
        uint8_t vout[64];
        size_t vout_len = build_coinbase_output(
            vout, sizeof(vout), job1_unallocated, miner_script.data(), miner_script.size());

        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(3);
        sub.setJobId(1);
        sub.setTargetId(1);
        sub.setCoinbaseWeightNeed(2000);
        sub.setNonce(0x22222222U);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(vout, vout_len));
        writeFrame(*miner, sub_msg).wait(waitScope);

        auto words = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(sr.getStatus() == stratum::capnp::ShareStatus::STALE);
        assert(std::string(sr.getReason().cStr()) == "stale-prevhash");
        assert(pool->ledger().shareCount() == 1);
        assert(pool->ledger().totalSharesRejected() == 2);
        std::cout << "  [PASS] Stale-tip jobs evicted on prev_hash change and rejected as STALE (stale-prevhash)!" << std::endl;
    }

    pool->stop();
}

void test_pool_full_block_payouts_e2e() {
    std::cout << "[RUN] test_pool_full_block_payouts_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const uint16_t node_port = 29826;
    const uint16_t pool_port = 29827;

    // 1. Upstream server backed by real StratumValidator at MAX_BLOCK_RESERVED_WEIGHT (4,000,000 WU)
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
    validator->setEnabled(true);
    validator->setAllowUnallocated(false);
    validator->setAllowNonStandardPayouts(false);
    validator->setMinDifficulty(1e-12);
    node_server.setValidator(validator);

    // Construct a realistic 4,000,000 WU reserved coinbase-only template
    stratum_local::MiningJobData upstream_job;
    upstream_job.job_id = 1;
    upstream_job.height = 840010;
    upstream_job.version = 0x20000000;
    upstream_job.prev_hash.fill(0x55);
    upstream_job.nbits = 0x207fffff; // regtest easy nbits so share meets network target too
    upstream_job.ntime = static_cast<uint32_t>(std::time(nullptr));
    upstream_job.tx_count = 1;
    upstream_job.coinbase_version = 2;
    upstream_job.coinbase_sequence = 0xfffffffe;
    upstream_job.coinbase_lock_time = 840009;
    upstream_job.script_sig_head = stratum_local::encode_bip34_height(840010);
    upstream_job.script_sig_head.insert(upstream_job.script_sig_head.end(), {0x53, 0x4c, 0xff});
    auto& upstream_root = upstream_job.root_context.emplace();
    upstream_root.witness_reserved.assign(32, 0x00);

    std::vector<uint8_t> segwit_script = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    segwit_script.resize(38, 0xaa);
    uint8_t seg_buf[64];
    size_t seg_len = build_coinbase_output(seg_buf, sizeof(seg_buf), 0, segwit_script.data(), segwit_script.size());
    upstream_job.template_vouts.assign(seg_buf, seg_buf + seg_len);
    upstream_job.template_vout_count = 1;
    upstream_job.total_sats = 312500000ULL;
    upstream_job.unallocated_sats = 312500000ULL;
    upstream_root.max_coinbase_weight =
        stratum_local::MAX_BLOCK_RESERVED_WEIGHT - stratum_local::kCoinbaseEnvelopeWeightWu;
    upstream_root.max_coinbase_sigops_cost =
        stratum_local::derive_coinbase_sigops_reserve(stratum_local::MAX_BLOCK_RESERVED_WEIGHT);

    auto base_cb = stratum_local::assemble_legacy_coinbase(
        upstream_job.coinbase_version,
        upstream_job.script_sig_head,
        upstream_job.script_sig_tail,
        {},
        upstream_job.template_graffiti,
        {},
        {},
        0,
        upstream_job.template_vouts,
        upstream_job.template_vout_count,
        upstream_job.coinbase_sequence,
        upstream_job.coinbase_lock_time);
    size_t base_wu = stratum_local::compute_coinbase_weight(base_cb.size(), upstream_root.witness_reserved);
    upstream_job.coinbase_weight_budget = upstream_root.max_coinbase_weight - static_cast<uint32_t>(base_wu);
    upstream_job.graffiti_budget = 32;

    uint32_t validated_cb_weight = 0;
    uint16_t validated_miner_vout_count = 0;
    node_server.setAsyncShareCallback([&](
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<stratum_local::ClientSession> session)
            -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
        auto val = validator->validateShare(
            share,
            session->session_extranonce,
            session->target,
            &session->vardiff_state,
            node_vardiff,
            0,
            session.get());
        if (val.status != stratum::capnp::ShareStatus::ACCEPTED) {
            return stratum_local::StratumTcpServer::ShareResult{
                val.status, val.reason, false, std::nullopt};
        }
        validated_cb_weight = val.coinbase_weight;
        validated_miner_vout_count = share.getMinerVoutCount();
        return stratum_local::StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", val.meets_network, std::nullopt, val.target_diff, val.share_diff};
    });

    auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
    auto node_rx = node_addr->listen();
    runServerAcceptLoop(*node_rx, node_server).detach([](kj::Exception&&) {});

    // 2. Start StratumPool pre-loaded with 32,300 P2WPKH contributors (exceeding 4,000,000 WU!)
    stratum_local::PoolConfig pool_cfg;
    pool_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
    pool_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(pool_port));
    pool_cfg.pplns.mode = stratum_local::AccountingMode::PROPORTIONAL;
    pool_cfg.vardiff.min_difficulty = 1e-12;
    pool_cfg.vardiff.initial_difficulty = 1e-12;
    pool_cfg.vardiff.target_share_interval_s = 0.0;
    pool_cfg.vardiff.min_shares_for_retarget = 100;

    auto pool = std::make_unique<stratum_local::StratumPool>(io_context, pool_cfg);
    for (uint32_t i = 0; i < 32300; ++i) {
        std::vector<uint8_t> spk(22, 0x00);
        spk[0] = 0x00;
        spk[1] = 0x14;
        spk[2] = static_cast<uint8_t>(i & 0xff);
        spk[3] = static_cast<uint8_t>((i >> 8) & 0xff);
        spk[4] = static_cast<uint8_t>((i >> 16) & 0xff);
        assert(pool->ledger().recordShareScript(spk, 10.0));
    }

    validator->upsertAndPruneJobs(upstream_job);
    node_server.setCurrentJob(makeJobBuffer(stratum_local::serialize_mining_job(upstream_job)));

    pool->start().detach([](kj::Exception&&) {});
    for (int attempt = 0; attempt < 100 && !pool->isUpstreamConnected(); ++attempt) {
        io_context.provider->getTimer().afterDelay(10 * kj::MILLISECONDS).wait(waitScope);
    }
    assert(pool->isUpstreamConnected());

    // 3. Connect downstream miner with a 43-byte P2TR payout output (worst-case standard script size)
    std::string p2tr_clean;
    std::vector<uint8_t> p2tr_script;
    assert(stratum_local::PplnsLedger::parseAddress(
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", p2tr_clean, p2tr_script));

    auto client_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", pool_port).wait(waitScope);
    auto miner = client_addr->connect().wait(waitScope);
    {
        ::capnp::MallocMessageBuilder reg_msg;
        auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("full_block_miner");
        req.setNominalHashRate(1000000ULL);
        writeFrame(*miner, reg_msg).wait(waitScope);
    }

    std::vector<uint8_t> session_en;
    {
        auto words = readFrame(*miner).wait(waitScope); // RegisterResponse
        capnp::FlatArrayMessageReader reader(words);
        auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
        session_en.assign(en.begin(), en.end());
    }
    std::array<uint8_t, 32> worker_target{};
    {
        auto words = readFrame(*miner).wait(waitScope); // SetTarget
        capnp::FlatArrayMessageReader reader(words);
        auto tgt = reader.getRoot<stratum::capnp::StratumMessage>().getSetTarget().getTarget();
        std::memcpy(worker_target.data(), tgt.begin(), 32);
    }

    stratum_local::MiningJobData down_job;
    size_t received_job_bytes = 0;
    {
        auto words = readFrame(*miner).wait(waitScope); // ~1 MiB MiningJob
        received_job_bytes = words.asBytes().size();
        assert(received_job_bytes > 990000 && received_job_bytes <= stratum_local::MAX_FRAME_SIZE);
        // Verify single-segment header
        uint32_t seg_hdr = 0;
        std::memcpy(&seg_hdr, words.asBytes().begin(), 4);
        assert(seg_hdr == 0);

        capnp::FlatArrayMessageReader reader(words);
        stratum_local::unpack_mining_job(
            reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob(), down_job);
    }
    assert(down_job.template_vout_count > 32240);
    assert(down_job.coinbase_weight_budget >= 244);
    assert(down_job.unallocated_sats == pool_cfg.pplns.finder_reward_sats);

    // 4. Miner solves & submits share with its 43-byte P2TR claim output
    uint8_t claim_vout[64];
    size_t claim_vout_len = build_coinbase_output(
        claim_vout, sizeof(claim_vout), down_job.unallocated_sats, p2tr_script.data(), p2tr_script.size());
    std::vector<uint8_t> full_en = session_en;
    full_en.push_back(0x01);

    uint32_t valid_nonce = mine_nonce_matching(
        down_job, full_en, std::span<const uint8_t>(claim_vout, claim_vout_len), 1, worker_target, 0, true);

    {
        ::capnp::MallocMessageBuilder sub_msg;
        auto root = sub_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(1);
        sub.setJobId(down_job.job_id);
        sub.setTargetId(1);
        sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
        sub.setNonce(valid_nonce);
        sub.setNtime(down_job.ntime);
        sub.setVersion(down_job.version);
        sub.setCoinbaseWeightNeed(stratum_local::MAX_BLOCK_RESERVED_WEIGHT - stratum_local::kCoinbaseEnvelopeWeightWu);
        sub.setMinerVoutCount(1);
        sub.setMinerVouts(capnp::Data::Reader(claim_vout, claim_vout_len));
        writeFrame(*miner, sub_msg).wait(waitScope);
    }

    {
        auto words = readFrame(*miner).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isSetTarget()) {
            words = readFrame(*miner).wait(waitScope);
        }
        capnp::FlatArrayMessageReader ack_reader(words);
        auto sr = ack_reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
        assert(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        assert(sr.getBlockFound());
    }

    assert(validated_miner_vout_count == down_job.template_vout_count); // 1 miner + (template_vout_count - 1) pool
    assert(validated_cb_weight > 3999000 && validated_cb_weight <= upstream_root.max_coinbase_weight);
    std::cout << "  [PASS] Full-block payout E2E verified: frame=" << received_job_bytes
              << " bytes, vouts=" << (validated_miner_vout_count + 1)
              << ", cb_weight=" << validated_cb_weight << "/" << upstream_root.max_coinbase_weight << " WU!" << std::endl;

    pool->stop();
}

void test_pool_multi_output_shares_guard_e2e() {
    std::cout << "[RUN] test_pool_multi_output_shares_guard_e2e..." << std::endl;

    auto run_case = [](bool allow_multi_output_shares, uint16_t node_port, uint16_t pool_port) {
        auto io_context = kj::setupAsyncIo();
        auto& waitScope = io_context.waitScope;

        stratum_local::StratumTcpServer node_server(node_port);
        std::array<uint8_t, 32> easy_target;
        easy_target.fill(0xff);
        node_server.setNetworkTarget(easy_target);
        node_server.setCurrentJob(makeJobBuffer(make_node_template_bytes(1, 312500000ULL, 0, 0x55)));

        uint32_t upstream_received_need = 0;
        uint16_t upstream_received_vout_count = 0;
        node_server.setAsyncShareCallback([&](const stratum::capnp::SubmitShare::Reader& up_share,
                                              std::shared_ptr<stratum_local::ClientSession>)
                                              -> kj::Promise<stratum_local::StratumTcpServer::ShareResult> {
            upstream_received_need = up_share.getCoinbaseWeightNeed();
            upstream_received_vout_count = up_share.getMinerVoutCount();
            return stratum_local::StratumTcpServer::ShareResult{
                stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt};
        });

        auto node_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", node_port).wait(waitScope);
        auto node_listener = node_addr->listen();
        runServerAcceptLoop(*node_listener, node_server).detach([](kj::Exception&&) {});

        stratum_local::PoolConfig pool_cfg;
        pool_cfg.upstream_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(node_port));
        pool_cfg.listen_endpoint = stratum_local::Endpoint::parse("tcp://127.0.0.1:" + std::to_string(pool_port));
        pool_cfg.magic = 0xD9B4BEF9;
        pool_cfg.allow_multi_output_shares = allow_multi_output_shares;
        pool_cfg.vardiff.min_difficulty = 1e-6;
        pool_cfg.vardiff.initial_difficulty = 1e-6;
        pool_cfg.vardiff.target_share_interval_s = 0.0;
        pool_cfg.vardiff.min_shares_for_retarget = 100;

        auto pool = std::make_unique<stratum_local::StratumPool>(io_context, pool_cfg);
        pool->start().detach([](kj::Exception&&) {});

        for (int i = 0; i < 40 && !pool->isUpstreamConnected(); ++i) {
            io_context.provider->getTimer().afterDelay(20 * kj::MILLISECONDS).wait(waitScope);
        }
        assert(pool->isUpstreamConnected());
        node_server.setTargetForAll(1e-6, easy_target);
        node_server.processPendingBroadcasts();
        io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);

        auto pool_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", pool_port).wait(waitScope);
        auto miner = pool_addr->connect().wait(waitScope);

        std::vector<uint8_t> miner_en;
        {
            ::capnp::MallocMessageBuilder reg_msg;
            auto reg = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
            reg.setUserAgent("guard-test/1.0");
            reg.setUserIdentity("guard-miner");
            reg.setNominalHashRate(500000000000ULL);
            writeFrame(*miner, reg_msg).wait(waitScope);

            auto words = readFrame(*miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            auto en = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse().getSessionExtranonce();
            miner_en.assign(en.begin(), en.end());
        }
        readFrame(*miner).wait(waitScope); // SetTarget
        stratum_local::MiningJobData job_data;
        {
            auto words = readFrame(*miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            stratum_local::unpack_mining_job(
                reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob(), job_data);
        }

        std::vector<uint8_t> script_a(22, 0xaa);
        script_a[0] = 0x00;
        script_a[1] = 0x14;
        std::vector<uint8_t> script_b(22, 0xbb);
        script_b[0] = 0x00;
        script_b[1] = 0x14;
        std::vector<uint8_t> op_ret = {0x6a, 0x04, 't', 'e', 's', 't'};

        const auto share_target = stratum_local::target_from_difficulty(1e-6);

        auto submit_vouts = [&](uint8_t share_id, uint8_t en_tag,
                                std::span<const uint8_t> vouts, uint16_t vout_count,
                                uint32_t weight_need) {
            std::vector<uint8_t> full_en = miner_en;
            full_en.push_back(en_tag);
            uint32_t nonce = mine_nonce_matching(job_data, full_en, vouts, vout_count, share_target, 1, true);
            ::capnp::MallocMessageBuilder sub_msg;
            auto sub = sub_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
            sub.setShareId(share_id);
            sub.setJobId(job_data.job_id);
            sub.setTargetId(1);
            sub.setNonce(nonce);
            sub.setNtime(job_data.ntime);
            sub.setVersion(job_data.version);
            sub.setMinerExtranonce(capnp::Data::Reader(full_en.data(), full_en.size()));
            sub.setMinerVoutCount(vout_count);
            sub.setMinerVouts(capnp::Data::Reader(vouts.data(), vouts.size()));
            sub.setCoinbaseWeightNeed(weight_need);
            writeFrame(*miner, sub_msg).wait(waitScope);

            auto words = readFrame(*miner).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            auto sr = reader.getRoot<stratum::capnp::StratumMessage>().getShareResponse();
            return std::make_pair(sr.getStatus(), std::string(sr.getReason().cStr()));
        };

        // Case 1: 1 spendable output + 1 OP_RETURN (2 outputs total)
        {
            uint8_t v1[64], v2[64];
            size_t l1 = build_coinbase_output(v1, sizeof(v1), job_data.unallocated_sats, script_a.data(), script_a.size());
            size_t l2 = build_coinbase_output(v2, sizeof(v2), 0, op_ret.data(), op_ret.size());
            std::vector<uint8_t> combined(v1, v1 + l1);
            combined.insert(combined.end(), v2, v2 + l2);
            auto [status, reason] = submit_vouts(1, 0x01, combined, 2, 30000);
            if (!allow_multi_output_shares) {
                assert(status == stratum::capnp::ShareStatus::REJECTED);
                assert(reason == "multi-output-prohibited");
            } else {
                assert(status == stratum::capnp::ShareStatus::ACCEPTED);
                io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);
                assert(upstream_received_vout_count == 2);
                assert(upstream_received_need == 30000);
            }
        }

        // Case 2: 2 spendable outputs splitting unallocatedSats
        {
            uint64_t half = job_data.unallocated_sats / 2;
            uint8_t v1[64], v2[64];
            size_t l1 = build_coinbase_output(v1, sizeof(v1), half, script_a.data(), script_a.size());
            size_t l2 = build_coinbase_output(v2, sizeof(v2), job_data.unallocated_sats - half, script_b.data(), script_b.size());
            std::vector<uint8_t> combined(v1, v1 + l1);
            combined.insert(combined.end(), v2, v2 + l2);
            auto [status, reason] = submit_vouts(2, 0x02, combined, 2, 30000);
            if (!allow_multi_output_shares) {
                assert(status == stratum::capnp::ShareStatus::REJECTED);
                assert(reason == "multi-output-prohibited");
            } else {
                assert(status == stratum::capnp::ShareStatus::ACCEPTED);
            }
        }

        // Case 3: 1 spendable output leaving sats unallocated
        {
            uint8_t v1[64];
            size_t l1 = build_coinbase_output(v1, sizeof(v1), job_data.unallocated_sats - 1000, script_a.data(), script_a.size());
            auto [status, reason] = submit_vouts(3, 0x03, std::span<const uint8_t>(v1, l1), 1, 30000);
            if (!allow_multi_output_shares) {
                assert(status == stratum::capnp::ShareStatus::REJECTED);
                assert(reason == "unallocated-funds-prohibited");
            } else {
                assert(status == stratum::capnp::ShareStatus::ACCEPTED);
            }
        }

        // Case 4: Valid single full-allocation output with inflated coinbaseWeightNeed
        {
            uint8_t v1[64];
            size_t l1 = build_coinbase_output(v1, sizeof(v1), job_data.unallocated_sats, script_a.data(), script_a.size());
            auto [status, reason] = submit_vouts(4, 0x04, std::span<const uint8_t>(v1, l1), 1, 30000);
            assert(status == stratum::capnp::ShareStatus::ACCEPTED);
            io_context.provider->getTimer().afterDelay(30 * kj::MILLISECONDS).wait(waitScope);
            if (!allow_multi_output_shares) {
                assert(upstream_received_vout_count == 1);
                assert(upstream_received_need > 0 && upstream_received_need < 2000);
            } else {
                assert(upstream_received_need == 30000);
            }
        }

        pool->stop();
    };

    run_case(false, 29828, 29829);
    std::cout << "  [PASS] Default strict mode rejects multi-output/OP_RETURN/unallocated shares and clamps coinbaseWeightNeed!" << std::endl;
    run_case(true, 29830, 29831);
    std::cout << "  [PASS] Opt-in --allow-multi-output-shares permits multi-output/OP_RETURN/unallocated shares and unclamped coinbaseWeightNeed!" << std::endl;
}

int main() {
    test_pool_pplns_onchain_payouts_e2e();
    test_pool_vardiff_e2e();
    test_pool_job_history_and_upstream_response_e2e();
    test_pool_full_block_payouts_e2e();
    test_pool_multi_output_shares_guard_e2e();
    std::cout << "\n>>> ALL STRATUM POOL TESTS PASSED! <<<\n" << std::endl;
    return 0;
}
