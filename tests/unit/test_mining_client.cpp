#include "test_helpers.h"
#include "stratum-local/ipc/mining_client.h"
#include "stratum-local/common.h"

#include <capnp/ez-rpc.h>
#include <kj/async-io.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <signal.h>

namespace {

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wnon-virtual-dtor"

class MockThreadServer final : public mp::Thread::Server {
public:
    explicit MockThreadServer(kj::StringPtr name) : m_name(kj::str(name)) {}
    kj::Promise<void> getName(GetNameContext context) override {
        capnp::MessageSize hint{1, 32};
        context.getResults(hint).setResult(m_name);
        return kj::READY_NOW;
    }
private:
    kj::String m_name;
};

class MockThreadMapServer final : public mp::ThreadMap::Server {
public:
    kj::Promise<void> makeThread(MakeThreadContext context) override {
        auto name = context.getParams().getName();
        capnp::MessageSize hint{1, 64};
        context.getResults(hint).setResult(mp::Thread::Client(kj::heap<MockThreadServer>(name)));
        return kj::READY_NOW;
    }
};

// Nonce selects the simulated node response so one mock can exercise every
// submission outcome.
constexpr uint32_t kNonceAccepted = 0x12345678;
constexpr uint32_t kNonceDuplicate = 0xD0000001;
constexpr uint32_t kNonceRejected = 0xBAD00001;
constexpr uint32_t kNonceInconclusive = 0x1C1C1C1C;
constexpr uint32_t kNonceEmptyReason = 0xE0000001;

class MockBlockTemplateBase : public ipc::capnp::messages::BlockTemplate::Server {
protected:
    kj::Promise<void> getBlockHeader(GetBlockHeaderContext context) override {
        uint8_t hdr[80] = {0};
        // version = 0x20000000
        hdr[3] = 0x20;
        // prevHash = 0xaa...
        std::memset(hdr + 4, 0xaa, 32);
        // ntime = 1700000000 = 0x6553f100
        hdr[68] = 0x00; hdr[69] = 0xf1; hdr[70] = 0x53; hdr[71] = 0x65;
        // nbits = 0x17058a97
        hdr[72] = 0x97; hdr[73] = 0x8a; hdr[74] = 0x05; hdr[75] = 0x17;

        context.getResults().setResult(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(hdr), 80));
        return kj::READY_NOW;
    }

    kj::Promise<void> getCoinbaseTx(GetCoinbaseTxContext context) override {
        auto results = context.getResults();
        auto cb = results.initResult();
        cb.setVersion(2);
        cb.setSequence(0xffffffff);

        auto bip34 = stratum_local::encode_bip34_height(840000);
        cb.setScriptSigPrefix(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(bip34.data()), bip34.size()));

        std::array<uint8_t, 32> witness_reserved{};
        cb.setWitness(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(witness_reserved.data()), witness_reserved.size()));

        cb.setBlockRewardRemaining(312500000LL);

        auto req_outs = cb.initRequiredOutputs(1);
        std::vector<uint8_t> segwit_out(38, 0x00); // 0 satoshis for SegWit commitment
        segwit_out[8] = 0x26; // script length 38
        segwit_out[9] = 0x6a; // OP_RETURN
        segwit_out[10] = 0x24; // OP_PUSHBYTES_36
        segwit_out[11] = 0xaa;
        segwit_out[12] = 0x21;
        segwit_out[13] = 0xa9;
        segwit_out[14] = 0xed;
        req_outs.set(0, kj::arrayPtr(reinterpret_cast<const capnp::byte*>(segwit_out.data()), segwit_out.size()));

        return kj::READY_NOW;
    }

    kj::Promise<void> getTxFees(GetTxFeesContext context) override {
        auto list = context.getResults().initResult(3);
        list.set(0, 1000);
        list.set(1, 2000);
        list.set(2, 3000);
        return kj::READY_NOW;
    }

    kj::Promise<void> getCoinbaseMerklePath(GetCoinbaseMerklePathContext context) override {
        auto results = context.getResults();
        auto list = results.initResult(2);
        std::array<uint8_t, 32> b1{1};
        std::array<uint8_t, 32> b2{2};
        list.set(0, kj::arrayPtr(reinterpret_cast<const capnp::byte*>(b1.data()), 32));
        list.set(1, kj::arrayPtr(reinterpret_cast<const capnp::byte*>(b2.data()), 32));
        return kj::READY_NOW;
    }

    kj::Promise<void> waitNext(WaitNextContext context) override {
        context.getResults().setResult(thisCap());
        return kj::READY_NOW;
    }

    kj::Promise<void> interruptWait(InterruptWaitContext context) override {
        (void)context;
        return kj::READY_NOW;
    }
};

// Bitcoin Core 32.x: submitSolution @10 returns reason/debug/result.
class MockBlockTemplateServer final : public MockBlockTemplateBase {
protected:
    kj::Promise<void> checkSolution(CheckSolutionContext context) override {
        auto params = context.getParams();
        assert(!params.getOptions().getCheckMerkleRoot());
        auto results = context.getResults();
        switch (params.getNonce()) {
        case kNonceRejected:
            results.setResult(false);
            results.setReason("bad-cb-amount");
            results.setDebug("coinbase pays too much");
            break;
        case kNonceInconclusive:
            results.setResult(false);
            results.setReason("inconclusive-not-best-prevblk");
            results.setDebug("template tip is stale");
            break;
        default:
            results.setResult(true);
            break;
        }
        return kj::READY_NOW;
    }

    kj::Promise<void> submitSolution(SubmitSolutionContext context) override {
        auto results = context.getResults();
        switch (context.getParams().getNonce()) {
        case kNonceDuplicate:
            results.setResult(false);
            results.setReason("duplicate");
            results.setDebug("block already known");
            break;
        case kNonceRejected:
            results.setResult(false);
            results.setReason("bad-txnmrklroot");
            results.setDebug("bad merkle root");
            break;
        case kNonceInconclusive:
            results.setResult(false);
            results.setReason("inconclusive");
            results.setDebug("validation still in progress");
            break;
        case kNonceEmptyReason:
            results.setResult(false);
            break;
        default:
            results.setResult(true);
            break;
        }
        return kj::READY_NOW;
    }
};

// Bitcoin Core 31.x: only submitSolutionOld7 @7 exists; @10 and checkSolution @11 stay unimplemented.
class MockBlockTemplateLegacyServer final : public MockBlockTemplateBase {
protected:
    kj::Promise<void> getBlock(GetBlockContext context) override {
        // Minimal valid 1-tx serialized block: 80-byte header + tx_count(1) + minimal legacy coinbase.
        std::vector<uint8_t> raw(80, 0x00);
        raw.push_back(0x01); // tx_count = 1
        // Minimal legacy coinbase tx: version(4) + vin_count(1) + outpoint(36) + scriptSig_len(1) + scriptSig(1) + seq(4) + vout_count(1) + value(8) + spk_len(1) + spk(1) + locktime(4)
        raw.insert(raw.end(), {0x02, 0x00, 0x00, 0x00}); // version
        raw.push_back(0x01); // vin_count
        raw.insert(raw.end(), 36, 0x00); // outpoint
        raw.push_back(0x01); // scriptSig len
        raw.push_back(0x51); // OP_1
        raw.insert(raw.end(), {0xff, 0xff, 0xff, 0xff}); // sequence
        raw.push_back(0x01); // vout_count
        raw.insert(raw.end(), 8, 0x00); // value
        raw.push_back(0x01); // spk len
        raw.push_back(0x51); // OP_1
        raw.insert(raw.end(), {0x00, 0x00, 0x00, 0x00}); // locktime
        context.getResults().setResult(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(raw.data()), raw.size()));
        return kj::READY_NOW;
    }

    kj::Promise<void> submitSolutionOld7(SubmitSolutionOld7Context context) override {
        context.getResults().setResult(true);
        return kj::READY_NOW;
    }
};

class MockMiningServer final : public ipc::capnp::messages::Mining::Server {
public:
    explicit MockMiningServer(bool legacy) : m_legacy(legacy) {}

protected:
    kj::Promise<void> isInitialBlockDownload(IsInitialBlockDownloadContext context) override {
        context.getResults().setResult(false);
        return kj::READY_NOW;
    }

    kj::Promise<void> getTip(GetTipContext context) override {
        auto results = context.getResults();
        results.setHasResult(true);
        auto ref = results.initResult();
        std::array<uint8_t, 32> tip_hash{};
        tip_hash.fill(0xaa);
        ref.setHash(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(tip_hash.data()), tip_hash.size()));
        ref.setHeight(839999);
        return kj::READY_NOW;
    }

    kj::Promise<void> createNewBlock(CreateNewBlockContext context) override {
        auto opts = context.getParams().getOptions();
        uint64_t expected_sigops = stratum_local::derive_coinbase_sigops_reserve(
            static_cast<uint32_t>(opts.getBlockReservedWeight()));
        assert(opts.getCoinbaseOutputMaxAdditionalSigops() == expected_sigops);
        if (m_legacy) {
            context.getResults().setResult(kj::heap<MockBlockTemplateLegacyServer>());
        } else {
            context.getResults().setResult(kj::heap<MockBlockTemplateServer>());
        }
        return kj::READY_NOW;
    }

    kj::Promise<void> checkBlock(CheckBlockContext context) override {
        context.getResults().setResult(true);
        return kj::READY_NOW;
    }

private:
    bool m_legacy;
};

class MockInitServer final : public ipc::capnp::messages::Init::Server {
public:
    explicit MockInitServer(bool legacy, int fail_make_mining_count = 0)
        : m_legacy(legacy), m_fail_make_mining_remaining(fail_make_mining_count) {}

protected:
    kj::Promise<void> construct(ConstructContext context) override {
        (void)context;
        context.getResults().setThreadMap(mp::ThreadMap::Client(kj::heap<MockThreadMapServer>()));
        return kj::READY_NOW;
    }

    kj::Promise<void> makeMining(MakeMiningContext context) override {
        if (m_fail_make_mining_remaining > 0) {
            --m_fail_make_mining_remaining;
            return KJ_EXCEPTION(FAILED, "node still starting up");
        }
        context.getResults().setResult(ipc::capnp::messages::Mining::Client(kj::heap<MockMiningServer>(m_legacy)));
        return kj::READY_NOW;
    }

private:
    bool m_legacy;
    int m_fail_make_mining_remaining{0};
};

#pragma GCC diagnostic pop

} // anonymous namespace

struct MockServerProcess {
    pid_t pid{-1};
    std::string socket_path;
};

MockServerProcess spawn_mock_server_at(std::string socket_path, bool legacy, int fail_make_mining_count = 0) {
    MockServerProcess proc;
    proc.socket_path = std::move(socket_path);
    ::unlink(proc.socket_path.c_str());

    proc.pid = fork();
    if (proc.pid == 0) {
        capnp::EzRpcServer server(kj::heap<MockInitServer>(legacy, fail_make_mining_count), "unix:" + proc.socket_path);
        kj::NEVER_DONE.wait(server.getWaitScope());
        _exit(0);
    }

    for (int i = 0; i < 50; ++i) {
        struct stat st{};
        if (stat(proc.socket_path.c_str(), &st) == 0) {
            break;
        }
        usleep(20000); // 20ms
    }
    return proc;
}

MockServerProcess spawn_mock_server(bool legacy) {
    std::string path = "/tmp/test_mining_ipc_" + std::to_string(getpid()) +
                       (legacy ? "_legacy.sock" : "_modern.sock");
    return spawn_mock_server_at(std::move(path), legacy, 0);
}

void stop_mock_server(MockServerProcess& proc) {
    ::kill(proc.pid, SIGTERM);
    ::waitpid(proc.pid, nullptr, 0);
    ::unlink(proc.socket_path.c_str());
}

void test_classifier() {
    using stratum_local::classify_submit_response;
    using stratum_local::SubmitStatus;

    assert(classify_submit_response(true, "", "").status == SubmitStatus::ACCEPTED);

    auto dup = classify_submit_response(false, "duplicate", "already have block");
    assert(dup.status == SubmitStatus::DUPLICATE);
    assert(dup.reason == "duplicate");

    assert(classify_submit_response(false, "inconclusive", "busy").status == SubmitStatus::INCONCLUSIVE);
    assert(classify_submit_response(false, "", "").status == SubmitStatus::INCONCLUSIVE);

    auto rejected = classify_submit_response(false, "bad-txnmrklroot", "bad merkle root");
    assert(rejected.status == SubmitStatus::REJECTED);
    assert(rejected.reason == "bad-txnmrklroot");
    assert(rejected.debug == "bad merkle root");

    std::cout << "  [PASS] submit response classifier distinguishes all outcomes." << std::endl;
}

void test_mining_client_ipc_flow() {
    std::cout << "[RUN] test_mining_client_ipc_flow..." << std::endl;

    auto mock = spawn_mock_server(/*legacy=*/false);

    stratum_local::MiningClient client(mock.socket_path);
    assert(!client.isConnected());

    bool connected = client.connect();
    assert(connected);
    assert(client.isConnected());
    assert(!client.usesLegacySubmit());
    std::cout << "  [PASS] EzRpcClient connected and exchanged ThreadMaps." << std::endl;

    // Verify createNewBlock template extraction
    auto job_opt = client.createNewBlock();
    assert(job_opt.has_value());
    const auto& job = *job_opt;

    assert(job.job_id > 1000000000u); // wall-clock seeded per BIP §4.5
    assert(job.height == 840000);
    {
        auto expected_head = stratum_local::encode_bip34_height(840000);
        expected_head.insert(expected_head.end(), {0x53, 0x4c, 0xff});
        assert(job.script_sig_head == expected_head);
    }
    assert(job.root_context.has_value());
    assert(client.getTemplateSigopsReserve() == stratum_local::DEFAULT_COINBASE_SIGOPS_COST);
    assert(job.root_context->max_coinbase_sigops_cost == stratum_local::DEFAULT_COINBASE_SIGOPS_COST);
    assert(job.version == 0x20000000);
    assert(job.unallocated_sats == 312500000ULL);
    assert(job.total_sats == 312500000ULL);
    assert(job.template_vout_count == 1);
    assert(job.template_vouts.size() == 38);
    assert(job.merkle_path.size() == 2);
    assert(job.tx_count == 4); // 1 coinbase + 3 tx fees
    // The reservation covers the block header and tx-count envelope, so the job
    // carries the coinbase ceiling rather than the raw reservation.
    assert(client.getTemplateReserve() == stratum_local::DEFAULT_BLOCK_RESERVED_WEIGHT);
    assert(job.root_context->max_coinbase_weight ==
           stratum_local::DEFAULT_BLOCK_RESERVED_WEIGHT - stratum_local::kCoinbaseEnvelopeWeightWu);
    assert(job.coinbase_weight_budget <= job.root_context->max_coinbase_weight);
    std::cout << "  [PASS] createNewBlock() extracted structured MiningJobData." << std::endl;

    // Verify checkBlock (legacy consensus pre-validation)
    std::vector<uint8_t> dummy_block(100, 0x42);
    auto check_res = client.checkBlock(dummy_block, false);
    assert(check_res.valid);
    std::cout << "  [PASS] checkBlock(checkPow = false) verified candidate block." << std::endl;

    // Verify BlockTemplate::checkSolution @11 (lightweight consensus pre-validation)
    std::vector<uint8_t> dummy_coinbase(50, 0x99);
    auto check_sol_ok = client.checkSolution(job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false);
    assert(check_sol_ok.valid);
    assert(!client.usesLegacyCheckSolution());

    auto check_sol_rej = client.checkSolution(job.job_id, job.version, job.ntime, kNonceRejected, dummy_coinbase, false);
    assert(!check_sol_rej.valid);
    assert(check_sol_rej.reason == "bad-cb-amount");
    assert(check_sol_rej.debug == "coinbase pays too much");

    auto check_sol_inc = client.checkSolution(job.job_id, job.version, job.ntime, kNonceInconclusive, dummy_coinbase, false);
    assert(!check_sol_inc.valid);
    assert(check_sol_inc.reason == "inconclusive-not-best-prevblk");
    assert(stratum_local::is_inconclusive_error(check_sol_inc.reason));

    auto check_sol_missing = client.checkSolution(999999, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false);
    assert(!check_sol_missing.valid);
    assert(check_sol_missing.reason == "no-active-template");
    assert(stratum_local::is_inconclusive_error(check_sol_missing.reason));
    std::cout << "  [PASS] checkSolution @11 verified valid, rejected, inconclusive, and missing-template paths." << std::endl;

    // Verify async startCheckSolution() runs concurrently with waitNext() at concurrency 1
    bool async_cb_fired = false;
    stratum_local::CheckBlockResult async_res{};
    bool started = client.startCheckSolution(
        job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false,
        [&](stratum_local::CheckBlockResult res) {
            async_cb_fired = true;
            async_res = std::move(res);
        });
    assert(started);
    assert(client.hasInFlightCheckSolution());
    // Concurrency is capped at 1 in-flight validation
    bool second_started = client.startCheckSolution(
        job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false,
        [](stratum_local::CheckBlockResult) {});
    assert(!second_started);
    // Driving waitNext() pumps the KJ event loop and completes the async checkSolution without interrupting waitNext()
    auto concurrent_next = client.waitNext(0.0, 0);
    assert(concurrent_next.has_value());
    assert(async_cb_fired);
    assert(async_res.valid);
    assert(!client.hasInFlightCheckSolution());
    std::cout << "  [PASS] startCheckSolution() ran asynchronously alongside waitNext() with concurrency 1." << std::endl;

    auto submit = [&](uint32_t nonce) {
        return client.submitSolution(job.job_id, job.version, job.ntime, nonce, dummy_coinbase);
    };

    auto accepted = submit(kNonceAccepted);
    assert(accepted.status == stratum_local::SubmitStatus::ACCEPTED);
    std::cout << "  [PASS] submitSolution @10 accepted the block." << std::endl;

    auto duplicate = submit(kNonceDuplicate);
    assert(duplicate.status == stratum_local::SubmitStatus::DUPLICATE);
    assert(duplicate.reason == "duplicate");
    std::cout << "  [PASS] submitSolution @10 reported a duplicate." << std::endl;

    auto rejected = submit(kNonceRejected);
    assert(rejected.status == stratum_local::SubmitStatus::REJECTED);
    assert(rejected.reason == "bad-txnmrklroot");
    assert(rejected.debug == "bad merkle root");
    std::cout << "  [PASS] submitSolution @10 surfaced rejection reason and debug." << std::endl;

    auto inconclusive = submit(kNonceInconclusive);
    assert(inconclusive.status == stratum_local::SubmitStatus::INCONCLUSIVE);
    assert(inconclusive.reason == "inconclusive");
    std::cout << "  [PASS] submitSolution @10 reported inconclusive validation." << std::endl;

    auto empty_reason = submit(kNonceEmptyReason);
    assert(empty_reason.status == stratum_local::SubmitStatus::INCONCLUSIVE);
    std::cout << "  [PASS] submitSolution @10 treated an empty failure reason as inconclusive." << std::endl;

    // Verify submitSolution with non-existent job_id fails safely
    auto invalid_res = client.submitSolution(999999, job.version, job.ntime, kNonceAccepted, dummy_coinbase);
    assert(invalid_res.status == stratum_local::SubmitStatus::INCONCLUSIVE);
    assert(invalid_res.reason == "no-active-template");
    std::cout << "  [PASS] submitSolution with unknown job_id rejected cleanly." << std::endl;

    // Verify retainTemplates
    client.retainTemplates({job.job_id});
    assert(submit(kNonceAccepted).status == stratum_local::SubmitStatus::ACCEPTED);
    std::cout << "  [PASS] retainTemplates preserved valid template capability." << std::endl;

    // A changed reservation applies on the next createNewBlock; waitNext() rebuilds
    // the retained template with the reservation it captured.
    client.setBlockReservedWeight(stratum_local::MIN_BLOCK_RESERVED_WEIGHT);
    auto lagged = client.waitNext(0.0, 0);
    assert(lagged.has_value());
    assert(lagged->job_id == concurrent_next->job_id + 1);
    assert(lagged->root_context.has_value());
    assert(client.getTemplateReserve() == stratum_local::DEFAULT_BLOCK_RESERVED_WEIGHT);
    assert(lagged->root_context->max_coinbase_weight ==
           stratum_local::DEFAULT_BLOCK_RESERVED_WEIGHT - stratum_local::kCoinbaseEnvelopeWeightWu);

    auto rebuilt = client.createNewBlock();
    assert(rebuilt.has_value());
    assert(rebuilt->root_context.has_value());
    assert(client.getTemplateReserve() == stratum_local::MIN_BLOCK_RESERVED_WEIGHT);
    assert(rebuilt->root_context->max_coinbase_weight ==
           stratum_local::MIN_BLOCK_RESERVED_WEIGHT - stratum_local::kCoinbaseEnvelopeWeightWu);

    // Large reservation scales coinbaseOutputMaxAdditionalSigops smoothly
    client.setBlockReservedWeight(100000);
    auto scaled = client.createNewBlock();
    assert(scaled.has_value());
    assert(scaled->root_context.has_value());
    assert(client.getTemplateSigopsReserve() == stratum_local::derive_coinbase_sigops_reserve(100000));
    assert(scaled->root_context->max_coinbase_sigops_cost == stratum_local::derive_coinbase_sigops_reserve(100000));
    assert(scaled->root_context->max_coinbase_sigops_cost > stratum_local::DEFAULT_COINBASE_SIGOPS_COST);
    std::cout << "  [PASS] Reservation changes take effect on the next createNewBlock only." << std::endl;

    // Verify getTip() and cloneLatestTemplateJobId() for lightweight quiet-mempool refreshes
    auto tip_opt = client.getTip();
    assert(tip_opt.has_value());
    assert(tip_opt->height == 839999);
    assert(tip_opt->hash == job.prev_hash);

    uint32_t cloned_id = client.cloneLatestTemplateJobId();
    assert(cloned_id != 0 && cloned_id != scaled->job_id);
    auto cloned_submit = client.submitSolution(
        cloned_id, scaled->version, scaled->ntime + 25, kNonceAccepted, dummy_coinbase);
    assert(cloned_submit.status == stratum_local::SubmitStatus::ACCEPTED);
    client.retainTemplates({cloned_id});
    assert(client.submitSolution(
        cloned_id, scaled->version, scaled->ntime + 25, kNonceAccepted, dummy_coinbase).status ==
           stratum_local::SubmitStatus::ACCEPTED);
    std::cout << "  [PASS] getTip() and cloneLatestTemplateJobId() verified." << std::endl;

    client.disconnect();
    assert(!client.isConnected());
    assert(!client.getTip().has_value());
    assert(client.cloneLatestTemplateJobId() == 0);
    std::cout << "  [PASS] Disconnected cleanly." << std::endl;

    stop_mock_server(mock);
}

void test_mining_client_legacy_fallback() {
    std::cout << "[RUN] test_mining_client_legacy_fallback..." << std::endl;

    auto mock = spawn_mock_server(/*legacy=*/true);

    stratum_local::MiningClient client(mock.socket_path);
    assert(client.connect());
    assert(!client.usesLegacySubmit());
    assert(!client.usesLegacyCheckSolution());

    auto job_opt = client.createNewBlock();
    assert(job_opt.has_value());
    const auto& job = *job_opt;
    std::vector<uint8_t> dummy_coinbase(50, 0x99);

    auto first_check = client.checkSolution(job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false);
    assert(first_check.valid);
    assert(client.usesLegacyCheckSolution());

    auto second_check = client.checkSolution(job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase, false);
    assert(second_check.valid);
    assert(client.usesLegacyCheckSolution());
    std::cout << "  [PASS] checkSolution fell back to getBlock() + checkBlock() on legacy node." << std::endl;

    auto first = client.submitSolution(job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase);
    assert(first.status == stratum_local::SubmitStatus::ACCEPTED);
    assert(client.usesLegacySubmit());
    std::cout << "  [PASS] @10 unimplemented on 31.x fell back to submitSolutionOld7 @7." << std::endl;

    auto second = client.submitSolution(job.job_id, job.version, job.ntime, kNonceAccepted, dummy_coinbase);
    assert(second.status == stratum_local::SubmitStatus::ACCEPTED);
    assert(client.usesLegacySubmit());
    std::cout << "  [PASS] Subsequent submissions use the cached legacy method." << std::endl;

    client.disconnect();
    stop_mock_server(mock);
}

void test_mining_client_obtain_mining_failure_teardown() {
    std::cout << "[RUN] test_mining_client_obtain_mining_failure_teardown..." << std::endl;

    std::string sock_path = "/tmp/test_mining_ipc_" + std::to_string(getpid()) + "_fail_mining.sock";
    auto mock = spawn_mock_server_at(sock_path, /*legacy=*/false, /*fail_make_mining_count=*/1);

    stratum_local::MiningClient client(mock.socket_path);
    // First connect fails inside obtainMining(); must tear down cleanly and NOT wedge in m_connected=true.
    assert(!client.connect());
    assert(!client.isConnected());

    // Second connect must actually retry and succeed once makeMining() is ready.
    assert(client.connect());
    assert(client.isConnected());
    std::cout << "  [PASS] Failed obtainMining() tore down cleanly and subsequent connect() succeeded." << std::endl;

    client.disconnect();
    stop_mock_server(mock);
}

void test_mining_client_cookie_shutdown_guard() {
    std::cout << "[RUN] test_mining_client_cookie_shutdown_guard..." << std::endl;

    namespace fs = std::filesystem;
    std::string dir = "/tmp/test_mining_cookie_" + std::to_string(getpid());
    fs::remove_all(dir);
    fs::create_directories(dir);
    std::string sock_path = dir + "/node.sock";
    std::string cookie_path = dir + "/.cookie";

    {
        std::ofstream f(cookie_path);
        f << "__cookie__:secret";
    }

    auto mock = spawn_mock_server_at(sock_path, /*legacy=*/false);
    stratum_local::MiningClient client(mock.socket_path);

    // Initial connect observes .cookie next to node.sock and latches the guard.
    assert(client.connect());
    assert(client.isConnected());
    client.disconnect();

    // Simulate bitcoin-node deleting .cookie at the start of shutdown while node.sock still exists.
    fs::remove(cookie_path);
    assert(!client.connect());
    assert(!client.isConnected());
    std::cout << "  [PASS] Reconnect blocked while .cookie is absent during shutdown." << std::endl;

    // Simulate bitcoin-node restarting and recreating .cookie.
    {
        std::ofstream f(cookie_path);
        f << "__cookie__:newsecret";
    }
    assert(client.connect());
    assert(client.isConnected());
    std::cout << "  [PASS] Reconnect succeeded once .cookie reappeared." << std::endl;

    client.disconnect();
    stop_mock_server(mock);
    fs::remove_all(dir);
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << " Stratum-Local Phase 4 IPC Unit Tests   " << std::endl;
    std::cout << "========================================" << std::endl;

    test_classifier();
    test_mining_client_ipc_flow();
    test_mining_client_legacy_fallback();
    test_mining_client_obtain_mining_failure_teardown();
    test_mining_client_cookie_shutdown_guard();

    std::cout << "All Stratum-Local Phase 4 tests passed successfully!" << std::endl;
    return 0;
}
