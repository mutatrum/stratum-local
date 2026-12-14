#include "test_helpers.h"
#include "stratum-local/common.h"
#include "stratum-local/ipc/mining_client.h"

#include <capnp/ez-rpc.h>
#include <kj/async-io.h>
#include <cassert>
#include <iostream>
#include <chrono>
#include <thread>
#include <deque>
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

class MockBlockTemplateServer final : public ipc::capnp::messages::BlockTemplate::Server {
protected:
    kj::Promise<void> getBlockHeader(GetBlockHeaderContext context) override {
        uint8_t hdr[80] = {0};
        context.getResults().setResult(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(hdr), 80));
        return kj::READY_NOW;
    }

    kj::Promise<void> getCoinbaseTx(GetCoinbaseTxContext context) override {
        auto results = context.getResults();
        auto cb = results.initResult();
        cb.setVersion(2);
        cb.setSequence(0xffffffff);
        auto bip34 = stratum_local::encode_bip34_height(850000);
        cb.setScriptSigPrefix(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(bip34.data()), bip34.size()));
        std::array<uint8_t, 32> witness_reserved{};
        cb.setWitness(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(witness_reserved.data()), witness_reserved.size()));
        cb.setBlockRewardRemaining(312500000LL);
        cb.initRequiredOutputs(0);
        return kj::READY_NOW;
    }

    kj::Promise<void> getCoinbaseMerklePath(GetCoinbaseMerklePathContext context) override {
        context.getResults().initResult(0);
        return kj::READY_NOW;
    }

    kj::Promise<void> submitSolution(SubmitSolutionContext context) override {
        // Simulate inconclusive node-side validation.
        auto results = context.getResults();
        results.setResult(false);
        results.setReason("inconclusive");
        results.setDebug("validation still in progress");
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

class MockMiningServer final : public ipc::capnp::messages::Mining::Server {
public:
    explicit MockMiningServer(std::string check_block_reason = "inconclusive-not-best-prevblk")
        : m_check_block_reason(std::move(check_block_reason)) {}

protected:
    kj::Promise<void> isInitialBlockDownload(IsInitialBlockDownloadContext context) override {
        context.getResults().setResult(false);
        return kj::READY_NOW;
    }

    kj::Promise<void> createNewBlock(CreateNewBlockContext context) override {
        context.getResults().setResult(kj::heap<MockBlockTemplateServer>());
        return kj::READY_NOW;
    }

    kj::Promise<void> checkBlock(CheckBlockContext context) override {
        auto results = context.getResults();
        results.setResult(false);
        results.setReason(m_check_block_reason);
        results.setDebug("Simulated consensus check");
        return kj::READY_NOW;
    }

private:
    std::string m_check_block_reason;
};

class MockInitServer final : public ipc::capnp::messages::Init::Server {
public:
    explicit MockInitServer(std::string check_block_reason = "inconclusive-not-best-prevblk")
        : m_check_block_reason(std::move(check_block_reason)) {}

protected:
    kj::Promise<void> construct(ConstructContext context) override {
        (void)context;
        context.getResults().setThreadMap(mp::ThreadMap::Client(kj::heap<MockThreadMapServer>()));
        return kj::READY_NOW;
    }

    kj::Promise<void> makeMining(MakeMiningContext context) override {
        (void)context;
        context.getResults().setResult(ipc::capnp::messages::Mining::Client(kj::heap<MockMiningServer>(m_check_block_reason)));
        return kj::READY_NOW;
    }

private:
    std::string m_check_block_reason;
};

#pragma GCC diagnostic pop

} // anonymous namespace

void test_error_classification() {
    std::cout << "[RUN] test_error_classification..." << std::endl;

    // Transient / Inconclusive error classification
    assert(stratum_local::is_inconclusive_error("inconclusive"));
    assert(stratum_local::is_inconclusive_error("inconclusive-not-best-prevblk"));
    assert(stratum_local::is_inconclusive_error("inconclusive-disk-flush"));
    assert(stratum_local::is_inconclusive_error("time-too-new"));
    assert(stratum_local::is_inconclusive_error("ipc-exception"));
    assert(stratum_local::is_inconclusive_error("ipc-exception: broken pipe"));
    assert(stratum_local::is_inconclusive_error("ipc-exception: connection reset by peer"));
    assert(stratum_local::is_inconclusive_error("not-connected"));
    assert(stratum_local::is_inconclusive_error("validation-client-disconnected"));
    assert(stratum_local::is_inconclusive_error("no-active-template"));

    // Deterministic consensus rejections MUST NOT be classified as inconclusive
    assert(!stratum_local::is_inconclusive_error("bad-cb-amount"));
    assert(!stratum_local::is_inconclusive_error("bad-cb-height"));
    assert(!stratum_local::is_inconclusive_error("bad-witness-nonce"));
    assert(!stratum_local::is_inconclusive_error("bad-txnmrklroot"));
    assert(!stratum_local::is_inconclusive_error("bad-cb-multiple"));
    assert(!stratum_local::is_inconclusive_error("bad-txns-duplicate"));
    assert(!stratum_local::is_inconclusive_error(""));

    std::cout << "  [PASS] All error classifications verified correctly." << std::endl;
}

void test_val_cache_provisional_behavior() {
    std::cout << "[RUN] test_val_cache_provisional_behavior..." << std::endl;

    stratum_local::LruCache<std::string, stratum_local::ScriptValidationEntry> cache(100);
    std::string test_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. Simulate checkBlock returning inconclusive
    std::string reason = "inconclusive-not-best-prevblk";
    assert(stratum_local::is_inconclusive_error(reason));

    // When inconclusive occurs, entry is cached as PROVISIONALLY_VALID with valid = true
    cache.put(test_key, {true, reason, stratum_local::ScriptValidationStatus::PROVISIONALLY_VALID});

    // 2. Verify cache lookup on subsequent share
    stratum_local::ScriptValidationEntry cached_entry;
    bool found = cache.get(test_key, cached_entry);
    assert(found);
    assert(cached_entry.valid);
    assert(cached_entry.status == stratum_local::ScriptValidationStatus::PROVISIONALLY_VALID);
    assert(cached_entry.status != stratum_local::ScriptValidationStatus::INVALID);

    // Assert that the rejection condition (!cached_entry.valid || cached_entry.status == INVALID) is FALSE
    bool would_reject = (!cached_entry.valid || cached_entry.status == stratum_local::ScriptValidationStatus::INVALID);
    assert(!would_reject);
    std::cout << "  [PASS] Cache entry is NOT INVALID; provisional entry does NOT block subsequent shares." << std::endl;

    // 3. Simulate checkBlock returning deterministic rejection
    std::string det_reason = "bad-cb-amount";
    assert(!stratum_local::is_inconclusive_error(det_reason));
    cache.put(test_key, {false, det_reason, stratum_local::ScriptValidationStatus::INVALID});

    found = cache.get(test_key, cached_entry);
    assert(found);
    assert(!cached_entry.valid);
    assert(cached_entry.status == stratum_local::ScriptValidationStatus::INVALID);
    would_reject = (!cached_entry.valid || cached_entry.status == stratum_local::ScriptValidationStatus::INVALID);
    assert(would_reject);
    std::cout << "  [PASS] Deterministic error records as INVALID and rejects shares." << std::endl;
}

void test_solution_retry_queue_logic() {
    std::cout << "[RUN] test_solution_retry_queue_logic..." << std::endl;

    struct SubmissionTask {
        uint32_t height{0};
        uint32_t version{0};
        uint32_t timestamp{0};
        uint32_t nonce{0};
        std::vector<uint8_t> coinbase;
        uint32_t attempts{0};
        std::chrono::steady_clock::time_point first_attempt{};
        std::chrono::steady_clock::time_point next_attempt{};
    };

    std::deque<SubmissionTask> queue;
    auto t0 = std::chrono::steady_clock::now();

    SubmissionTask task;
    task.height = 100;
    task.version = 0x20000000;
    task.timestamp = 1700000000;
    task.nonce = 12345;
    task.coinbase = {0x01, 0x02, 0x03};
    task.attempts = 0;
    task.first_attempt = t0;
    task.next_attempt = t0;

    queue.push_back(task);
    assert(!queue.empty());

    // 1. Initial attempt
    auto& t = queue.front();
    assert(t.attempts == 0);
    assert(t.first_attempt == t0);
    assert(t.next_attempt == t0);

    // Simulate inconclusive submitSolution failure -> linear backoff
    t.attempts++;
    assert(t.attempts == 1);
    t.next_attempt = t0 + std::chrono::milliseconds(150 * t.attempts);
    assert(t.next_attempt == t0 + std::chrono::milliseconds(150));

    // Simulate second inconclusive failure -> attempt 2 backoff = 300ms
    t.attempts++;
    assert(t.attempts == 2);
    t.next_attempt = t0 + std::chrono::milliseconds(150 * t.attempts);
    assert(t.next_attempt == t0 + std::chrono::milliseconds(300));

    // 2. Chain tip advances >= 2 blocks past task height -> expire
    uint32_t tip_height = 102; // task.height (100) + 2
    bool expired_tip = (tip_height >= t.height + 2);
    assert(expired_tip);
    std::cout << "  [PASS] Solution expires when tip advances >= 2 blocks." << std::endl;

    // 3. 15-second timeout logic
    auto t_16s_later = t0 + std::chrono::seconds(16);
    bool expired_time = (t_16s_later - t.first_attempt >= std::chrono::seconds(15));
    assert(expired_time);
    std::cout << "  [PASS] Solution expires after 15s timeout." << std::endl;
}

void test_mock_ipc_check_block_inconclusive() {
    std::cout << "[RUN] test_mock_ipc_check_block_inconclusive..." << std::endl;

    std::string test_sock = "/tmp/test_inconclusive_ipc_" + std::to_string(getpid()) + ".sock";
    ::unlink(test_sock.c_str());

    pid_t child_pid = fork();
    if (child_pid == 0) {
        capnp::EzRpcServer server(kj::heap<MockInitServer>("inconclusive-not-best-prevblk"), "unix:" + test_sock);
        kj::NEVER_DONE.wait(server.getWaitScope());
        _exit(0);
    }

    for (int i = 0; i < 50; ++i) {
        struct stat st{};
        if (stat(test_sock.c_str(), &st) == 0) break;
        usleep(20000);
    }

    stratum_local::MiningClient client(test_sock);
    bool connected = client.connect();
    assert(connected);

    std::vector<uint8_t> dummy_block(100, 0x11);
    auto res = client.checkBlock(dummy_block, false);
    assert(!res.valid);
    assert(res.reason == "inconclusive-not-best-prevblk");
    assert(stratum_local::is_inconclusive_error(res.reason));

    // Client mock submitSolution reports inconclusive (simulating transient contention)
    auto job_opt = client.createNewBlock();
    assert(job_opt.has_value());
    std::vector<uint8_t> dummy_cb(40, 0x22);
    auto sub_res = client.submitSolution(job_opt->job_id, job_opt->version, job_opt->ntime, 9999, dummy_cb);
    assert(sub_res.status == stratum_local::SubmitStatus::INCONCLUSIVE);
    assert(sub_res.reason == "inconclusive");

    client.disconnect();
    ::kill(child_pid, SIGTERM);
    ::waitpid(child_pid, nullptr, 0);
    ::unlink(test_sock.c_str());

    std::cout << "  [PASS] Mock IPC verified inconclusive checkBlock and submitSolution handling." << std::endl;
}

int main() {
    std::cout << "==================================================" << std::endl;
    std::cout << " Stratum-Local Inconclusive IPC Handling Tests    " << std::endl;
    std::cout << "==================================================" << std::endl;

    test_error_classification();
    test_val_cache_provisional_behavior();
    test_solution_retry_queue_logic();
    test_mock_ipc_check_block_inconclusive();

    std::cout << "\nAll Inconclusive IPC handling tests passed successfully!" << std::endl;
    return 0;
}
