#include "stratum-local/ipc/mining_client.h"
#include "crypto/common.h"
#include "stratum-local/common.h"

#include <kj/debug.h>
#include <sys/stat.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iostream>

namespace stratum_local {

namespace {

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wnon-virtual-dtor"
class ThreadServer final : public mp::Thread::Server {
public:
    explicit ThreadServer(kj::StringPtr name) : m_name(kj::str(name)) {}

    kj::Promise<void> getName(GetNameContext context) override {
        capnp::MessageSize hint{1, 32};
        context.getResults(hint).setResult(m_name);
        return kj::READY_NOW;
    }
private:
    kj::String m_name;
};

class ThreadMapServer final : public mp::ThreadMap::Server {
public:
    kj::Promise<void> makeThread(MakeThreadContext context) override {
        auto name = context.getParams().getName();
        capnp::MessageSize hint{1, 64};
        context.getResults(hint).setResult(mp::Thread::Client(kj::heap<ThreadServer>(name)));
        return kj::READY_NOW;
    }
};
class ValidationTaskErrorHandler final : public kj::TaskSet::ErrorHandler {
public:
    explicit ValidationTaskErrorHandler(std::function<void(kj::Exception&&)> on_error)
        : m_on_error(std::move(on_error)) {}

    void taskFailed(kj::Exception&& exception) override {
        if (m_on_error) {
            m_on_error(std::move(exception));
        }
    }

private:
    std::function<void(kj::Exception&&)> m_on_error;
};
#pragma GCC diagnostic pop

std::string cookiePathForSocket(const std::string& socket_path) {
    const auto last_slash = socket_path.find_last_of('/');
    if (last_slash != std::string::npos) {
        return socket_path.substr(0, last_slash) + "/.cookie";
    }
    return ".cookie";
}

bool fileExists(const std::string& path) {
    struct stat st{};
    return (stat(path.c_str(), &st) == 0);
}

bool isSocketReady(const std::string& socket_path, bool require_cookie) {
    if (!fileExists(socket_path)) {
        return false;
    }
    if (require_cookie && !fileExists(cookiePathForSocket(socket_path))) {
        return false;
    }
    return true;
}

bool is_unimplemented_method(const kj::Exception& e) {
    if (e.getType() == kj::Exception::Type::UNIMPLEMENTED) {
        return true;
    }
    std::string desc = e.getDescription().cStr();
    std::transform(desc.begin(), desc.end(), desc.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return desc.find("not implemented") != std::string::npos ||
           desc.find("unknown method") != std::string::npos ||
           desc.find("unimplemented") != std::string::npos;
}

bool parse_template_block_coinbase_bounds(
    std::span<const uint8_t> raw_block,
    uint64_t& total_tx_count,
    size_t& vtx1_offset) {
    const size_t raw_size = raw_block.size();
    total_tx_count = 1;
    vtx1_offset = raw_size;
    if (raw_size < 80) {
        return false;
    }

    uint64_t tx_count = 0;
    size_t consumed = 0;
    if (!read_compact_size(raw_block.subspan(80), tx_count, consumed)) {
        return false;
    }
    total_tx_count = tx_count;
    size_t offset = 80 + consumed;
    if (offset + 4 > raw_size) {
        return false;
    }

    offset += 4; // version
    bool has_witness = false;
    if (offset + 2 <= raw_size && raw_block[offset] == 0x00) {
        has_witness = true;
        offset += 2; // marker + flag
    }

    uint64_t vin_count = 0;
    size_t cs_len = 0;
    if (offset > raw_size || !read_compact_size(raw_block.subspan(offset), vin_count, cs_len)) {
        return false;
    }
    offset += cs_len;
    for (uint64_t i = 0; i < vin_count; ++i) {
        if (offset + 36 > raw_size) {
            return false;
        }
        offset += 36; // outpoint
        uint64_t ss_len = 0;
        if (!read_compact_size(raw_block.subspan(offset), ss_len, cs_len) ||
            ss_len > raw_size - offset - cs_len ||
            cs_len + ss_len + 4 > raw_size - offset) {
            return false;
        }
        offset += cs_len + ss_len + 4; // scriptSig + sequence
    }

    uint64_t vout_count = 0;
    if (offset > raw_size || !read_compact_size(raw_block.subspan(offset), vout_count, cs_len)) {
        return false;
    }
    offset += cs_len;
    for (uint64_t i = 0; i < vout_count; ++i) {
        if (offset + 8 > raw_size) {
            return false;
        }
        offset += 8; // value
        uint64_t spk_len = 0;
        if (!read_compact_size(raw_block.subspan(offset), spk_len, cs_len) ||
            spk_len > raw_size - offset - cs_len) {
            return false;
        }
        offset += cs_len + spk_len;
    }

    if (has_witness) {
        for (uint64_t i = 0; i < vin_count; ++i) {
            uint64_t stack_count = 0;
            if (offset > raw_size || !read_compact_size(raw_block.subspan(offset), stack_count, cs_len)) {
                return false;
            }
            offset += cs_len;
            for (uint64_t j = 0; j < stack_count; ++j) {
                uint64_t item_len = 0;
                if (offset > raw_size ||
                    !read_compact_size(raw_block.subspan(offset), item_len, cs_len) ||
                    item_len > raw_size - offset - cs_len) {
                    return false;
                }
                offset += cs_len + item_len;
            }
        }
    }

    if (offset + 4 > raw_size) {
        return false;
    }
    offset += 4; // locktime
    vtx1_offset = offset;
    return true;
}

} // anonymous namespace

SubmitSolutionResult classify_submit_response(bool accepted, std::string reason, std::string debug) {
    SubmitSolutionResult result;
    result.reason = std::move(reason);
    result.debug = std::move(debug);
    if (accepted) {
        result.status = SubmitStatus::ACCEPTED;
    } else if (result.reason == "duplicate") {
        result.status = SubmitStatus::DUPLICATE;
    } else if (result.reason.empty() || result.reason == "inconclusive") {
        result.status = SubmitStatus::INCONCLUSIVE;
    } else {
        result.status = SubmitStatus::REJECTED;
    }
    return result;
}

MiningClient::MiningClient(std::string socket_path)
    : m_socket_path(std::move(socket_path)) {
    // Seed jobId from wall-clock seconds so restarts do not collide with recent pre-restart job IDs (BIP §4.5).
    const auto now_s = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    m_next_job_id.store(now_s == 0 ? 1u : now_s, std::memory_order_relaxed);
}

MiningClient::~MiningClient() {
    disconnect();
}

bool MiningClient::connect() {
    if (isConnected()) {
        return true;
    }

    if (!isSocketReady(m_socket_path, m_cookie_observed)) {
        return false;
    }

    try {
        m_rpc_client = std::make_unique<capnp::EzRpcClient>("unix:" + m_socket_path);
        auto& ws = m_rpc_client->getWaitScope();
        auto init = m_rpc_client->getMain<ipc::capnp::messages::Init>();

        // 1. Set up callback thread map
        m_our_threadmap = mp::ThreadMap::Client(kj::heap<ThreadMapServer>());
        {
            auto mk = m_our_threadmap.makeThreadRequest();
            mk.setName("sl-server-callback");
            m_callback_thread = mk.send().wait(ws).getResult();
        }

        // 2. Exchange thread maps with bitcoind
        {
            auto req = init.constructRequest();
            req.setThreadMap(m_our_threadmap);
            m_server_threadmap = req.send().wait(ws).getThreadMap();
        }
        {
            auto mk = m_server_threadmap.makeThreadRequest();
            mk.setName("bitcoin-execution");
            m_exec_thread = mk.send().wait(ws).getResult();
        }
        {
            auto mk = m_server_threadmap.makeThreadRequest();
            mk.setName("bitcoin-validation");
            m_val_exec_thread = mk.send().wait(ws).getResult();
        }

        m_validation_error_handler = std::make_unique<ValidationTaskErrorHandler>(
            [this](kj::Exception&& e) {
                m_check_in_flight = false;
                auto cb = std::move(m_in_flight_check_cb);
                m_in_flight_check_cb = nullptr;
                if (cb) {
                    cb({false, std::string("ipc-exception: ") + e.getDescription().cStr(), ""});
                }
            });
        m_validation_tasks = std::make_unique<kj::TaskSet>(*m_validation_error_handler);

        m_connected.store(true);
    } catch (const kj::Exception&) {
        disconnect();
        return false;
    }

    if (!obtainMining()) {
        // Release the half-open IPC transport immediately so we never wedge in
        // (m_connected=true, m_have_mining=false) or hold bitcoin-node's IPC
        // server drain open during shutdown.
        disconnect();
        return false;
    }

    if (!m_cookie_observed && fileExists(cookiePathForSocket(m_socket_path))) {
        m_cookie_observed = true;
    }
    return true;
}

void MiningClient::disconnect() {
    m_connected.store(false);
    m_have_mining.store(false);
    m_has_template.store(false);
    m_was_reconnected.store(true);
    m_legacy_submit = false;
    m_legacy_check_solution = false;
    // Cancel any in-flight async checkSolution() BEFORE tearing down m_rpc_client.
    m_validation_tasks.reset();
    m_validation_error_handler.reset();
    m_check_in_flight = false;
    auto pending_cb = std::move(m_in_flight_check_cb);
    m_in_flight_check_cb = nullptr;
    m_templates.clear();
    m_latest_job_id = 0;
    m_mining = nullptr;
    m_val_exec_thread = nullptr;
    m_exec_thread = nullptr;
    m_callback_thread = nullptr;
    m_server_threadmap = nullptr;
    m_our_threadmap = nullptr;
    m_rpc_client.reset();
    if (pending_cb) {
        pending_cb({false, "validation-client-disconnected", ""});
    }
}

bool MiningClient::isConnected() const {
    return m_connected.load() && m_have_mining.load();
}

bool MiningClient::obtainMining() {
    if (!m_rpc_client || !m_connected.load()) {
        return false;
    }

    try {
        auto& ws = m_rpc_client->getWaitScope();
        auto init = m_rpc_client->getMain<ipc::capnp::messages::Init>();

        auto req = init.makeMiningRequest();
        fillContext(req.initContext());
        m_mining = req.send().wait(ws).getResult();

        // Probe capability to verify it is responsive
        auto probe = m_mining.isInitialBlockDownloadRequest();
        fillContext(probe.initContext());
        probe.send().wait(ws);

        m_have_mining.store(true);
        return true;
    } catch (const kj::Exception&) {
        m_have_mining.store(false);
        return false;
    }
}

std::optional<ChainTip> MiningClient::getTip() {
    if (!isConnected()) {
        return std::nullopt;
    }

    try {
        auto& ws = m_rpc_client->getWaitScope();
        auto req = m_mining.getTipRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);
        if (!resp.getHasResult()) {
            return std::nullopt;
        }
        auto ref = resp.getResult();
        auto hash_data = ref.getHash();
        if (hash_data.size() != 32) {
            return std::nullopt;
        }
        ChainTip tip;
        std::memcpy(tip.hash.data(), hash_data.begin(), 32);
        tip.height = ref.getHeight();
        return tip;
    } catch (const kj::Exception&) {
        disconnect();
        return std::nullopt;
    }
}

uint32_t MiningClient::cloneLatestTemplateJobId() {
    if (!isConnected() || !m_has_template.load() || m_latest_job_id == 0) {
        return 0;
    }
    auto it = m_templates.find(m_latest_job_id);
    if (it == m_templates.end()) {
        return 0;
    }
    uint32_t job_id = m_next_job_id.fetch_add(1);
    if (job_id == 0) {
        job_id = m_next_job_id.fetch_add(1);
    }
    m_templates.insert_or_assign(job_id, it->second);
    m_latest_job_id = job_id;
    return job_id;
}

std::optional<MiningJobData> MiningClient::createNewBlock() {
    if (!isConnected()) {
        if (!connect()) return std::nullopt;
    }

    try {
        auto& ws = m_rpc_client->getWaitScope();
        auto req = m_mining.createNewBlockRequest();
        fillContext(req.initContext());

        auto opts = req.initOptions();
        opts.setUseMempool(true);
        opts.setBlockReservedWeight(m_block_reserved_weight);
        uint32_t sigops_reserve = stratum_local::derive_coinbase_sigops_reserve(m_block_reserved_weight);
        opts.setCoinbaseOutputMaxAdditionalSigops(sigops_reserve);

        auto resp = req.send().wait(ws);
        auto tpl = resp.getResult();
        m_template_reserve = m_block_reserved_weight;
        m_template_sigops_reserve = sigops_reserve;
        uint32_t job_id = m_next_job_id.fetch_add(1);
        if (job_id == 0) {
            job_id = m_next_job_id.fetch_add(1);
        }
        m_templates.insert_or_assign(job_id, tpl);
        m_latest_job_id = job_id;
        m_has_template.store(true);

        return extractJobData(tpl, job_id);
    } catch (const kj::Exception& e) {
        // Bitcoin Core 32+ rejects out-of-range IPC template options instead of clamping
        // them, so surface the reason rather than silently reconnecting in a loop.
        SL_LOG_ERROR("[IPC] createNewBlock: " << e.getDescription().cStr()
                     << " (check node -blockreservedweight/-blockmaxweight; the node requires "
                        "-blockmaxweight >= -blockreservedweight)");
        disconnect();
        return std::nullopt;
    }
}

std::optional<MiningJobData> MiningClient::waitNext(double timeout_seconds, int64_t fee_threshold) {
    if (!m_has_template.load()) {
        return createNewBlock();
    }

    try {
        auto it = m_templates.find(m_latest_job_id);
        if (it == m_templates.end()) {
            return createNewBlock();
        }

        auto& ws = m_rpc_client->getWaitScope();
        auto req = it->second.waitNextRequest();
        fillContext(req.initContext());

        auto opts = req.initOptions();
        opts.setTimeout(timeout_seconds * 1000.0);
        opts.setFeeThreshold(fee_threshold);

        auto resp = req.send().wait(ws);
        if (!resp.hasResult()) {
            return std::nullopt;
        }
        auto tpl = resp.getResult();
        uint32_t job_id = m_next_job_id.fetch_add(1);
        if (job_id == 0) {
            job_id = m_next_job_id.fetch_add(1);
        }
        m_templates.insert_or_assign(job_id, tpl);
        m_latest_job_id = job_id;
        m_has_template.store(true);

        return extractJobData(tpl, job_id);
    } catch (const kj::Exception& e) {
        SL_LOG_ERROR("[IPC] waitNext: " << e.getDescription().cStr());
        disconnect();
        return std::nullopt;
    }
}

void MiningClient::interruptWait() {
    if (!m_has_template.load()) {
        return;
    }

    try {
        auto it = m_templates.find(m_latest_job_id);
        if (it != m_templates.end()) {
            auto req = it->second.interruptWaitRequest();
            // interruptWait is non-blocking / void without context
            auto promise = req.send();
            (void)promise;
        }
    } catch (const kj::Exception&) {
        // Stale template cancellation failure is non-fatal
    }
}

CheckBlockResult MiningClient::checkBlock(const std::vector<uint8_t>& raw_block, bool check_pow) {
    if (!isConnected()) {
        return {false, "not-connected", ""};
    }

    try {
        auto& ws = m_rpc_client->getWaitScope();
        auto req = m_mining.checkBlockRequest();
        fillContext(req.initContext());

        req.setBlock(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(raw_block.data()), raw_block.size()));
        auto opts = req.initOptions();
        // Skip redundant O(N) full Merkle tree recomputation in bitcoind TestBlockValidity;
        // stratum-local already computes and verifies the Merkle root via fold_merkle_root.
        opts.setCheckMerkleRoot(false);
        opts.setCheckPow(check_pow);

        auto resp = req.send().wait(ws);
        std::string reason = resp.getReason().cStr();
        std::string debug = resp.getDebug().cStr();
        return {resp.getResult(), std::move(reason), std::move(debug)};
    } catch (const kj::Exception& e) {
        return {false, std::string("ipc-exception: ") + e.getDescription().cStr(), ""};
    }
}

kj::Promise<CheckBlockResult> MiningClient::runLegacyCheckSolutionAsync(
    ipc::capnp::messages::BlockTemplate::Client tpl,
    uint32_t version,
    uint32_t timestamp,
    uint32_t nonce,
    std::vector<uint8_t> coinbase_tx,
    bool check_pow) {
    auto req = tpl.getBlockRequest();
    fillValidationContext(req.initContext());
    return req.send().then(
        [this, version, timestamp, nonce, cb = std::move(coinbase_tx), check_pow](auto resp) -> kj::Promise<CheckBlockResult> {
            auto block_data = resp.getResult();
            if (block_data.size() < 80) {
                return CheckBlockResult{false, "ipc-exception: truncated getBlock response", ""};
            }

            std::span<const uint8_t> raw_template(
                reinterpret_cast<const uint8_t*>(block_data.begin()), block_data.size());
            uint64_t total_tx_count = 1;
            size_t vtx1_offset = raw_template.size();
            if (!parse_template_block_coinbase_bounds(raw_template, total_tx_count, vtx1_offset)) {
                return CheckBlockResult{false, "ipc-exception: failed to parse template block coinbase bounds", ""};
            }

            std::array<uint8_t, 80> header{};
            std::memcpy(header.data(), raw_template.data(), 80);
            WriteLE32(header.data() + 0, version);
            WriteLE32(header.data() + 68, timestamp);
            WriteLE32(header.data() + 76, nonce);

            auto candidate_raw_block = assemble_raw_block(
                header, total_tx_count, cb, raw_template, vtx1_offset);

            auto chk = m_mining.checkBlockRequest();
            fillValidationContext(chk.initContext());
            chk.setBlock(kj::arrayPtr(
                reinterpret_cast<const capnp::byte*>(candidate_raw_block.data()),
                candidate_raw_block.size()));
            auto opts = chk.initOptions();
            opts.setCheckMerkleRoot(false);
            opts.setCheckPow(check_pow);

            return chk.send().then([](auto chk_resp) -> CheckBlockResult {
                return {chk_resp.getResult(), chk_resp.getReason().cStr(), chk_resp.getDebug().cStr()};
            });
        }).catch_([](kj::Exception&& e) -> CheckBlockResult {
            return {false, std::string("ipc-exception: ") + e.getDescription().cStr(), ""};
        });
}

kj::Promise<CheckBlockResult> MiningClient::runCheckSolutionAsync(
    ipc::capnp::messages::BlockTemplate::Client tpl,
    uint32_t version,
    uint32_t timestamp,
    uint32_t nonce,
    std::vector<uint8_t> coinbase_tx,
    bool check_pow) {
    if (m_legacy_check_solution) {
        return runLegacyCheckSolutionAsync(
            std::move(tpl), version, timestamp, nonce, std::move(coinbase_tx), check_pow);
    }

    auto req = tpl.checkSolutionRequest();
    fillValidationContext(req.initContext());
    req.setVersion(version);
    req.setTimestamp(timestamp);
    req.setNonce(nonce);
    req.setCoinbase(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(coinbase_tx.data()), coinbase_tx.size()));
    auto opts = req.initOptions();
    // AddMerkleRootAndCoinbase() computes hashMerkleRoot on the node before
    // TestBlockValidity(); skipping checkMerkleRoot avoids redundant O(N)
    // recomputation under cs_main.
    opts.setCheckMerkleRoot(false);
    opts.setCheckPow(check_pow);

    return req.send().then(
        [](auto resp) -> kj::Promise<CheckBlockResult> {
            return CheckBlockResult{resp.getResult(), resp.getReason().cStr(), resp.getDebug().cStr()};
        },
        [this, tpl = std::move(tpl), version, timestamp, nonce, cb = std::move(coinbase_tx), check_pow](
            kj::Exception&& e) mutable -> kj::Promise<CheckBlockResult> {
            if (!is_unimplemented_method(e)) {
                return CheckBlockResult{false, std::string("ipc-exception: ") + e.getDescription().cStr(), ""};
            }
            if (!m_legacy_check_solution) {
                m_legacy_check_solution = true;
                SL_LOG_INFO("[IPC] Node does not implement BlockTemplate::checkSolution (@11); falling back to getBlock() + checkBlock()");
            }
            return runLegacyCheckSolutionAsync(
                std::move(tpl), version, timestamp, nonce, std::move(cb), check_pow);
        });
}

bool MiningClient::startCheckSolution(
    uint32_t job_id,
    uint32_t version,
    uint32_t timestamp,
    uint32_t nonce,
    std::vector<uint8_t> coinbase_tx,
    bool check_pow,
    std::function<void(CheckBlockResult)> on_complete) {
    if (m_check_in_flight) {
        return false;
    }
    if (!isConnected() || !m_validation_tasks) {
        if (on_complete) {
            on_complete({false, "not-connected", ""});
        }
        return true;
    }

    auto it = m_templates.find(job_id);
    if (it == m_templates.end()) {
        if (on_complete) {
            on_complete({false, "no-active-template", ""});
        }
        return true;
    }

    m_check_in_flight = true;
    m_in_flight_check_cb = std::move(on_complete);
    auto promise = runCheckSolutionAsync(
        it->second, version, timestamp, nonce, std::move(coinbase_tx), check_pow);
    m_validation_tasks->add(promise.then([this](CheckBlockResult res) {
        m_check_in_flight = false;
        auto cb = std::move(m_in_flight_check_cb);
        m_in_flight_check_cb = nullptr;
        if (cb) {
            cb(std::move(res));
        }
    }));
    return true;
}

CheckBlockResult MiningClient::checkSolution(
    uint32_t job_id,
    uint32_t version,
    uint32_t timestamp,
    uint32_t nonce,
    const std::vector<uint8_t>& coinbase_tx,
    bool check_pow) {
    if (!isConnected()) {
        return {false, "not-connected", ""};
    }

    auto it = m_templates.find(job_id);
    if (it == m_templates.end()) {
        return {false, "no-active-template", ""};
    }

    return runCheckSolutionAsync(
        it->second, version, timestamp, nonce, coinbase_tx, check_pow).wait(m_rpc_client->getWaitScope());
}

SubmitSolutionResult MiningClient::submitSolution(uint32_t job_id, uint32_t version, uint32_t timestamp, uint32_t nonce, const std::vector<uint8_t>& coinbase_tx) {
    if (!isConnected()) {
        return {SubmitStatus::IPC_ERROR, "not-connected", ""};
    }

    auto it = m_templates.find(job_id);
    if (it == m_templates.end() && m_was_reconnected.load()) {
        // Fallback to latest active template if exact job was cleared by an IPC reconnection
        if (m_latest_job_id != 0) {
            it = m_templates.find(m_latest_job_id);
            if (it != m_templates.end()) {
                SL_LOG_INFO("[IPC] Template for job " << job_id << " not in active cache (reconnect fallback); trying latest template " << m_latest_job_id);
            }
        }
    }

    if (it == m_templates.end()) {
        SL_LOG_WARN("[IPC] Cannot submit solution: no active template found for job " << job_id);
        return {SubmitStatus::INCONCLUSIVE, "no-active-template", ""};
    }

    auto& ws = m_rpc_client->getWaitScope();

    if (!m_legacy_submit) {
        try {
            auto req = it->second.submitSolutionRequest();
            fillContext(req.initContext());

            req.setVersion(version);
            req.setTimestamp(timestamp);
            req.setNonce(nonce);
            req.setCoinbase(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(coinbase_tx.data()), coinbase_tx.size()));

            auto resp = req.send().wait(ws);
            return classify_submit_response(resp.getResult(), resp.getReason().cStr(), resp.getDebug().cStr());
        } catch (const kj::Exception& e) {
            if (!is_unimplemented_method(e)) {
                SL_LOG_ERROR("[IPC] submitSolution for job " << job_id << " failed: " << e.getDescription().cStr());
                return {SubmitStatus::IPC_ERROR, std::string("ipc-exception: ") + e.getDescription().cStr(), ""};
            }
            // Bitcoin Core 31.x implements only submitSolution @7. Fall back once
            // and keep using the legacy method for this connection.
            m_legacy_submit = true;
            SL_LOG_INFO("[IPC] Node uses legacy submitSolution (@7); switching to compatibility path");
        }
    }

    try {
        auto req = it->second.submitSolutionOld7Request();
        fillContext(req.initContext());

        req.setVersion(version);
        req.setTimestamp(timestamp);
        req.setNonce(nonce);
        req.setCoinbase(kj::arrayPtr(reinterpret_cast<const capnp::byte*>(coinbase_tx.data()), coinbase_tx.size()));

        auto resp = req.send().wait(ws);
        return {resp.getResult() ? SubmitStatus::ACCEPTED : SubmitStatus::INCONCLUSIVE, "", ""};
    } catch (const kj::Exception& e) {
        SL_LOG_ERROR("[IPC] legacy submitSolution for job " << job_id << " failed: " << e.getDescription().cStr());
        return {SubmitStatus::IPC_ERROR, std::string("ipc-exception: ") + e.getDescription().cStr(), ""};
    }
}

void MiningClient::retainTemplates(const std::unordered_set<uint32_t>& keep_job_ids) {
    for (auto it = m_templates.begin(); it != m_templates.end();) {
        // Always retain latest template so waitNext can continue waiting
        if (it->first == m_latest_job_id) {
            ++it;
            continue;
        }
        if (keep_job_ids.find(it->first) == keep_job_ids.end()) {
            it = m_templates.erase(it);
        } else {
            ++it;
        }
    }
    if (m_templates.empty()) {
        m_has_template.store(false);
    }
}

MiningJobData MiningClient::extractJobData(ipc::capnp::messages::BlockTemplate::Client& block_template, uint32_t job_id) {
    auto& ws = m_rpc_client->getWaitScope();

    MiningJobData job;
    job.job_id = job_id;
    auto& root_ctx = job.root_context.emplace();
    root_ctx.max_coinbase_weight = (m_template_reserve > stratum_local::kCoinbaseEnvelopeWeightWu)
        ? m_template_reserve - stratum_local::kCoinbaseEnvelopeWeightWu
        : 0;
    root_ctx.max_coinbase_sigops_cost = m_template_sigops_reserve;

    // 1. Extract block header parameters (80 bytes)
    {
        auto req = block_template.getBlockHeaderRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);
        auto hdr_data = resp.getResult();

        if (hdr_data.size() >= 80) {
            const uint8_t* p = reinterpret_cast<const uint8_t*>(hdr_data.begin());
            job.version = ReadLE32(p + 0);
            std::memcpy(job.prev_hash.data(), p + 4, 32);
            // p + 36 is merkle root (computed downstream by miner)
            job.ntime = ReadLE32(p + 68);
            job.nbits = ReadLE32(p + 72);
        }
    }

    // 2. Extract structured CoinbaseTx (PR #33819 / early 2026 schema)
    {
        auto req = block_template.getCoinbaseTxRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);
        auto cb = resp.getResult();

        job.coinbase_sequence = cb.getSequence();
        job.coinbase_lock_time = cb.getLockTime();

        auto script_sig = cb.getScriptSigPrefix();
        job.script_sig_head.assign(script_sig.begin(), script_sig.end());

        auto witness = cb.getWitness();
        root_ctx.witness_reserved.assign(witness.begin(), witness.end());

        const int64_t reward_remaining = cb.getBlockRewardRemaining();

        uint64_t initial_required_sats = 0;
        job.template_vouts.clear();
        job.template_vout_count = 0;
        for (auto out : cb.getRequiredOutputs()) {
            job.template_vouts.insert(job.template_vouts.end(), out.begin(), out.end());
            job.template_vout_count++;
            if (out.size() >= 8) {
                uint64_t val = 0;
                for (size_t b = 0; b < 8; ++b) {
                    val |= static_cast<uint64_t>(out[b]) << (8 * b);
                }
                initial_required_sats += val;
            }
        }
        job.unallocated_sats = static_cast<uint64_t>(reward_remaining > 0 ? reward_remaining : 0);
        job.total_sats = job.unallocated_sats + initial_required_sats;

        // Decode BIP 34 height from scriptSigHead before appending push-wrapper
        if (auto h = stratum_local::decode_bip34_height(job.script_sig_head)) {
            job.height = *h;
        }

        // Append "SL\xff" (OP_3 + OP_PUSHDATA1 255) so Bitcoin's legacy coinbase
        // sigop scanner (CScript::GetSigOpCount(false)) skips all downstream
        // extranonce and graffiti bytes with 0 sigops while keeping non-printable
        // termination so observers do not mistake the wrapper for a pool banner.
        if (job.script_sig_head.size() + 3 <= 100) {
            job.script_sig_head.insert(job.script_sig_head.end(), {0x53, 0x4c, 0xff});
        }

        // Compute base template coinbase weight and calculate remaining weight budget
        auto base_cb = stratum_local::assemble_legacy_coinbase(
            job.coinbase_version,
            job.script_sig_head,
            job.script_sig_tail,
            {},
            job.template_graffiti,
            {},
            {},
            0,
            job.template_vouts,
            job.template_vout_count,
            job.coinbase_sequence,
            job.coinbase_lock_time
        );
        size_t base_weight = stratum_local::compute_coinbase_weight(base_cb.size(), root_ctx.witness_reserved);
        job.coinbase_weight_budget = (root_ctx.max_coinbase_weight > base_weight)
            ? static_cast<uint32_t>(root_ctx.max_coinbase_weight - base_weight) : 0;
    }

    // 3. Extract Merkle Path
    {
        auto req = block_template.getCoinbaseMerklePathRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);

        for (auto branch : resp.getResult()) {
            if (branch.size() == 32) {
                std::array<uint8_t, 32> h{};
                std::memcpy(h.data(), branch.begin(), 32);
                job.merkle_path.push_back(h);
            }
        }
    }

    // 4. Populate wire transaction count from template tx fees (excludes coinbase).
    // BlockTemplate::checkSolution() validates custom coinbases server-side without
    // transferring the full serialized block via getBlock().
    uint64_t total_tx_count = 1;
    try {
        auto req = block_template.getTxFeesRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);
        total_tx_count = 1 + static_cast<uint64_t>(resp.getResult().size());
    } catch (const kj::Exception&) {
        total_tx_count = 1;
    }

    job.tx_count = static_cast<uint16_t>(
        std::min<uint64_t>(total_tx_count > 0 ? total_tx_count : 1, UINT16_MAX));

    return job;
}

} // namespace stratum_local
