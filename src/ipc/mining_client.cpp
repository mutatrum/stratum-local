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
    m_templates.clear();
    m_latest_job_id = 0;
    m_mining = nullptr;
    m_exec_thread = nullptr;
    m_callback_thread = nullptr;
    m_server_threadmap = nullptr;
    m_our_threadmap = nullptr;
    m_rpc_client.reset();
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

bool MiningClient::isInitialBlockDownload() {
    if (!isConnected()) {
        return true;
    }

    try {
        auto& ws = m_rpc_client->getWaitScope();
        auto req = m_mining.isInitialBlockDownloadRequest();
        fillContext(req.initContext());
        return req.send().wait(ws).getResult();
    } catch (const kj::Exception&) {
        disconnect();
        return true;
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
        if (!job.script_sig_head.empty()) {
            size_t len = job.script_sig_head[0];
            if (len >= 1 && len <= 4 && job.script_sig_head.size() >= 1 + len) {
                uint32_t h = 0;
                for (size_t i = 0; i < len; ++i) {
                    h |= static_cast<uint32_t>(job.script_sig_head[1 + i]) << (8 * i);
                }
                job.height = h;
            } else if (len >= 0x51 && len <= 0x60) {
                job.height = static_cast<uint32_t>(len - 0x50);
            }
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

    // 4. Extract raw block for consensus pre-validation
    try {
        auto req = block_template.getBlockRequest();
        fillContext(req.initContext());
        auto resp = req.send().wait(ws);
        auto block_data = resp.getResult();
        root_ctx.raw_template_block.assign(block_data.begin(), block_data.end());

        // Parse total_tx_count and vtx1_offset
        const size_t raw_size = root_ctx.raw_template_block.size();
        root_ctx.vtx1_offset = raw_size;
        if (raw_size >= 80) {
            uint64_t tx_count = 0;
            size_t consumed = 0;
            if (read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + 80, raw_size - 80), tx_count, consumed)) {
                root_ctx.total_tx_count = tx_count;
                size_t offset = 80 + consumed;
                bool parse_ok = (offset + 4 <= raw_size);
                if (parse_ok) {
                    offset += 4; // version
                    bool has_witness = false;
                    if (offset + 2 <= raw_size && root_ctx.raw_template_block[offset] == 0x00) {
                        has_witness = true;
                        offset += 2; // marker + flag
                    }
                    uint64_t vin_count = 0;
                    size_t cs_len = 0;
                    if (offset > raw_size ||
                        !read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), vin_count, cs_len)) {
                        parse_ok = false;
                    } else {
                        offset += cs_len;
                        for (uint64_t i = 0; i < vin_count && parse_ok; ++i) {
                            if (offset + 36 > raw_size) {
                                parse_ok = false;
                                break;
                            }
                            offset += 36; // outpoint
                            uint64_t ss_len = 0;
                            if (!read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), ss_len, cs_len) ||
                                ss_len > raw_size - offset - cs_len ||
                                cs_len + ss_len + 4 > raw_size - offset) {
                                parse_ok = false;
                                break;
                            }
                            offset += cs_len + ss_len + 4; // scriptSig + sequence
                        }
                    }
                    uint64_t vout_count = 0;
                    if (!parse_ok ||
                        offset > raw_size ||
                        !read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), vout_count, cs_len)) {
                        parse_ok = false;
                    } else {
                        offset += cs_len;
                        for (uint64_t i = 0; i < vout_count && parse_ok; ++i) {
                            if (offset + 8 > raw_size) {
                                parse_ok = false;
                                break;
                            }
                            offset += 8; // value
                            uint64_t spk_len = 0;
                            if (!read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), spk_len, cs_len) ||
                                spk_len > raw_size - offset - cs_len) {
                                parse_ok = false;
                                break;
                            }
                            offset += cs_len + spk_len;
                        }
                    }
                    if (parse_ok && has_witness) {
                        for (uint64_t i = 0; i < vin_count && parse_ok; ++i) {
                            uint64_t stack_count = 0;
                            if (offset > raw_size ||
                                !read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), stack_count, cs_len)) {
                                parse_ok = false;
                                break;
                            }
                            offset += cs_len;
                            for (uint64_t j = 0; j < stack_count && parse_ok; ++j) {
                                uint64_t item_len = 0;
                                if (offset > raw_size ||
                                    !read_compact_size(std::span<const uint8_t>(root_ctx.raw_template_block.data() + offset, raw_size - offset), item_len, cs_len) ||
                                    item_len > raw_size - offset - cs_len) {
                                    parse_ok = false;
                                    break;
                                }
                                offset += cs_len + item_len;
                            }
                        }
                    }
                    if (parse_ok && offset + 4 <= raw_size) {
                        offset += 4; // locktime
                        root_ctx.vtx1_offset = offset;
                    } else {
                        SL_LOG_ERROR("[IPC] Failed to parse raw template block coinbase bounds (size="
                                     << raw_size << ", tx_count=" << tx_count << ")");
                    }
                }
            }
        }
    } catch (const kj::Exception&) {
        root_ctx.total_tx_count = 1;
        root_ctx.vtx1_offset = root_ctx.raw_template_block.size();
    }

    // 5. Populate wire transaction count from parsed block template
    job.tx_count = static_cast<uint16_t>(
        std::min<uint64_t>(root_ctx.total_tx_count > 0 ? root_ctx.total_tx_count : 1, UINT16_MAX));

    return job;
}

} // namespace stratum_local
