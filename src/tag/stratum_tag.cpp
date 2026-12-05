#include "stratum-local/tag/stratum_tag.h"
#include "stratum-local/common.h"
#include "stratum-local/logging.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace stratum_local {

namespace {

constexpr size_t kMaxCachedTagJobs = 64;
constexpr size_t kMaxStandardOpReturnScriptBytes = 83;
constexpr size_t kMaxConsensusScriptBytes = 10000;

std::string_view trim_view(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

bool decode_hex_payload(std::string_view hex_str, std::vector<uint8_t>& out, std::string& err_msg) {
    hex_str = trim_view(hex_str);
    if (hex_str.size() >= 2 && hex_str[0] == '0' && (hex_str[1] == 'x' || hex_str[1] == 'X')) {
        hex_str.remove_prefix(2);
    }
    if (hex_str.empty()) {
        out.clear();
        return true;
    }
    if ((hex_str.size() % 2) != 0) {
        err_msg = "hex payload must have an even number of hex digits";
        return false;
    }
    for (char c : hex_str) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            err_msg = "invalid hex characters in OP_RETURN payload";
            return false;
        }
    }
    out = from_hex(hex_str);
    return true;
}

} // namespace

bool build_op_return_script(
    std::span<const uint8_t> payload,
    bool allow_non_standard,
    std::vector<uint8_t>& out_script,
    std::string& err_msg) {

    out_script.clear();
    err_msg.clear();

    if (payload.size() > 65535) {
        err_msg = "OP_RETURN payload exceeds 65535 bytes";
        return false;
    }

    out_script.reserve(payload.size() + 4);
    out_script.push_back(0x6a); // OP_RETURN

    if (!payload.empty()) {
        if (payload.size() <= 75) {
            out_script.push_back(static_cast<uint8_t>(payload.size()));
        } else if (payload.size() <= 255) {
            out_script.push_back(0x4c); // OP_PUSHDATA1
            out_script.push_back(static_cast<uint8_t>(payload.size()));
        } else {
            out_script.push_back(0x4d); // OP_PUSHDATA2
            out_script.push_back(static_cast<uint8_t>(payload.size() & 0xff));
            out_script.push_back(static_cast<uint8_t>((payload.size() >> 8) & 0xff));
        }
        out_script.insert(out_script.end(), payload.begin(), payload.end());
    }

    if (out_script.size() > kMaxConsensusScriptBytes) {
        err_msg = "OP_RETURN scriptPubKey exceeds 10000-byte consensus limit";
        out_script.clear();
        return false;
    }

    if (!allow_non_standard && out_script.size() > kMaxStandardOpReturnScriptBytes) {
        err_msg = "OP_RETURN scriptPubKey (" + std::to_string(out_script.size())
            + " bytes) exceeds standard 83-byte limit (max 80 data bytes; pass --allow-non-standard-payouts to override)";
        out_script.clear();
        return false;
    }

    return true;
}

bool build_op_return_txout(
    std::span<const uint8_t> payload,
    bool allow_non_standard,
    std::vector<uint8_t>& out_txout,
    std::string& err_msg) {

    std::vector<uint8_t> script;
    if (!build_op_return_script(payload, allow_non_standard, script, err_msg)) {
        out_txout.clear();
        return false;
    }

    out_txout.clear();
    out_txout.reserve(8 + 3 + script.size());
    // 8-byte little-endian nValue = 0 satoshis
    out_txout.insert(out_txout.end(), 8, 0x00);
    write_compact_size(script.size(), out_txout);
    out_txout.insert(out_txout.end(), script.begin(), script.end());
    return true;
}

bool parse_tag_file_content(
    std::string_view content,
    std::vector<std::vector<uint8_t>>& out_payloads,
    std::string& err_msg) {

    out_payloads.clear();
    err_msg.clear();

    size_t pos = 0;
    size_t lineno = 0;
    while (pos <= content.size()) {
        size_t nl = content.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
            ? content.substr(pos)
            : content.substr(pos, nl - pos);
        ++lineno;

        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }

        std::string_view trimmed = trim_view(line);
        if (!trimmed.empty() && trimmed.front() != '#') {
            bool is_hex_prefix = trimmed.size() >= 4
                && std::tolower(static_cast<unsigned char>(trimmed[0])) == 'h'
                && std::tolower(static_cast<unsigned char>(trimmed[1])) == 'e'
                && std::tolower(static_cast<unsigned char>(trimmed[2])) == 'x'
                && trimmed[3] == ':';

            std::vector<uint8_t> bytes;
            if (is_hex_prefix) {
                if (!decode_hex_payload(trimmed.substr(4), bytes, err_msg)) {
                    err_msg = "line " + std::to_string(lineno) + ": " + err_msg;
                    out_payloads.clear();
                    return false;
                }
            } else {
                bytes.assign(trimmed.begin(), trimmed.end());
            }
            out_payloads.push_back(std::move(bytes));
        }

        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }

    return true;
}

StratumTag::StratumTag(kj::AsyncIoContext& context, TagConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_jobs(kMaxCachedTagJobs),
      m_tasks(m_task_error_handler) {

    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        std::vector<std::vector<uint8_t>> initial_file_payloads;
        if (!m_config.payload_file.empty()) {
            loadPayloadFileLocked(false);
        } else {
            rebuildActiveTagOutputsLocked(initial_file_payloads);
        }
    }

    VardiffConfig vcfg = m_config.vardiff;
    vcfg.initial_difficulty = std::max(vcfg.min_difficulty, vcfg.initial_difficulty);

    m_downstream_server = create_intermediary_downstream_server(
        m_config.listen_endpoint.port,
        ServerInitOptions{
            .server_identity = m_config.identity,
            .server_agent = m_config.server_agent,
            .magic = m_config.magic,
            .inactivity_timeout_seconds = m_config.inactivity_timeout_seconds,
            .vardiff = std::make_shared<VardiffEngine>(vcfg),
            .validator = nullptr,
            .max_hashrate = 0,
            .timer = &m_context.provider->getTimer(),
            .enable_mining_ticker = true,
            .init_default_slicer = true,
            .stats_file = m_config.stats_file,
            .max_connections = m_config.max_connections,
        },
        IntermediaryDownstreamCallbacks{
            .on_register = [this](std::shared_ptr<ClientSession> session,
                                  const stratum::capnp::RegisterRequest::Reader& req) {
                onClientRegister(session, req);
            },
            .on_get_job = [this](const ClientSession& session) {
                return onClientGetJob(session);
            },
            .on_disconnect = [this](uint32_t session_id) {
                onClientDisconnect(session_id);
            },
            .on_share = [this](const stratum::capnp::SubmitShare::Reader& share,
                               std::shared_ptr<ClientSession> session) {
                return handleDownstreamShare(share, session);
            },
        });

    m_upstream.connection = std::make_unique<UpstreamConnection>(
        m_context,
        m_config.upstream_endpoint,
        UpstreamConnection::Callbacks{
            .display_name = [this]() { return upstream_name(); },
            .on_connect = [this](kj::AsyncIoStream& stream) { return onUpstreamConnect(stream); },
            .read_loop = [this](kj::AsyncIoStream& stream) { return upstreamReadLoop(stream); },
            .on_disconnect = [this](bool was_connected) { onUpstreamDisconnect(was_connected); },
        },
        2 * kj::SECONDS,
        m_config.upstream_timeout_seconds * kj::SECONDS);
}

StratumTag::~StratumTag() {
    stop();
}

void StratumTag::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    m_tasks.clear();
    if (m_downstream_server) {
        m_downstream_server->disablePeriodicMiningTicker();
    }
    m_share_tracker.clear();
    if (m_upstream.connection) {
        m_upstream.connection->stop();
    }
    m_downstream_receivers.clear();
    m_jobs.clear();
}

kj::Promise<void> StratumTag::start() {
    if (m_upstream.connection) {
        m_upstream.connection->start();
    }
    if (!m_config.payload_file.empty()) {
        m_tasks.add(filePollLoop());
    }
    std::vector<Endpoint> all_listeners;
    all_listeners.reserve(1 + m_config.extra_listen_endpoints.size());
    all_listeners.push_back(m_config.listen_endpoint);
    all_listeners.insert(
        all_listeners.end(),
        m_config.extra_listen_endpoints.begin(),
        m_config.extra_listen_endpoints.end());
    return listen_intermediary_downstreams(
        m_context, all_listeners, m_downstream_receivers, *m_downstream_server, &m_tasks, m_config.reuse_port);
}

kj::Promise<void> StratumTag::filePollLoop() {
    if (!m_running.load() || m_config.payload_file.empty()) {
        return kj::READY_NOW;
    }
    uint32_t interval_ms = std::max<uint32_t>(50, m_config.poll_interval_ms);
    return m_context.provider->getTimer()
        .afterDelay(interval_ms * kj::MILLISECONDS)
        .then([this]() -> kj::Promise<void> {
            if (!m_running.load()) {
                return kj::READY_NOW;
            }
            reloadPayloadFile();
            return filePollLoop();
        });
}

bool StratumTag::rebuildActiveTagOutputsLocked(const std::vector<std::vector<uint8_t>>& file_payloads) {
    std::vector<uint8_t> new_vouts;
    uint16_t new_count = 0;

    auto append_one = [&](const std::vector<uint8_t>& payload) -> bool {
        if (new_count == UINT16_MAX) {
            SL_LOG_WARN("[TAG] Ignoring OP_RETURN payload: UInt16 output count limit reached");
            return false;
        }
        std::vector<uint8_t> txout;
        std::string err;
        if (!build_op_return_txout(payload, m_config.allow_non_standard_payouts, txout, err)) {
            SL_LOG_WARN("[TAG] Ignoring invalid OP_RETURN payload: " << err);
            return false;
        }
        new_vouts.insert(new_vouts.end(), txout.begin(), txout.end());
        ++new_count;
        return true;
    };

    for (const auto& payload : m_config.payloads) {
        append_one(payload);
    }
    for (const auto& payload : file_payloads) {
        append_one(payload);
    }

    if (new_vouts == m_active_tag_vouts && new_count == m_active_tag_vout_count) {
        return false;
    }

    m_active_tag_vouts = std::move(new_vouts);
    m_active_tag_vout_count = new_count;
    return true;
}

bool StratumTag::loadPayloadFileLocked(bool log_changes) {
    if (m_config.payload_file.empty()) {
        return false;
    }

    std::error_code ec;
    if (!std::filesystem::exists(m_config.payload_file, ec) || ec) {
        if (m_last_file_present || !m_last_file_content.has_value()) {
            m_last_file_present = false;
            m_last_file_content = std::string();
            bool changed = rebuildActiveTagOutputsLocked({});
            if (changed && log_changes) {
                SL_LOG_INFO("[TAG] Payload file absent (" << m_config.payload_file
                            << "); active OP_RETURN outputs=" << m_active_tag_vout_count);
            }
            return changed;
        }
        return false;
    }

    auto fsize = std::filesystem::file_size(m_config.payload_file, ec);
    if (!ec && fsize > MAX_FRAME_SIZE) {
        SL_LOG_WARN("[TAG] Payload file " << m_config.payload_file
                    << " exceeds 1 MiB ceiling (" << fsize << " bytes); keeping previous payloads");
        return false;
    }

    std::ifstream in(m_config.payload_file, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string content = ss.str();

    if (m_last_file_present && m_last_file_content.has_value() && *m_last_file_content == content) {
        return false;
    }

    std::vector<std::vector<uint8_t>> parsed;
    std::string err;
    if (!parse_tag_file_content(content, parsed, err)) {
        SL_LOG_WARN("[TAG] Failed to parse payload file " << m_config.payload_file
                    << ": " << err << " (keeping previous payloads)");
        return false;
    }

    m_last_file_present = true;
    m_last_file_content = std::move(content);
    bool changed = rebuildActiveTagOutputsLocked(parsed);
    if (changed && log_changes) {
        SL_LOG_INFO("[TAG] Reloaded " << m_config.payload_file
                    << ": active OP_RETURN outputs=" << m_active_tag_vout_count
                    << " (" << m_active_tag_vouts.size() << " bytes)");
    }
    return changed;
}

bool StratumTag::reloadPayloadFile() {
    std::optional<MiningJobData> job_to_resynth;
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        if (!loadPayloadFileLocked(true)) {
            return false;
        }
        if (m_latest_upstream_job.has_value() && isUpstreamConnected()) {
            job_to_resynth = m_latest_upstream_job;
        }
    }

    if (job_to_resynth.has_value()) {
        synthesizeAndBroadcastJob(*job_to_resynth);
    }
    return true;
}

kj::Promise<void> StratumTag::onUpstreamConnect(kj::AsyncIoStream& stream) {
    m_upstream.resetBeforeConnect();

    UpstreamRegistrationConfig reg_cfg;
    reg_cfg.user_identity = !m_config.identity.empty() ? m_config.identity : "sl-tag";
    reg_cfg.user_agent = m_config.user_agent;
    reg_cfg.expected_magic = m_config.magic;

    return performUpstreamRegistration(
               stream, m_config.upstream_endpoint.to_string(), reg_cfg)
        .then([this](UpstreamSessionInfo info) {
            m_upstream.applyRegistration(std::move(info));
            if (m_downstream_server) {
                m_downstream_server->setNetworkMagic(m_upstream.network_magic);
            }
        });
}

kj::Promise<void> StratumTag::upstreamReadLoop(kj::AsyncIoStream& stream) {
    return m_upstream.runMessageLoop(
        stream, upstream_name(), m_running,
        [this](const stratum::capnp::StratumMessage::Reader& msg) {
            handleUpstreamMessage(msg);
        });
}

void StratumTag::handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg) {
    if (msg.isMiningJob()) {
        MiningJobData job_data;
        unpack_mining_job(msg.getMiningJob(), job_data);
        {
            std::lock_guard<std::mutex> lock(m_template_mutex);
            m_latest_upstream_job = job_data;
        }
        synthesizeAndBroadcastJob(job_data);
    } else if (msg.isSetTarget()) {
        m_upstream.applySetTarget(msg.getSetTarget(), upstream_name());
        if (m_downstream_server && m_upstream.has_upstream_target) {
            double up_diff = difficulty_from_target(m_upstream.upstream_target);
            if (up_diff > 0.0) {
                if (auto engine = m_downstream_server->getVardiffEngine()) {
                    auto cfg = engine->getConfig();
                    cfg.max_difficulty = std::min(m_config.vardiff.max_difficulty, up_diff);
                    cfg.min_difficulty = std::min(m_config.vardiff.min_difficulty, cfg.max_difficulty);
                    cfg.initial_difficulty = std::min(m_config.vardiff.initial_difficulty, cfg.max_difficulty);
                    engine->setConfig(cfg);
                }
                m_downstream_server->clampTargetCeilingForAll(up_diff, m_upstream.upstream_target);
            }
        }
    } else if (msg.isShareResponse()) {
        m_share_tracker.handleShareResponse(0, msg.getShareResponse());
    }
}

void StratumTag::onUpstreamDisconnect(bool was_connected) {
    (void)was_connected;
    m_upstream.resetOnDisconnect();
    m_share_tracker.cancelUpstreamShares(0);
    m_jobs.clear();
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        m_latest_upstream_job.reset();
        m_latest_broadcast_job.reset();
    }
}

void StratumTag::synthesizeAndBroadcastJob(const MiningJobData& upstream_job) {
    MiningJobData job_data = upstream_job;
    const uint32_t upstream_job_id = upstream_job.job_id;

    if (job_data.nbits != 0 && m_downstream_server) {
        m_downstream_server->setNetworkTarget(target_from_nbits(job_data.nbits));
    }

    append_upstream_extranonce_to_job(job_data, m_upstream.session_extranonce);

    std::vector<uint8_t> tag_graffiti;
    append_open_mode_graffiti(job_data, m_config.graffiti, &tag_graffiti);

    if (!has_valid_downstream_scriptsig(job_data)) {
        SL_LOG_ERROR("[TAG] Rejecting " << upstream_name() << " MiningJob ID=" << upstream_job_id
                     << ": scriptSig static parts leave insufficient room for downstream extranonce");
        return;
    }

    std::vector<uint8_t> desired_vouts;
    uint16_t desired_vout_count = 0;
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        desired_vouts = m_active_tag_vouts;
        desired_vout_count = m_active_tag_vout_count;
    }

    std::vector<uint8_t> applied_vouts;
    uint16_t applied_vout_count = 0;
    uint32_t dropped_wu = 0;

    if (desired_vout_count > 0) {
        const size_t varint_delta = vout_count_varint_delta_bytes(
            job_data.template_vout_count, desired_vout_count);
        const uint64_t needed_wu_u64 =
            static_cast<uint64_t>(desired_vouts.size() + varint_delta) * 4ULL;
        const uint32_t needed_wu = static_cast<uint32_t>(
            std::min<uint64_t>(needed_wu_u64, UINT32_MAX));

        // When unallocatedSats > 0, preserve enough downstream headroom
        // (244 WU = 43B P2TR + 16B extranonce + 2B varint, matching sl-pool)
        // so downstream miners are never stranded with 0 WU to claim the reward.
        constexpr uint32_t kMinMinerClaimReserveWu = 244;
        const uint32_t miner_reserve_wu = (job_data.unallocated_sats > 0)
            ? kMinMinerClaimReserveWu : 0;
        const uint64_t required_budget_wu =
            static_cast<uint64_t>(needed_wu) + miner_reserve_wu;
        const bool vout_count_overflow =
            (static_cast<uint64_t>(job_data.template_vout_count) + desired_vout_count +
             (job_data.unallocated_sats > 0 ? 1ULL : 0ULL)) > UINT16_MAX;

        if (job_data.script_sig_len != 0) {
            SL_LOG_WARN("[TAG] Upstream job " << upstream_job_id
                        << " is Closed Mode (scriptSigLen=" << static_cast<int>(job_data.script_sig_len)
                        << "); passing through without OP_RETURN injection");
        } else if (vout_count_overflow) {
            SL_LOG_WARN("[TAG] Upstream job " << upstream_job_id
                        << " templateVoutCount=" << job_data.template_vout_count
                        << " cannot fit " << desired_vout_count
                        << " OP_RETURN output(s) within UInt16 limit; passing through");
        } else if (job_data.coinbase_weight_budget == 0 ||
                   required_budget_wu > job_data.coinbase_weight_budget) {
            dropped_wu = needed_wu;
            SL_LOG_WARN("[TAG] Upstream job " << upstream_job_id
                        << " coinbaseWeightBudget=" << job_data.coinbase_weight_budget
                        << " WU is below OP_RETURN requirement (" << needed_wu
                        << " WU + " << miner_reserve_wu
                        << " WU miner reserve); passing through and signaling weight need on next share");
        } else {
            // Associative prepend: templateVouts_down = V_tag || T_up
            // Keeps the BIP 141 SegWit commitment last in T_up.
            std::vector<uint8_t> combined_vouts;
            combined_vouts.reserve(desired_vouts.size() + job_data.template_vouts.size());
            combined_vouts.insert(combined_vouts.end(), desired_vouts.begin(), desired_vouts.end());
            combined_vouts.insert(combined_vouts.end(),
                                  job_data.template_vouts.begin(),
                                  job_data.template_vouts.end());

            job_data.template_vouts = std::move(combined_vouts);
            job_data.template_vout_count = static_cast<uint16_t>(
                job_data.template_vout_count + desired_vout_count);
            job_data.coinbase_weight_budget -= needed_wu;
            applied_vouts = std::move(desired_vouts);
            applied_vout_count = desired_vout_count;
        }
    }

    const uint32_t downstream_job_id = m_jobs.allocateJobId();
    job_data.job_id = downstream_job_id;

    std::vector<uint8_t> payload = serialize_mining_job(job_data);
    if (payload.size() > MAX_FRAME_SIZE) {
        SL_LOG_ERROR("[JOB] Refusing to broadcast tagged job: payload exceeds 1 MiB ceiling ("
                     << payload.size() << " bytes)");
        return;
    }

    auto job_shared = makeJobBuffer(std::move(payload));
    m_jobs.updateTip(job_data.prev_hash);
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        m_latest_broadcast_job = job_shared;
    }

    const uint16_t broadcast_vout_count = job_data.template_vout_count;
    const uint32_t broadcast_budget = job_data.coinbase_weight_budget;

    const uint32_t tip_height = job_data.height;
    auto cached = std::make_shared<const CachedTagJob>(CachedTagJob{
        .upstream_job_id = upstream_job_id,
        .downstream_job = std::move(job_data),
        .tag_vouts = std::move(applied_vouts),
        .tag_vout_count = applied_vout_count,
        .tag_graffiti = std::move(tag_graffiti),
        .dropped_wu = dropped_wu,
        .max_miner_need_wu = std::make_shared<std::atomic<uint32_t>>(0),
    });
    m_jobs.insert(downstream_job_id, std::move(cached));

    m_downstream_server->setTipHeight(tip_height);
    m_downstream_server->setCurrentJob(job_shared);
    m_downstream_server->queueBroadcast(std::move(job_shared));
    m_downstream_server->processPendingBroadcasts();

    SL_LOG_INFO("[JOB] Broadcasting: id=" << downstream_job_id
                << " upstream_id=" << upstream_job_id
                << " op_returns=" << applied_vout_count
                << " outputs=" << broadcast_vout_count
                << " budget=" << broadcast_budget << " WU");
}

void StratumTag::onClientRegister(
    std::shared_ptr<ClientSession> session,
    const stratum::capnp::RegisterRequest::Reader& req) {
    (void)session;
    (void)req;
}

JobBuffer StratumTag::onClientGetJob(const ClientSession&) {
    std::lock_guard<std::mutex> lock(m_template_mutex);
    return m_latest_broadcast_job;
}

void StratumTag::onClientDisconnect(uint32_t session_id) {
    (void)session_id;
}

kj::Promise<StratumTcpServer::ShareResult> StratumTag::handleDownstreamShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::shared_ptr<ClientSession> session) {

    if (!isUpstreamConnected()) {
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::REJECTED;
        res.reason = "upstream-disconnected";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }

    auto cached_opt = m_jobs.find(share.getJobId());
    if (!cached_opt.has_value() || !*cached_opt) {
        const bool is_stale_tip = m_jobs.isStaleTip(share.getJobId());
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::STALE;
        res.reason = is_stale_tip ? "stale-prevhash" : "stale-job";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }
    const auto cached_ptr = *cached_opt;
    const auto& cached = *cached_ptr;

    if (static_cast<uint32_t>(share.getMinerVoutCount()) + cached.tag_vout_count > UINT16_MAX) {
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::REJECTED;
        res.reason = "bad-vout-count";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }

    auto eval = evaluate_intermediary_share(
        share,
        cached.downstream_job,
        session.get(),
        IntermediaryShareEvalOptions{
            .allow_unallocated = true,
            .allow_non_standard_payouts = m_config.allow_non_standard_payouts,
            .has_upstream_target = m_upstream.has_upstream_target,
            .upstream_target = m_upstream.upstream_target,
            .duplicate_filter = &m_duplicate_shares,
            .upstream_extranonce_len = m_upstream.session_extranonce.size(),
        });

    if (eval.decision == IntermediaryShareDecision::REJECT) {
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    const uint32_t reported_need = share.getCoinbaseWeightNeed();
    uint32_t previous = cached.max_miner_need_wu->load(std::memory_order_relaxed);
    while (reported_need > previous &&
           !cached.max_miner_need_wu->compare_exchange_weak(
               previous, reported_need, std::memory_order_relaxed)) {
    }

    if (eval.decision == IntermediaryShareDecision::ABSORB_LOCALLY) {
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    const uint64_t forwarded_need_wu =
        static_cast<uint64_t>(cached.max_miner_need_wu->load(std::memory_order_relaxed))
        + cached.dropped_wu;
    const uint32_t forwarded_need = static_cast<uint32_t>(std::min<uint64_t>(
        forwarded_need_wu, MAX_BLOCK_RESERVED_WEIGHT));

    return forward_intermediary_share_upstream(
        m_upstream,
        m_share_tracker,
        0,
        cached.upstream_job_id,
        share,
        session.get(),
        eval,
        cached.tag_vouts,
        cached.tag_vout_count,
        cached.tag_graffiti,
        forwarded_need);
}

} // namespace stratum_local
