#include "stratum-local/pool/stratum_pool.h"
#include "stratum-local/common.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/stratum_intermediary.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <string>

namespace stratum_local {

namespace {
constexpr size_t kMaxCachedPoolJobs = 64;
} // namespace

bool gate_state_file(const PoolConfig& config) {
    if (config.state_file_path.empty()) {
        return true;
    }

    PoolStateHeader header;
    std::string err;
    const StateCheck check = inspectStateFile(config.state_file_path, header, err);
    if (check == StateCheck::MISSING) {
        return true;
    }

    const char* configured = accounting_mode_to_string(config.pplns.mode);
    const bool mode_mismatch = check == StateCheck::OK && header.mode != configured;
    if (check != StateCheck::CORRUPT && !mode_mismatch) {
        if (header.window_multiplier != config.pplns.window_multiplier ||
            header.window_total_difficulty != config.pplns.window_total_difficulty) {
            SL_LOG_WARN("[STATE] window settings changed (" << header.window_multiplier << " -> "
                        << config.pplns.window_multiplier << ", "
                        << header.window_total_difficulty << " -> "
                        << config.pplns.window_total_difficulty
                        << "); existing state carried over");
        }
        return true;
    }

    std::string reason = err;
    if (mode_mismatch) {
        reason = config.state_file_path + " was written in mode \"" + header.mode +
                 "\", config uses \"" + configured + "\"";
    }

    if (!config.reset_state) {
        SL_LOG_ERROR("[STATE] " << reason);
        SL_LOG_ERROR("[STATE] restart with --reset-state to move it aside and start empty, or set "
                     "\"mode\": \"" << configured << "\" in the file to adopt it");
        return false;
    }

    const std::string tag = header.mode.empty() ? "unknown" : header.mode;
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string aside = config.state_file_path + ".pre-" + tag + "." + std::to_string(now);
    std::error_code ec;
    std::filesystem::rename(config.state_file_path, aside, ec);
    if (ec) {
        SL_LOG_WARN("[STATE] " << reason << "; could not move it aside ("
                    << ec.message() << "), starting empty anyway");
    } else {
        SL_LOG_WARN("[STATE] " << reason << "; moved aside to " << aside);
    }
    return true;
}

StratumPool::StratumPool(kj::AsyncIoContext& context, PoolConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_ledger(m_config.pplns),
      m_jobs(kMaxCachedPoolJobs),
      m_tasks(m_task_error_handler) {

    if (!m_config.state_file_path.empty()) {
        m_ledger.loadState(m_config.state_file_path);
    }
    m_last_saved_shares = m_ledger.totalSharesAccepted();

    if (!m_config.graffiti.empty()) {
        SL_LOG_STARTUP("  graffiti: \"" << m_config.graffiti << "\" (active on open block templates)");
    }

    VardiffConfig vcfg = m_config.vardiff;
    if (m_config.vardiff_min_diff != 1.0) {
        vcfg.min_difficulty = m_config.vardiff_min_diff;
    }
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

StratumPool::~StratumPool() {
    stop();
}

void StratumPool::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    m_tasks.clear();
    if (m_downstream_server) {
        m_downstream_server->disablePeriodicMiningTicker();
    }
    m_share_tracker.clear();
    if (!m_config.state_file_path.empty()) {
        m_ledger.saveState(m_config.state_file_path);
    } else if (!m_config.pplns.state_file_path.empty()) {
        m_ledger.saveState(m_config.pplns.state_file_path);
    }
    if (m_upstream.connection) {
        m_upstream.connection->stop();
    }
    m_downstream_receivers.clear();
    m_jobs.clear();
}

void StratumPool::schedulePeriodicStateSave() {
    const std::string& path = !m_config.state_file_path.empty()
        ? m_config.state_file_path
        : m_config.pplns.state_file_path;
    if (path.empty() || !m_running.load()) {
        return;
    }
    m_tasks.add(
        m_context.provider->getTimer()
            .afterDelay(60 * kj::SECONDS)
            .then([this, path]() {
                if (!m_running.load()) {
                    return;
                }
                const uint64_t shares = m_ledger.totalSharesAccepted();
                if (shares != m_last_saved_shares) {
                    if (m_ledger.saveState(path)) {
                        m_last_saved_shares = shares;
                    }
                }
                schedulePeriodicStateSave();
            }));
}

kj::Promise<void> StratumPool::start() {
    if (m_upstream.connection) {
        m_upstream.connection->start();
    }
    schedulePeriodicStateSave();
    std::vector<Endpoint> all_listeners;
    all_listeners.reserve(1 + m_config.extra_listen_endpoints.size());
    all_listeners.push_back(m_config.listen_endpoint);
    all_listeners.insert(
        all_listeners.end(),
        m_config.extra_listen_endpoints.begin(),
        m_config.extra_listen_endpoints.end());
    return listen_intermediary_downstreams(
        m_context, all_listeners, m_downstream_receivers, *m_downstream_server, &m_tasks);
}

kj::Promise<void> StratumPool::onUpstreamConnect(kj::AsyncIoStream& stream) {
    m_upstream.resetBeforeConnect();

    UpstreamRegistrationConfig reg_cfg;
    reg_cfg.user_identity = !m_config.identity.empty() ? m_config.identity : "sl-pool";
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

kj::Promise<void> StratumPool::upstreamReadLoop(kj::AsyncIoStream& stream) {
    return m_upstream.runMessageLoop(
        stream, upstream_name(), m_running,
        [this](const stratum::capnp::StratumMessage::Reader& msg) {
            handleUpstreamMessage(msg);
        });
}

void StratumPool::handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg) {
    if (msg.isMiningJob()) {
        synthesizeAndBroadcastJob(msg.getMiningJob());
    } else if (msg.isSetTarget()) {
        m_upstream.applySetTarget(msg.getSetTarget(), upstream_name());
    } else if (msg.isShareResponse()) {
        m_share_tracker.handleShareResponse(0, msg.getShareResponse());
    }
}

void StratumPool::onUpstreamDisconnect(bool was_connected) {
    (void)was_connected;
    m_upstream.resetOnDisconnect();
    m_share_tracker.cancelUpstreamShares(0);
    m_jobs.clear();
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        m_latest_broadcast_job.reset();
    }
}

void StratumPool::synthesizeAndBroadcastJob(const stratum::capnp::MiningJob::Reader& base_job) {
    MiningJobData job_data;
    unpack_mining_job(base_job, job_data);

    const uint64_t total_sats = job_data.total_sats;
    const uint64_t unallocated_sats = job_data.unallocated_sats;

    if (unallocated_sats == 0 ||
        unallocated_sats < m_ledger.config().dust_threshold_sats ||
        unallocated_sats > total_sats) {
        m_rejected_upstream_jobs.fetch_add(1);
        SL_LOG_ERROR("[JOB] Rejecting " << upstream_name() << " MiningJob ID=" << job_data.job_id
                     << ": insufficient or invalid unallocatedSats=" << unallocated_sats
                     << " (totalSats=" << total_sats << "; upstream allocated all funds)");
        return;
    }

    if (job_data.nbits != 0 && m_downstream_server) {
        m_downstream_server->setNetworkTarget(target_from_nbits(job_data.nbits));
    }

    append_upstream_extranonce_to_job(job_data, m_upstream.session_extranonce);

    std::vector<uint8_t> pool_graffiti;
    append_open_mode_graffiti(job_data, m_config.graffiti, &pool_graffiti);

    if (!has_valid_downstream_scriptsig(job_data)) {
        m_rejected_upstream_jobs.fetch_add(1);
        SL_LOG_ERROR("[JOB] Rejecting " << upstream_name() << " MiningJob ID=" << job_data.job_id
                     << ": scriptSig static parts leave insufficient room for downstream extranonce");
        return;
    }

    const size_t base_vouts_size = job_data.template_vouts.size();
    const uint16_t base_vout_count = job_data.template_vout_count;

    // Bound pool-injected outputs so neither the downstream MiningJob nor an
    // upstream forwarded SubmitShare can exceed MAX_FRAME_SIZE (1 MiB).
    auto align8 = [](size_t n) -> size_t { return (n + 7) & ~static_cast<size_t>(7); };
    const size_t base_frame_overhead =
        144 +
        align8(job_data.script_sig_head.size()) +
        align8(job_data.template_graffiti.size()) +
        align8(job_data.script_sig_tail.size()) +
        job_data.merkle_path.size() * 32 +
        32 +
        base_vouts_size +
        256; // Covers word padding and upstream SubmitShare header + miner claim output
    const size_t max_frame_pool_bytes = (MAX_FRAME_SIZE > base_frame_overhead)
        ? (MAX_FRAME_SIZE - base_frame_overhead) : 0;
    const uint32_t max_frame_wu = static_cast<uint32_t>(
        std::min<uint64_t>(static_cast<uint64_t>(max_frame_pool_bytes) * 4ULL, UINT32_MAX));

    uint16_t synthetic_vout_count = 0;
    uint64_t downstream_unallocated_sats = 0;
    uint64_t full_vout_wu = 0;
    uint64_t full_pool_vout_count = 0;
    const uint32_t granted_budget_wu = job_data.coinbase_weight_budget;
    const uint32_t initial_pool_budget_wu = std::min(granted_budget_wu, max_frame_wu);
    auto synthetic_vouts = m_ledger.buildTemplateVouts(
        unallocated_sats, job_data.template_vouts, base_vout_count,
        initial_pool_budget_wu, synthetic_vout_count, downstream_unallocated_sats,
        full_vout_wu, &full_pool_vout_count);

    size_t pool_vout_bytes = (synthetic_vouts.size() >= base_vouts_size)
        ? (synthetic_vouts.size() - base_vouts_size) : 0;
    uint16_t pool_vout_count = (synthetic_vout_count >= base_vout_count)
        ? static_cast<uint16_t>(synthetic_vout_count - base_vout_count) : 0;
    size_t varint_delta = vout_count_varint_delta_bytes(base_vout_count, pool_vout_count);
    uint64_t consumed_wu_u64 = static_cast<uint64_t>(pool_vout_bytes + varint_delta) * 4ULL;

    // When upstream clamped the coinbase budget (e.g. at blockreservedweightmax or
    // the 4,000,000 WU full-block ceiling), preserve enough downstream headroom
    // (244 WU = 43B P2TR + 16B extranonce + 2B varint) for the miner's claim output.
    constexpr uint32_t kClampedMinerReserveWu = 244;
    constexpr uint32_t kMinStandardMinerClaimWu = 132;
    if (granted_budget_wu > 0 && downstream_unallocated_sats > 0 && pool_vout_count > 0) {
        const bool was_folded = (full_vout_wu > static_cast<uint64_t>(pool_vout_bytes) * 4ULL);
        const uint64_t rem_wu = (granted_budget_wu > consumed_wu_u64)
            ? (granted_budget_wu - consumed_wu_u64) : 0;
        if ((was_folded && rem_wu < kClampedMinerReserveWu) || rem_wu < kMinStandardMinerClaimWu) {
            const uint32_t clamped_pool_budget = (granted_budget_wu > kClampedMinerReserveWu)
                ? std::min(granted_budget_wu - kClampedMinerReserveWu, max_frame_wu)
                : 0;
            synthetic_vouts = m_ledger.buildTemplateVouts(
                unallocated_sats, job_data.template_vouts, base_vout_count,
                clamped_pool_budget, synthetic_vout_count, downstream_unallocated_sats,
                full_vout_wu, &full_pool_vout_count);
            pool_vout_bytes = (synthetic_vouts.size() >= base_vouts_size)
                ? (synthetic_vouts.size() - base_vouts_size) : 0;
            pool_vout_count = (synthetic_vout_count >= base_vout_count)
                ? static_cast<uint16_t>(synthetic_vout_count - base_vout_count) : 0;
            varint_delta = vout_count_varint_delta_bytes(base_vout_count, pool_vout_count);
            consumed_wu_u64 = static_cast<uint64_t>(pool_vout_bytes + varint_delta) * 4ULL;
        }
    }

    std::vector<uint8_t> pool_vouts(
        synthetic_vouts.begin(),
        synthetic_vouts.begin() + static_cast<std::ptrdiff_t>(pool_vout_bytes));

    // Deduct weight consumed by pool-injected outputs (including CompactSize growth) from coinbaseWeightBudget
    const uint32_t consumed_wu = static_cast<uint32_t>(std::min<uint64_t>(consumed_wu_u64, UINT32_MAX));
    const uint32_t remaining_budget_wu = (job_data.coinbase_weight_budget > consumed_wu)
        ? (job_data.coinbase_weight_budget - consumed_wu) : 0;

    // Fail closed when upstream coinbaseWeightBudget leaves no room for pool
    // payouts or for downstream miners to build a valid share.
    constexpr uint32_t kMinExtranonceBudgetWu = 16; // 4-byte extranonce floor
    if (full_pool_vout_count > 0 && pool_vout_count == 0) {
        m_rejected_upstream_jobs.fetch_add(1);
        SL_LOG_ERROR("[JOB] Rejecting " << upstream_name() << " MiningJob ID=" << job_data.job_id
                     << ": insufficient coinbaseWeightBudget=" << granted_budget_wu
                     << " WU (0 of " << full_pool_vout_count << " pool payouts fit)");
        return;
    }
    const uint32_t min_downstream_budget_wu = (downstream_unallocated_sats > 0)
        ? kMinStandardMinerClaimWu
        : kMinExtranonceBudgetWu;
    if (remaining_budget_wu < min_downstream_budget_wu) {
        m_rejected_upstream_jobs.fetch_add(1);
        SL_LOG_ERROR("[JOB] Rejecting " << upstream_name() << " MiningJob ID=" << job_data.job_id
                     << ": remaining coinbaseWeightBudget=" << remaining_budget_wu
                     << " WU below minimum downstream requirement (" << min_downstream_budget_wu
                     << " WU; downstreamUnallocatedSats=" << downstream_unallocated_sats << ")");
        return;
    }

    job_data.coinbase_weight_budget = remaining_budget_wu;

    job_data.template_vouts = std::move(synthetic_vouts);
    job_data.template_vout_count = synthetic_vout_count;
    job_data.unallocated_sats = downstream_unallocated_sats;

    // Size the weight the job would need with every pool payout included. The
    // published coinbase already carries the included payouts; add back the
    // dropped outputs and any output-count CompactSize growth.
    const std::array<uint8_t, 32> witness_reserved{};
    auto published_cb = assemble_legacy_coinbase(
        job_data.coinbase_version,
        job_data.script_sig_head,
        job_data.script_sig_tail,
        {},
        job_data.template_graffiti,
        {},
        {},
        0,
        job_data.template_vouts,
        job_data.template_vout_count,
        job_data.coinbase_sequence,
        job_data.coinbase_lock_time);
    const uint64_t published_wu =
        compute_coinbase_weight(published_cb.size(), witness_reserved);
    const uint64_t included_pool_wu = static_cast<uint64_t>(pool_vout_bytes) * 4;
    const uint64_t dropped_wu = (full_vout_wu > included_pool_wu)
        ? (full_vout_wu - included_pool_wu) : 0;
    const uint64_t full_vout_count = static_cast<uint64_t>(base_vout_count) + full_pool_vout_count;
    const size_t full_count_len = compact_size_len(full_vout_count);
    const size_t published_count_len = compact_size_len(synthetic_vout_count);
    const uint64_t count_prefix_wu = (full_count_len > published_count_len)
        ? static_cast<uint64_t>(full_count_len - published_count_len) * 4 : 0;
    const uint64_t pool_full_wu = published_wu + dropped_wu + count_prefix_wu;
    const uint32_t fold_wu = static_cast<uint32_t>(
        pool_full_wu > published_wu ? pool_full_wu - published_wu : 0);

    std::vector<uint8_t> payload = serialize_mining_job(job_data);
    if (payload.size() > MAX_FRAME_SIZE) {
        SL_LOG_ERROR("[JOB] Refusing to broadcast PPLNS job: payload exceeds 1 MiB ceiling ("
                     << payload.size() << " bytes)");
        return;
    }

    auto job_shared = makeJobBuffer(std::move(payload));
    const uint32_t job_id = job_data.job_id;
    m_jobs.updateTip(job_data.prev_hash);
    {
        std::lock_guard<std::mutex> lock(m_template_mutex);
        m_latest_broadcast_job = job_shared;
    }

    const uint32_t broadcast_budget = job_data.coinbase_weight_budget;

    const uint32_t tip_height = job_data.height;
    auto cached = std::make_shared<const CachedPoolJob>(CachedPoolJob{
        .upstream_job_id = job_id,
        .downstream_job = std::move(job_data),
        .pool_vouts = std::move(pool_vouts),
        .pool_vout_count = pool_vout_count,
        .pool_graffiti = std::move(pool_graffiti),
        .pool_full_wu = static_cast<uint32_t>(pool_full_wu),
        .fold_wu = fold_wu,
        .max_miner_need_wu = std::make_shared<std::atomic<uint32_t>>(0),
    });
    m_jobs.insert(job_id, std::move(cached));

    m_downstream_server->setTipHeight(tip_height);
    m_downstream_server->setCurrentJob(job_shared);
    m_downstream_server->queueBroadcast(std::move(job_shared));
    m_downstream_server->processPendingBroadcasts();

    SL_LOG_INFO("[JOB] Broadcasting: id=" << job_id
                << " outputs=" << synthetic_vout_count
                << " reward=" << total_sats << " sats"
                << " budget=" << broadcast_budget << " WU");
}

void StratumPool::recordWinningBlock(
    const MiningJobData& job_snapshot,
    const std::array<uint8_t, 32>& header_hash,
    std::span<const uint8_t> miner_vouts,
    uint16_t miner_vout_count,
    const std::string& fallback_identity) {

    std::array<uint8_t, 32> rev_hash = header_hash;
    std::reverse(rev_hash.begin(), rev_hash.end());
    std::string hash_hex = to_hex(rev_hash);

    std::string finder_addr;
    if (miner_vout_count > 0 && !miner_vouts.empty()) {
        size_t offset = 0;
        for (uint16_t i = 0; i < miner_vout_count; ++i) {
            if (offset + 9 > miner_vouts.size()) break;
            offset += 8;
            uint64_t slen = 0;
            size_t cs_len = 0;
            if (!read_compact_size(miner_vouts.subspan(offset), slen, cs_len)) {
                break;
            }
            offset += cs_len;
            if (offset + slen > miner_vouts.size()) break;
            auto sc = miner_vouts.subspan(offset, slen);
            offset += slen;
            if (!sc.empty() && sc[0] != 0x6a) {
                bool is_testnet = (m_config.magic != 0xD9B4BEF9);
                char addr_buf[MAX_ADDRESS_STRING_LEN] = {0};
                scriptpubkey_to_address(sc.data(), sc.size(), addr_buf, sizeof(addr_buf),
                                        is_testnet ? "tb" : "bc", is_testnet);
                if (addr_buf[0] != '\0') {
                    finder_addr = addr_buf;
                } else {
                    finder_addr = PplnsLedger::scriptToHex(sc);
                }
                break;
            }
        }
    }
    if (finder_addr.empty()) {
        finder_addr = fallback_identity;
    }

    uint64_t reward_sats = job_snapshot.total_sats;
    uint64_t pool_fee_sats = 0;
    if (m_config.pplns.pool_fee_percent > 0.0) {
        pool_fee_sats = static_cast<uint64_t>(
            std::floor((static_cast<double>(reward_sats) * m_config.pplns.pool_fee_percent) / 100.0));
    }

    m_ledger.onBlockFound(job_snapshot.height, hash_hex, finder_addr, reward_sats, pool_fee_sats);
    SL_LOG_INFO("[WINNING BLOCK] Pool block found: height=" << job_snapshot.height
                << " hash=" << hash_hex
                << " finder=" << (finder_addr.empty() ? "unknown" : finder_addr)
                << " reward=" << reward_sats << " sats");
}

void StratumPool::onClientRegister(
    std::shared_ptr<ClientSession> session,
    const stratum::capnp::RegisterRequest::Reader& req) {

    // StratumTcpServer logs the shared [CLIENT REGISTER] line; the pool has no
    // extra per-client state to announce here.
    (void)session;
    (void)req;
}

JobBuffer StratumPool::onClientGetJob(const ClientSession&) {
    std::lock_guard<std::mutex> lock(m_template_mutex);
    return m_latest_broadcast_job;
}

void StratumPool::onClientDisconnect(uint32_t session_id) {
    (void)session_id;
}

kj::Promise<StratumTcpServer::ShareResult> StratumPool::handleDownstreamShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::shared_ptr<ClientSession> session) {

    if (!isUpstreamConnected()) {
        m_ledger.recordRejectedShare();
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::REJECTED;
        res.reason = "upstream-disconnected";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }

    auto cached_opt = m_jobs.find(share.getJobId());
    if (!cached_opt.has_value() || !*cached_opt) {
        const bool is_stale_tip = m_jobs.isStaleTip(share.getJobId());
        m_ledger.recordRejectedShare();
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::STALE;
        res.reason = is_stale_tip ? "stale-prevhash" : "stale-job";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }
    const auto cached_ptr = *cached_opt;
    const auto& cached = *cached_ptr;

    auto eval = evaluate_intermediary_share(
        share,
        cached.downstream_job,
        session.get(),
        IntermediaryShareEvalOptions{
            .allow_unallocated = m_config.allow_multi_output_shares,
            .allow_non_standard_payouts = m_config.allow_non_standard_payouts,
            .has_upstream_target = m_upstream.has_upstream_target,
            .upstream_target = m_upstream.upstream_target,
            .duplicate_filter = &m_duplicate_shares,
            .upstream_extranonce_len = m_upstream.session_extranonce.size(),
        });

    if (eval.decision == IntermediaryShareDecision::REJECT) {
        SL_LOG_DEBUG("[SHARE] reject job=" << share.getJobId()
                     << " conn=" << session->session_id
                     << " reason=" << eval.immediate_result.reason
                     << " share_diff=" << eval.pow.share_diff
                     << " worker_diff=" << session->vardiff_state.current_difficulty
                     << " upstream_diff="
                     << (m_upstream.has_upstream_target
                             ? difficulty_from_target(m_upstream.upstream_target)
                             : 0.0));
        m_ledger.recordRejectedShare();
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    auto vouts_reader = share.getMinerVouts();
    std::span<const uint8_t> miner_vouts(
        reinterpret_cast<const uint8_t*>(vouts_reader.begin()),
        vouts_reader.size());
    uint16_t miner_vout_count = share.getMinerVoutCount();

    if (!m_config.allow_multi_output_shares && miner_vout_count != 1) {
        m_ledger.recordRejectedShare();
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::REJECTED;
        res.reason = "multi-output-prohibited";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }

    if (!m_ledger.validateShareVouts(miner_vouts, miner_vout_count)) {
        m_ledger.recordRejectedShare();
        StratumTcpServer::ShareResult res;
        res.status = stratum::capnp::ShareStatus::REJECTED;
        res.reason = "malformed-payout-output";
        return kj::Promise<StratumTcpServer::ShareResult>(res);
    }

    // Keep the largest need any miner reported on this job, including miners
    // whose shares are absorbed locally rather than forwarded. By default
    // (allow_multi_output_shares == false), clamp each share's reported need to
    // its actual assembled coinbase weight so downstream clients cannot inflate
    // upstream blockReservedWeight without PoW earning new PPLNS outputs.
    const std::array<uint8_t, 32> witness_reserved{};
    const uint32_t actual_share_wu = static_cast<uint32_t>(std::min<uint64_t>(
        compute_coinbase_weight(eval.pow.legacy_coinbase.size(), witness_reserved),
        MAX_BLOCK_RESERVED_WEIGHT));
    const uint32_t reported_need = m_config.allow_multi_output_shares
        ? share.getCoinbaseWeightNeed()
        : actual_share_wu;
    uint32_t previous = cached.max_miner_need_wu->load(std::memory_order_relaxed);
    while (reported_need > previous &&
           !cached.max_miner_need_wu->compare_exchange_weak(
               previous, reported_need, std::memory_order_relaxed)) {
    }

    if (eval.decision == IntermediaryShareDecision::ABSORB_LOCALLY) {
        double active_pool_diff = m_downstream_server ? m_downstream_server->totalActiveDifficulty() : 0.0;
        m_ledger.recordShareFromVouts(
            miner_vouts, miner_vout_count, eval.effective_target_diff, active_pool_diff);
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    // A validated share always carries a positive absolute need that already
    // covers the shared job skeleton and the miner's own additions, so only the
    // weight this pool had to fold is added to it.
    const uint64_t forwarded_need_wu =
        static_cast<uint64_t>(cached.max_miner_need_wu->load(std::memory_order_relaxed)) + cached.fold_wu;
    const uint32_t forwarded_need = static_cast<uint32_t>(std::min<uint64_t>(
        forwarded_need_wu, MAX_BLOCK_RESERVED_WEIGHT));

    std::vector<uint8_t> miner_vouts_copy(miner_vouts.begin(), miner_vouts.end());
    std::string fallback_identity = session ? session->user_identity : std::string();
    double effective_diff = eval.effective_target_diff;
    ValidatedSharePoW pow = eval.pow;

    return forward_intermediary_share_upstream(
               m_upstream,
               m_share_tracker,
               0,
               cached.upstream_job_id,
               share,
               session.get(),
               eval,
               cached.pool_vouts,
               cached.pool_vout_count,
               cached.pool_graffiti,
               forwarded_need)
        .then([this,
               miner_vouts_copy = std::move(miner_vouts_copy),
               miner_vout_count,
               effective_diff,
               pow,
               cached_ptr,
               fallback_identity = std::move(fallback_identity)](StratumTcpServer::ShareResult res) {
            if (res.status == stratum::capnp::ShareStatus::ACCEPTED) {
                double active_pool_diff = m_downstream_server ? m_downstream_server->totalActiveDifficulty() : 0.0;
                m_ledger.recordShareFromVouts(
                    miner_vouts_copy, miner_vout_count, effective_diff, active_pool_diff);
                if (pow.block_found) {
                    recordWinningBlock(
                        cached_ptr->downstream_job,
                        pow.header_hash,
                        miner_vouts_copy,
                        miner_vout_count,
                        fallback_identity);
                    res.block_found = true;
                }
            } else {
                m_ledger.recordRejectedShare();
            }
            return res;
        });
}

} // namespace stratum_local
