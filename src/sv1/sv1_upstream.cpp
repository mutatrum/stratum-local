#include "stratum-local/sv1/sv1_upstream.h"
#include <cmath>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace stratum_local {

namespace {

constexpr size_t kMaxPoolReadBufferBytes = 4 * 1024 * 1024;

} // anonymous namespace

Sv1UpstreamBridge::Sv1UpstreamBridge(
    kj::AsyncIoContext& context,
    Sv1UpstreamConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_next_req_id(100),
      m_tasks(m_task_error_handler) {
    m_version_rolling_mask = m_config.version_rolling_mask;

    m_pool_conn = std::make_unique<UpstreamConnection>(
        m_context,
        m_config.effective_upstream_endpoint(),
        UpstreamConnection::Callbacks{
            .display_name = [this]() { return m_config.effective_upstream_endpoint().to_string(); },
            .on_connect = [this](kj::AsyncIoStream&) { return onPoolConnect(); },
            .read_loop = [this](kj::AsyncIoStream& stream) { return poolReadLoop(stream); },
            .on_disconnect = [this](bool was_connected) { onPoolDisconnect(was_connected); },
        },
        2 * kj::SECONDS,
        m_config.upstream_timeout_seconds * kj::SECONDS);
}

Sv1UpstreamBridge::~Sv1UpstreamBridge() {
    stop();
}

void Sv1UpstreamBridge::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    if (m_tcp_server) {
        m_tcp_server->disablePeriodicMiningTicker();
    }
    m_tasks.clear();
    m_downstream_receivers.clear();
    if (m_pool_conn) {
        m_pool_conn->stop();
    }
}

void Sv1UpstreamBridge::onPoolDisconnect(bool was_connected) {
    (void)was_connected;
    m_read_buf.clear();
    m_version_rolling_negotiated = false;
    m_version_rolling_mask = 0;
    m_suggested_this_session = false;
    m_has_upstream_target = false;
    m_upstream_target = target_from_difficulty(1.0);
    m_tcp_server->setInitialTargetForZeroNominal(false);
    m_tcp_server->setCurrentJob(makeJobBuffer({}));

    // The next pool session starts at its own default difficulty and announces
    // it with set_difficulty. Until then, restore configured vardiff bounds and
    // drop stale job ids.
    if (auto engine = m_tcp_server->getVardiffEngine()) {
        auto cfg = engine->getConfig();
        cfg.max_difficulty = m_config.vardiff.max_difficulty;
        cfg.min_difficulty = m_config.vardiff.min_difficulty;
        cfg.initial_difficulty = m_config.vardiff.initial_difficulty;
        engine->setConfig(cfg);
    }
    {
        std::lock_guard<std::mutex> lock(m_jobs_mutex);
        m_job_ids.clear();
        m_pool_job_ids.clear();
        m_job_order.clear();
    }

    std::vector<PendingSubmit> orphaned;
    {
        std::lock_guard<std::mutex> lock(m_submits_mutex);
        orphaned.reserve(m_pending_submits.size());
        for (auto& [req_id, ps] : m_pending_submits) {
            (void)req_id;
            orphaned.push_back(std::move(ps));
        }
        m_pending_submits.clear();
    }

    for (auto& ps : orphaned) {
        if (ps.fulfiller) {
            StratumTcpServer::ShareResult sr;
            sr.status = stratum::capnp::ShareStatus::REJECTED;
            sr.reason = "upstream-disconnected";
            if (m_tcp_server) {
                m_tcp_server->recordRejectedShare();
            }
            ps.fulfiller->fulfill(std::move(sr));
        }
    }
}

kj::Promise<void> Sv1UpstreamBridge::start() {
    auto listen_ep = m_config.listen_endpoint;
    m_tcp_server = std::make_unique<StratumTcpServer>(listen_ep.port);
    init_stratum_server(*m_tcp_server, {
        .server_identity = m_config.identity,
        .server_agent = m_config.server_agent,
        .vardiff = std::make_shared<VardiffEngine>(m_config.vardiff),
        .timer = &m_context.provider->getTimer(),
        .enable_mining_ticker = true,
        .init_default_slicer = true,
        .max_connections = m_config.max_connections,
    });

    m_tcp_server->setAsyncShareCallback(
        [this](const stratum::capnp::SubmitShare::Reader& share, std::shared_ptr<ClientSession> session) {
            return handleDownstreamShare(share, session);
        });

    m_tcp_server->setRegisterCallback(
        [this](std::shared_ptr<ClientSession> session, const stratum::capnp::RegisterRequest::Reader& req) {
            if (!session) {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(m_clients_mutex);
                m_client_hashrates[session->session_id] = req.getNominalHashRate();
            }
            suggest_pool_difficulty();
        });

    m_tcp_server->setDisconnectCallback(
        [this](uint32_t session_id) {
            {
                std::lock_guard<std::mutex> lock(m_clients_mutex);
                m_client_hashrates.erase(session_id);
            }
            suggest_pool_difficulty();
        });

    // Start listening downstream via shared multi-endpoint helper and connect to upstream pool
    std::vector<Endpoint> all_listeners;
    all_listeners.reserve(1 + m_config.extra_listen_endpoints.size());
    all_listeners.push_back(listen_ep);
    all_listeners.insert(
        all_listeners.end(),
        m_config.extra_listen_endpoints.begin(),
        m_config.extra_listen_endpoints.end());
    m_tasks.add(listen_intermediary_downstreams(
        m_context, all_listeners, m_downstream_receivers, *m_tcp_server, &m_tasks));
    m_pool_conn->start();
    return kj::READY_NOW;
}

kj::Promise<void> Sv1UpstreamBridge::onPoolConnect() {
    m_read_buf.clear();
    m_version_rolling_negotiated = false;
    m_version_rolling_mask = 0;
    m_suggested_this_session = false;
    m_has_upstream_target = false;
    m_upstream_target = target_from_difficulty(1.0);
    SL_LOG_INFO("[UPSTREAM] Connected: peer=" << m_config.effective_upstream_endpoint().to_string());

    // Send mining.subscribe
    std::string sub_req = Sv1Protocol::format_subscribe_request(1, "sl-sv1-upstream/" STRATUM_LOCAL_VERSION);
    return m_pool_conn->writeText(sub_req);
}

kj::Promise<void> Sv1UpstreamBridge::poolReadLoop(kj::AsyncIoStream& stream) {
    if (!m_running.load() || !m_pool_conn || !m_pool_conn->isStreamOpen()) {
        return kj::READY_NOW;
    }

    auto buffer = kj::heapArray<uint8_t>(1024);
    auto slice = buffer.asPtr();

    return stream.read(slice.begin(), 1, slice.size())
        .then([this, &stream, buffer = kj::mv(buffer)](size_t amount) mutable -> kj::Promise<void> {
            if (amount == 0) {
                return KJ_EXCEPTION(DISCONNECTED, "Pool stream closed by remote");
            }

            m_read_buf.append(reinterpret_cast<const char*>(buffer.begin()), amount);

            size_t newline_pos = std::string::npos;
            while ((newline_pos = m_read_buf.find('\n')) != std::string::npos) {
                std::string line = m_read_buf.substr(0, newline_pos);
                m_read_buf.erase(0, newline_pos + 1);

                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (!line.empty()) {
                    if (m_pool_conn) {
                        m_pool_conn->notifyActivity();
                    }
                    processPoolLine(std::move(line));
                }
            }

            if (m_read_buf.size() > kMaxPoolReadBufferBytes) {
                return KJ_EXCEPTION(FAILED, "Upstream SV1 pool exceeded maximum line length");
            }

            return poolReadLoop(stream);
        });
}

void Sv1UpstreamBridge::processPoolLine(std::string line) {
    Sv1Message msg;
    if (!Sv1Protocol::parse_line(line, msg)) {
        return;
    }

    if (msg.is_response) {
        if (msg.id == 1) {
            // Subscribe response
            Sv1SubscribeResult res;
            if (Sv1Protocol::parse_subscribe_response(msg, res)) {
                m_extranonce1 = res.extranonce1;
                m_extranonce2_size = res.extranonce2_size;
                if (m_tcp_server && m_extranonce2_size > 0) {
                    const uint8_t min_roll = (m_extranonce2_size > 4) ? 4
                        : (m_extranonce2_size > 1 ? 1 : 0);
                    m_tcp_server->slicer().update_budget(m_extranonce2_size, min_roll);
                }
                SL_LOG_INFO("[UPSTREAM] Pool subscribe accepted: extranonce1="
                            << to_hex(m_extranonce1) << " extranonce2_size="
                            << static_cast<int>(m_extranonce2_size));

                // Send authorize
                std::string auth_req = Sv1Protocol::format_authorize_request(2, m_config.user, m_config.pass);
                m_pool_conn->enqueueText(auth_req);
            }
        } else if (msg.id == 2) {
            SL_LOG_INFO("[UPSTREAM] Authorized on pool as " << m_config.user);

            // BIP 310 version rolling negotiation. Pools that do not implement it
            // simply reply with an error or a result without a mask.
            m_pool_conn->enqueueText(Sv1Protocol::format_configure_request(3, m_config.version_rolling_mask));

        } else if (msg.id == 3) {
            uint32_t mask = 0;
            uint32_t negotiated = 0;
            if (Sv1Protocol::parse_configure_response(msg, mask)) {
                // BIP 310 returns server_mask & miner_mask. Intersect with the
                // configured request so a wider or malformed pool mask cannot
                // grant downstream miners bits (such as the BIP 9 top tag)
                // that the bridge never offered.
                negotiated = mask & m_config.version_rolling_mask;
            }
            if (negotiated != 0) {
                m_version_rolling_mask = negotiated;
                m_version_rolling_negotiated = true;
                SL_LOG_INFO("[UPSTREAM] Pool version rolling mask: 0x"
                            << std::hex << negotiated << std::dec);
            } else {
                m_version_rolling_negotiated = false;
                m_version_rolling_mask = 0;
                SL_LOG_DEBUG("[UPSTREAM] Pool did not negotiate version rolling; advertising versionRollingMask=0");
            }

        } else if (msg.id >= 100) {
            // Submit response
            uint64_t req_id = static_cast<uint64_t>(msg.id);
            PendingSubmit ps;
            bool found = false;
            {
                std::lock_guard<std::mutex> lock(m_submits_mutex);
                auto it = m_pending_submits.find(req_id);
                if (it != m_pending_submits.end()) {
                    ps = std::move(it->second);
                    m_pending_submits.erase(it);
                    found = true;
                }
            }

            if (found && ps.fulfiller) {
                StratumTcpServer::ShareResult sr;
                if (msg.result_bool) {
                    sr.status = stratum::capnp::ShareStatus::ACCEPTED;
                    sr.reason = "";
                    sr.validated_diff = ps.effective_target_diff;
                    sr.block_found = ps.block_found;
                } else {
                    if (msg.has_error && (msg.error_code == 21 || msg.error_msg.find("stale") != std::string::npos)) {
                        sr.status = stratum::capnp::ShareStatus::STALE;
                        sr.reason = "stale-job";
                    } else {
                        sr.status = stratum::capnp::ShareStatus::REJECTED;
                        sr.reason = "pool-rejected";
                        auto engine = m_tcp_server->getVardiffEngine();
                        SL_LOG_DEBUG("[UPSTREAM] Pool rejected share: code=" << msg.error_code
                                     << " msg=" << sanitize_log_field(msg.error_msg)
                                     << " ceiling_diff="
                                     << (engine ? engine->getConfig().max_difficulty : 0.0));
                    }
                }
                ps.fulfiller->fulfill(std::move(sr));
            }
        }

    } else if (msg.is_notification) {
        if (msg.method == Sv1Method::SET_DIFFICULTY) {
            if (!msg.params.empty()) {
                double diff = 0.0;
                if (!Sv1Protocol::parse_difficulty_param(msg, diff)) {
                    SL_LOG_WARN("[UPSTREAM] Ignoring invalid pool mining.set_difficulty: "
                                << sanitize_log_field(msg.params[0]));
                    return;
                }
                auto target = target_from_difficulty(diff);
                m_upstream_target = target;
                m_has_upstream_target = true;

                // Enforce the SV1 pool difficulty as a one-way downstream ceiling
                // (D_down <= D_up, BIP §6.1). Sessions harder than D_up are clamped
                // down so valid upstream shares are never suppressed; easier sessions
                // keep their own per-miner vardiff and have shares between D_down and
                // D_up absorbed locally.
                if (auto engine = m_tcp_server->getVardiffEngine()) {
                    auto cfg = engine->getConfig();
                    cfg.max_difficulty = std::min(m_config.vardiff.max_difficulty, diff);
                    cfg.min_difficulty = std::min(m_config.vardiff.min_difficulty, cfg.max_difficulty);
                    cfg.initial_difficulty = std::min(m_config.vardiff.initial_difficulty, cfg.max_difficulty);
                    engine->setConfig(cfg);
                }

                m_tcp_server->setInitialTargetForZeroNominal(true);
                m_tcp_server->clampTargetCeilingForAll(diff, target);
                SL_LOG_INFO("[UPSTREAM] Pool set difficulty (downstream ceiling): diff=" << diff);
            }

        } else if (msg.method == Sv1Method::SET_VERSION_MASK) {
            if (!msg.params.empty()) {
                if (auto mask = parse_uint32(msg.params[0], false)) {
                    uint32_t negotiated = *mask & m_config.version_rolling_mask;
                    if (negotiated != 0) {
                        m_version_rolling_mask = negotiated;
                        m_version_rolling_negotiated = true;
                        SL_LOG_INFO("[UPSTREAM] Pool updated version rolling mask: 0x"
                                    << std::hex << negotiated << std::dec);
                    } else {
                        m_version_rolling_mask = 0;
                        m_version_rolling_negotiated = false;
                        SL_LOG_INFO("[UPSTREAM] Pool disabled version rolling (mask=0)");
                    }
                }
            }

        } else if (msg.method == Sv1Method::SET_EXTRANONCE) {
            if (msg.params.size() >= 2) {
                auto en1 = from_hex(msg.params[0]);
                if (en1.empty() && !msg.params[0].empty()) {
                    SL_LOG_WARN("[UPSTREAM] Ignoring mining.set_extranonce with non-hex extranonce1");
                    return;
                }
                m_extranonce1 = std::move(en1);
                if (auto en2_sz = parse_uint32(msg.params[1], true); en2_sz && *en2_sz > 0 && *en2_sz <= 255) {
                    m_extranonce2_size = static_cast<uint8_t>(*en2_sz);
                    if (m_tcp_server) {
                        const uint8_t min_roll = (m_extranonce2_size > 4) ? 4
                            : (m_extranonce2_size > 1 ? 1 : 0);
                        m_tcp_server->slicer().update_budget(m_extranonce2_size, min_roll);
                    }
                }
                SL_LOG_INFO("[UPSTREAM] Pool updated extranonce: extranonce1="
                            << to_hex(m_extranonce1) << " extranonce2_size="
                            << static_cast<int>(m_extranonce2_size));
            }

        } else if (msg.method == Sv1Method::NOTIFY) {
            Sv1NotifyParams notify;
            if (!Sv1Protocol::parse_notify_params(msg, notify)) {
                SL_LOG_WARN("[JOB] Failed to parse pool mining.notify");
                return;
            }

            auto coinb1 = from_hex(notify.coinb1_hex);
            auto coinb2 = from_hex(notify.coinb2_hex);

            MiningJobData job;
            if (!CoinbaseSplitter::parse_coinb_to_job(coinb1, coinb2, m_extranonce1, m_extranonce2_size, job)) {
                SL_LOG_ERROR("[JOB] Failed to parse coinb1/coinb2 into MiningJob");
                return;
            }

            // The pool rebuilds the coinbase itself, so downstream graffiti only fits
            // by shrinking the miner's extranonce2; the fixed scriptSigLen is what
            // bounds it, so no graffiti budget is advertised here.

            auto ver = parse_uint32(notify.version_hex, false);            auto nbits = parse_uint32(notify.nbits_hex, false);
            auto ntime = parse_uint32(notify.ntime_hex, false);
            auto ph_sv1 = from_hex(notify.prevhash_hex);
            if (!ver || !nbits || !ntime || ph_sv1.size() != 32) {
                SL_LOG_WARN("[JOB] Rejecting pool mining.notify with malformed header fields");
                return;
            }

            std::vector<std::array<uint8_t, 32>> merkle_path;
            merkle_path.reserve(notify.merkle_branches_hex.size());
            for (const auto& branch_hex : notify.merkle_branches_hex) {
                auto b_bytes = from_hex(branch_hex);
                if (b_bytes.size() != 32) {
                    SL_LOG_WARN("[JOB] Rejecting pool mining.notify with malformed merkle branch");
                    return;
                }
                std::array<uint8_t, 32> b_arr{};
                std::memcpy(b_arr.data(), b_bytes.data(), 32);
                merkle_path.push_back(b_arr);
            }

            uint32_t downstream_job_id = 0;
            SL_LOG_DEBUG("[JOB] notify pool_id=" << notify.job_id << " coinb1=" << notify.coinb1_hex
                                                 << " coinb2=" << notify.coinb2_hex
                                                 << " en1=" << to_hex(m_extranonce1)
                                                 << " ver=" << notify.version_hex
                                                 << " ntime=" << notify.ntime_hex
                                                 << " nbits=" << notify.nbits_hex
                                                 << " prevhash=" << notify.prevhash_hex);
            for (size_t bi = 0; bi < notify.merkle_branches_hex.size(); ++bi) {
                SL_LOG_DEBUG("[JOB]   merkle[" << bi << "]=" << notify.merkle_branches_hex[bi]);
            }
            {
                std::lock_guard<std::mutex> lock(m_jobs_mutex);
                if (notify.clean_jobs) {
                    m_job_ids.clear();
                    m_pool_job_ids.clear();
                    m_job_order.clear();
                }
                auto known = m_pool_job_ids.find(notify.job_id);
                if (known != m_pool_job_ids.end()) {
                    downstream_job_id = known->second;
                } else {
                    // Skip 0 and any id still live after the counter wraps.
                    do {
                        downstream_job_id = m_next_job_id++;
                    } while (downstream_job_id == 0 || m_job_ids.contains(downstream_job_id));
                    m_pool_job_ids.emplace(notify.job_id, downstream_job_id);
                    m_job_ids.emplace(downstream_job_id, DownstreamJob{notify.job_id, *ver, nullptr});
                    m_job_order.push_back(downstream_job_id);
                    // Clean jobs clear the maps regularly; this bound covers long non-clean runs.
                    while (m_job_order.size() > 256) {
                        uint32_t oldest = m_job_order.front();
                        m_job_order.pop_front();
                        auto dropped = m_job_ids.find(oldest);
                        if (dropped != m_job_ids.end()) {
                            m_pool_job_ids.erase(dropped->second.pool_job_id);
                            m_job_ids.erase(dropped);
                        }
                    }
                }
            }
            job.job_id = downstream_job_id;

            sv1_prevhash_to_wire(std::span<const uint8_t, 32>(ph_sv1.data(), 32), job.prev_hash);

            job.version = *ver;
            job.nbits = *nbits;
            job.ntime = *ntime;

            if (job.nbits != 0 && m_tcp_server) {
                m_tcp_server->setNetworkTarget(target_from_nbits(job.nbits));
            }

            job.merkle_path = std::move(merkle_path);

            // Build canonical single-segment Cap'n Proto MiningJob frame
            job.version_rolling_mask = m_version_rolling_negotiated ? m_version_rolling_mask : 0;
            job.unallocated_sats = 0;
            // Closed Mode (BIP §4.3 & §6.3): miner additions are strictly the
            // exact extranonce2 bytes (no minerGraffiti or minerVouts), regardless
            // of how large the pool's own coinbase template is.
            job.coinbase_weight_budget = static_cast<uint32_t>(m_extranonce2_size) * 4U;
            job.tx_count = job.merkle_path.empty()
                ? 1
                : (job.merkle_path.size() >= 16 ? 0xffff : static_cast<uint16_t>(1U << job.merkle_path.size()));

            {
                std::lock_guard<std::mutex> lock(m_jobs_mutex);
                auto it = m_job_ids.find(downstream_job_id);
                if (it != m_job_ids.end()) {
                    it->second.job_data = std::make_shared<const MiningJobData>(job);
                }
            }

            auto job_buf = makeJobBuffer(serialize_mining_job(job));
            m_tcp_server->setCurrentJob(job_buf);
            m_tcp_server->queueBroadcast(std::move(job_buf));
            m_tcp_server->processPendingBroadcasts();

            SL_LOG_INFO("[JOB] Broadcasting: id=" << job.job_id
                        << " pool_id=" << notify.job_id
                        << " height=" << job.height
                        << " clean=" << (notify.clean_jobs ? "true" : "false"));

            // A reconnect resets the pool difficulty to its default, so repeat the
            // hashrate-based suggestion once the new session can accept it.
            if (!m_suggested_this_session) {
                m_suggested_this_session = true;
                suggest_pool_difficulty();
            }
        }
    }
}

void Sv1UpstreamBridge::suggest_pool_difficulty() {
    if (!m_pool_conn || !m_pool_conn->isConnected()) {
        return;
    }
    uint64_t total_hashrate = 0;
    {
        std::lock_guard<std::mutex> lock(m_clients_mutex);
        for (const auto& [session_id, rate] : m_client_hashrates) {
            (void)session_id;
            total_hashrate += rate;
        }
    }
    if (total_hashrate == 0) {
        return;
    }

    constexpr double kTargetShareIntervalS = 10.0;
    constexpr double kHashSpace = 4294967296.0;
    double difficulty = static_cast<double>(total_hashrate) * kTargetShareIntervalS / kHashSpace;
    if (difficulty < 1e-9) {
        difficulty = 1e-9;
    }

    uint64_t req_id = 0;
    {
        std::lock_guard<std::mutex> lock(m_submits_mutex);
        req_id = m_next_misc_req_id++;
        if (m_next_misc_req_id >= 100) {
            m_next_misc_req_id = 90;
        }
    }

    if (m_pool_conn->enqueueText(Sv1Protocol::format_suggest_difficulty(req_id, difficulty))) {
        SL_LOG_INFO("[UPSTREAM] Suggested difficulty " << difficulty
                    << " for " << total_hashrate << " H/s downstream");
    }
}

kj::Promise<StratumTcpServer::ShareResult> Sv1UpstreamBridge::handleDownstreamShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::shared_ptr<ClientSession> session) {

    if (!m_running.load() || !m_pool_conn || !m_pool_conn->isConnected()) {
        StratumTcpServer::ShareResult sr;
        sr.status = stratum::capnp::ShareStatus::REJECTED;
        sr.reason = "upstream-disconnected";
        return sr;
    }

    DownstreamJob downstream_job;
    {
        std::lock_guard<std::mutex> lock(m_jobs_mutex);
        auto it = m_job_ids.find(share.getJobId());
        if (it == m_job_ids.end() || !it->second.job_data) {
            StratumTcpServer::ShareResult sr;
            sr.status = stratum::capnp::ShareStatus::STALE;
            sr.reason = "stale-job";
            return sr;
        }
        downstream_job = it->second;
    }

    IntermediaryShareEvalOptions eval_opts;
    eval_opts.allow_unallocated = false;
    eval_opts.has_upstream_target = m_has_upstream_target;
    eval_opts.upstream_target = m_upstream_target;
    eval_opts.duplicate_filter = &m_duplicate_shares;

    auto eval = evaluate_intermediary_share(
        share, *downstream_job.job_data, session.get(), eval_opts);
    if (eval.decision == IntermediaryShareDecision::REJECT) {
        SL_LOG_WARN("[SHARE REJECT] conn=" << (session ? session->session_id : 0)
                    << " share=" << static_cast<unsigned int>(share.getShareId())
                    << " reason=" << eval.immediate_result.reason);
        return eval.immediate_result;
    }
    if (eval.decision == IntermediaryShareDecision::ABSORB_LOCALLY) {
        return eval.immediate_result;
    }

    std::vector<uint8_t> full_en2 = eval.full_miner_extranonce;
    if (full_en2.size() < m_extranonce2_size) {
        full_en2.resize(m_extranonce2_size, 0x00);
    } else if (full_en2.size() > m_extranonce2_size) {
        full_en2.resize(m_extranonce2_size);
    }

    std::string en2_hex = to_hex(full_en2);
    std::string ntime_hex = to_hex_u32(eval.resolved_ntime);
    std::string nonce_hex = to_hex_u32(share.getNonce());
    // BIP 310: mining.submit version_bits carries only the rolled bits inside the
    // negotiated mask, relative to the job version, which stays the base.
    std::string ver_hex = (m_version_rolling_negotiated && eval.resolved_version != 0)
        ? to_hex_u32((eval.resolved_version ^ downstream_job.version) & m_version_rolling_mask)
        : "";

    auto paf = kj::newPromiseAndFulfiller<StratumTcpServer::ShareResult>();

    uint64_t req_id = 0;
    {
        std::lock_guard<std::mutex> lock(m_submits_mutex);
        req_id = m_next_req_id++;
        uint32_t sid = session ? session->session_id : 0;
        m_pending_submits[req_id] = PendingSubmit{
            sid, share.getShareId(), eval.effective_target_diff, eval.pow.block_found, kj::mv(paf.fulfiller)};
    }

    std::string submit_req = Sv1Protocol::format_submit_request(
        req_id, m_config.user, downstream_job.pool_job_id, en2_hex, ntime_hex, nonce_hex, ver_hex);
    SL_LOG_DEBUG("[SUBMIT] job=" << downstream_job.pool_job_id << " en2=" << en2_hex << " ntime=" << ntime_hex
                                 << " nonce=" << nonce_hex << " ver_bits=" << ver_hex);

    if (!m_pool_conn->enqueueText(submit_req)) {
        PendingSubmit failed;
        {
            std::lock_guard<std::mutex> lock(m_submits_mutex);
            auto it = m_pending_submits.find(req_id);
            if (it != m_pending_submits.end()) {
                failed = std::move(it->second);
                m_pending_submits.erase(it);
            }
        }
        if (failed.fulfiller) {
            StratumTcpServer::ShareResult sr;
            sr.status = stratum::capnp::ShareStatus::REJECTED;
            sr.reason = "upstream-disconnected";
            failed.fulfiller->fulfill(std::move(sr));
        }
    }

    return kj::mv(paf.promise);
}

} // namespace stratum_local
