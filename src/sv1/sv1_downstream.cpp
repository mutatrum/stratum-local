#include "stratum-local/sv1/sv1_downstream.h"
#include "stratum-local/common.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/sv1/coinbase_splitter.h"
#include "stratum-local/framing.h"
#include "stratum-local/compat/script_builder.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <optional>

namespace stratum_local {

namespace {

constexpr size_t kMaxClientReadBufferBytes = 65536;
constexpr size_t kMaxRecentJobs = 64;

// The 8-bit downstream shareId space allows 256 unacknowledged shares in total.
// Clients SHOULD also stay within 16 in-flight shares per session; the gateway
// forwards SV1 submissions asynchronously, so it must enforce both windows itself.
constexpr size_t kMaxInFlightShares = 256;
constexpr size_t kMaxInFlightSharesPerSession = 16;

bool parse_bitcoin_address_script(
    const std::string& addr_or_identity,
    std::string& out_address,
    std::vector<uint8_t>& out_script) {
    if (addr_or_identity.empty()) return false;
    auto delim_pos = addr_or_identity.find_first_of("._:");
    std::string candidate = (delim_pos == std::string::npos) ? addr_or_identity : addr_or_identity.substr(0, delim_pos);
    uint8_t buf[MAX_SCRIPTPUBKEY_LEN];
    size_t len = 0;
    if (address_to_scriptpubkey(candidate.c_str(), buf, &len) == 0 && len > 0) {
        out_address = std::move(candidate);
        out_script.assign(buf, buf + len);
        return true;
    }
    return false;
}

std::vector<uint8_t> serialize_payout_txout(uint64_t sats, std::span<const uint8_t> script_pubkey) {
    std::vector<uint8_t> txout;
    txout.reserve(8 + 9 + script_pubkey.size());
    for (int b = 0; b < 8; ++b) {
        txout.push_back(static_cast<uint8_t>((sats >> (8 * b)) & 0xff));
    }
    write_compact_size(script_pubkey.size(), txout);
    txout.insert(txout.end(), script_pubkey.begin(), script_pubkey.end());
    return txout;
}

void build_gateway_miner_vouts(
    const MiningJobData& jd,
    std::span<const uint8_t> payout_script,
    size_t extranonce_len,
    std::span<const uint8_t> miner_graffiti,
    std::vector<uint8_t>& out_vouts,
    uint16_t& out_count) {

    out_vouts.clear();
    out_count = 0;
    if (jd.unallocated_sats == 0 || payout_script.empty() || jd.coinbase_weight_budget == 0) {
        return;
    }
    auto candidate = serialize_payout_txout(jd.unallocated_sats, payout_script);
    const size_t varint_delta = vout_count_varint_delta_bytes(jd.template_vout_count, 1);
    const uint64_t needed_wu = static_cast<uint64_t>(
        extranonce_len + miner_graffiti.size() + candidate.size() + varint_delta) * 4ULL;
    if (needed_wu > jd.coinbase_weight_budget) {
        SL_LOG_WARN("[JOB] Upstream job " << jd.job_id
                    << " coinbaseWeightBudget=" << jd.coinbase_weight_budget
                    << " WU cannot fit miner payout (" << needed_wu
                    << " WU); omitting minerVouts");
        return;
    }
    out_vouts = std::move(candidate);
    out_count = 1;
}

std::optional<Sv1NotifyParams> buildNotifyForJobAndPayout(
    const MiningJobData& jd,
    uint8_t extranonce1_len,
    uint8_t en2_len,
    std::span<const uint8_t> payout_script,
    std::span<const uint8_t> miner_graffiti = {}) {

    std::vector<uint8_t> miner_vouts;
    uint16_t miner_vout_count = 0;
    build_gateway_miner_vouts(
        jd, payout_script, static_cast<size_t>(extranonce1_len) + en2_len,
        miner_graffiti, miner_vouts, miner_vout_count);

    if (jd.template_vout_count == 0 && miner_vout_count == 0) {
        return std::nullopt;
    }

    Sv1CoinbaseSplit split;
    if (!CoinbaseSplitter::split_job_to_coinb(
            jd, extranonce1_len, en2_len, split, miner_vouts, miner_vout_count, miner_graffiti)) {
        return std::nullopt;
    }

    std::array<uint8_t, 32> swapped_prevhash{};
    wire_prevhash_to_sv1(jd.prev_hash, swapped_prevhash);

    Sv1NotifyParams notify;
    notify.job_id = to_hex_u32(jd.job_id);
    notify.prevhash_hex = to_hex(swapped_prevhash);
    notify.coinb1_hex = to_hex(split.coinb1);
    notify.coinb2_hex = to_hex(split.coinb2);

    for (const auto& branch : jd.merkle_path) {
        notify.merkle_branches_hex.push_back(to_hex(branch));
    }
    notify.version_hex = to_hex_u32(jd.version);
    notify.nbits_hex = to_hex_u32(jd.nbits);
    notify.ntime_hex = to_hex_u32(jd.ntime);
    return notify;
}

} // anonymous namespace

std::span<const uint8_t> Sv1DownstreamGateway::effectiveMinerGraffiti(const MiningJobData& jd) const {
    if (m_config.graffiti.empty() || jd.script_sig_len > 0 ||
        jd.graffiti_budget == 0 || jd.coinbase_weight_budget == 0) {
        return {};
    }
    size_t len = std::min(m_config.graffiti.size(), static_cast<size_t>(jd.graffiti_budget));
    size_t weight_max = jd.coinbase_weight_budget / 4;
    len = std::min(len, weight_max);
    if (len == 0) {
        return {};
    }
    return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m_config.graffiti.data()), len);
}

Sv1DownstreamGateway::Sv1DownstreamGateway(
    kj::AsyncIoContext& context,
    Sv1DownstreamConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_tasks(m_task_error_handler) {

    m_max_connections.store(
        m_config.max_connections > 0 ? m_config.max_connections : default_connection_cap(),
        std::memory_order_relaxed);

    if (!m_config.graffiti.empty()) {
        SL_LOG_STARTUP("  graffiti: \"" << m_config.graffiti << "\" (active on open block templates)");
    }

    if (!m_config.payout.empty()) {
        if (!parse_bitcoin_address_script(m_config.payout, m_locked_payout_address, m_locked_payout_script)) {
            SL_LOG_WARN("[CONFIG] Invalid payout address in config: " << m_config.payout);
        } else {
            SL_LOG_STARTUP("  payout  : " << m_locked_payout_address << " (locked by configuration)");
        }
    } else {
        SL_LOG_STARTUP("  payout  : open (derived per-miner from SV1 worker identity)");
    }

    VardiffConfig vcfg = m_config.vardiff;
    if (m_config.initial_difficulty > 0.0) {
        vcfg.initial_difficulty = m_config.initial_difficulty;
    }
    if (vcfg.min_difficulty == VardiffConfig{}.min_difficulty &&
        vcfg.initial_difficulty > 0.0 &&
        vcfg.initial_difficulty < vcfg.min_difficulty) {
        vcfg.min_difficulty = vcfg.initial_difficulty;
    }
    if (vcfg.initial_difficulty > vcfg.max_difficulty) {
        vcfg.max_difficulty = vcfg.initial_difficulty;
    }
    m_config.vardiff = vcfg;
    m_config.initial_difficulty = vcfg.initial_difficulty;
    m_vardiff.setConfig(vcfg);

    m_upstream = std::make_unique<UpstreamConnection>(
        m_context,
        m_config.effective_upstream_endpoint(),
        UpstreamConnection::Callbacks{
            .display_name = [this]() { return upstream_name(); },
            .on_connect = [this](kj::AsyncIoStream& stream) { return onUpstreamConnect(stream); },
            .read_loop = [this](kj::AsyncIoStream& stream) { return upstreamReadLoop(stream); },
            .on_disconnect = [this](bool was_connected) { onUpstreamDisconnect(was_connected); },
        },
        2 * kj::SECONDS,
        m_config.upstream_timeout_seconds * kj::SECONDS);
}

Sv1DownstreamGateway::~Sv1DownstreamGateway() {
    stop();
}

void Sv1DownstreamGateway::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        for (auto& [sid, session] : m_sessions) {
            (void)sid;
            if (session) {
                session->is_closed = true;
                session->outbound_chain = kj::READY_NOW;
                session->stream = nullptr;
            }
        }
        m_sessions.clear();
    }
    m_tasks.clear();
    if (m_upstream) {
        m_upstream->stop();
    }
}

kj::Promise<void> Sv1DownstreamGateway::start() {
    // 1. Start periodic telemetry ticker
    // 2. Connect upstream to sl-server
    // 3. Concurrently listen downstream for SV1 ASICs
    m_tasks.add(startPeriodicMiningTicker());
    m_upstream->start();
    return listenDownstream();
}

void Sv1DownstreamGateway::updateSlicerGeometryLocked(
    uint8_t budget,
    uint8_t min_budget,
    uint8_t slot_bytes) {

    if (m_slicer &&
        m_slicer_base_extranonce == m_session_extranonce &&
        m_slicer_budget == budget &&
        m_slicer_min_budget == min_budget &&
        m_slicer_slot_bytes == slot_bytes) {
        return;
    }

    m_slicer_base_extranonce = m_session_extranonce;
    m_slicer_budget = budget;
    m_slicer_min_budget = min_budget;
    m_slicer_slot_bytes = slot_bytes;

    if (!m_slicer) {
        m_slicer = std::make_unique<PrefixSlicer>(m_session_extranonce, budget, min_budget, slot_bytes);
    } else {
        m_slicer->set_base(m_session_extranonce, budget, min_budget, slot_bytes);
    }

    // Re-allocate prefixes for any already-connected downstream sessions so active
    // slots stay reserved in the new bitmap and miners stay collision-free.
    for (auto& [sid, sess] : m_sessions) {
        if (!sess || sess->is_closed) {
            continue;
        }
        std::vector<uint8_t> old_en1 = sess->extranonce1;
        uint8_t old_en2 = sess->extranonce2_size;

        auto alloc = m_slicer->allocate();
        if (!alloc.has_value()) {
            // The new geometry has no room for this session's prefix. Keeping the
            // old extranonce would let a later client receive the same slot.
            sess->has_prefix_alloc = false;
            sess->extranonce1.clear();
            SL_LOG_WARN("[NET] Closing SV1 session conn=" << sid
                        << " after extranonce geometry change exhausted prefix slots");
            enqueueClientShutdown(sess);
            continue;
        }

        sess->prefix_alloc = *alloc;
        sess->has_prefix_alloc = true;
        sess->extranonce1 = alloc->session_extranonce;
        sess->extranonce2_size = alloc->extranonce2_len;

        if (sess->subscribed && (sess->extranonce1 != old_en1 || sess->extranonce2_size != old_en2)) {
            if (sess->extranonce_subscribed) {
                auto set_en = std::make_shared<const std::string>(
                    Sv1Protocol::format_set_extranonce(sess->extranonce1, sess->extranonce2_size));
                enqueueToClient(sess, std::move(set_en));
            } else {
                SL_LOG_WARN("[NET] Closing SV1 session conn=" << sid
                            << " after extranonce geometry change (extranonce.subscribe not active)");
                enqueueClientShutdown(sess);
            }
        }
    }
}

void Sv1DownstreamGateway::onUpstreamDisconnect(bool) {
    {
        std::lock_guard<std::mutex> lock(m_job_mutex);
        m_has_upstream_target = false;
        m_upstream_target_id = 0;
        m_has_job = false;
        m_recent_jobs.clear();
        m_duplicate_shares.clear();
    }

    std::vector<PendingShare> orphaned;
    {
        std::lock_guard<std::mutex> lock(m_shares_mutex);
        orphaned.reserve(m_pending_shares.size());
        for (auto& [share_id, ps] : m_pending_shares) {
            (void)share_id;
            orphaned.push_back(std::move(ps));
        }
        m_pending_shares.clear();
    }

    for (const auto& ps : orphaned) {
        std::shared_ptr<Sv1Session> sess;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            auto it = m_sessions.find(ps.session_id);
            if (it != m_sessions.end()) {
                sess = it->second;
                if (sess) {
                    m_vardiff.recordRejectedShare(sess->vardiff_state);
                }
            }
        }
        if (sess) {
            m_total_shares_rejected.fetch_add(1, std::memory_order_relaxed);
            auto fail = std::make_shared<const std::string>(
                Sv1Protocol::format_submit_response(ps.req_id_str, false, 20, "Upstream disconnected"));
            enqueueToClient(sess, std::move(fail));
        }
    }
}

kj::Promise<void> Sv1DownstreamGateway::onUpstreamConnect(kj::AsyncIoStream& stream) {
    UpstreamRegistrationConfig reg_cfg;
    reg_cfg.user_identity = !m_config.identity.empty() ? m_config.identity : "sl-sv1-listener";
    reg_cfg.user_agent = m_config.user_agent;
    reg_cfg.expected_magic = m_config.magic;

    return performUpstreamRegistration(
               stream, m_config.effective_upstream_endpoint().to_string(), reg_cfg)
        .then([this](UpstreamSessionInfo info) {
            {
                std::lock_guard<std::mutex> lock(m_job_mutex);
                m_has_upstream_target = false;
                m_has_job = false;
                m_recent_jobs.clear();
                m_duplicate_shares.clear();
            }
            m_upstream_identity = std::move(info.server_identity);
            m_upstream_agent = std::move(info.server_agent);
            m_session_extranonce = std::move(info.session_extranonce);

            // Initialize default Open-Mode geometry matching m_config.extranonce2_size.
            // The upstream session prefix is prepended by the gateway to its own
            // downstream extranonce1, so it consumes part of the nominal budget.
            size_t upstream_prefix_len = m_session_extranonce.size();
            size_t nominal = (m_config.extranonce2_size > 0)
                ? static_cast<size_t>(m_config.extranonce2_size) + 2
                : 4;
            m_upstream_extranonce2_len = (nominal > upstream_prefix_len)
                ? static_cast<uint8_t>(nominal - upstream_prefix_len)
                : 0;
            // slot_bytes = 0: self-delimiting prefixes; the configured
            // extranonce2_size becomes the minimum child budget.
            uint8_t min_budget = (m_config.extranonce2_size > 0)
                ? m_config.extranonce2_size : 1;

            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            updateSlicerGeometryLocked(m_upstream_extranonce2_len, min_budget, 0);
        });
}

kj::Promise<void> Sv1DownstreamGateway::upstreamReadLoop(kj::AsyncIoStream& stream) {
    if (!m_running.load()) {
        return kj::READY_NOW;
    }

    return runFramedMessageLoop(stream, upstream_name(), [this]() {
        return m_running.load() && m_upstream && m_upstream->isConnected();
    }, [this](const stratum::capnp::StratumMessage::Reader& msg) {
        if (m_upstream) {
            m_upstream->notifyActivity();
        }
        handleUpstreamMessage(msg);
    });
}

void Sv1DownstreamGateway::handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg) {
    if (msg.isMiningJob()) {
        auto job = msg.getMiningJob();
        MiningJobData jd;
        std::string val_err;
        if (!MessageValidator::validateMiningJob(job, jd, val_err)) {
            SL_LOG_WARN("[JOB] Rejecting invalid upstream MiningJob: " << val_err);
            return;
        }

        auto head = job.getScriptSigHead();
        auto tail = job.getScriptSigTail();
        auto tg = job.getTemplateGraffiti();

        // Derive available extranonce headroom for downstream miners. Any upstream
        // session prefix is part of the miner extranonce space, so subtract it.
        size_t upstream_prefix_len = m_session_extranonce.size();
        if (job.getScriptSigLen() > 0) {
            size_t consumed = head.size() + tail.size() + tg.size() + job.getGraffitiBudget();
            if (job.getScriptSigLen() > consumed) {
                size_t available = job.getScriptSigLen() - consumed;
                m_upstream_extranonce2_len = (available > upstream_prefix_len)
                    ? static_cast<uint8_t>(available - upstream_prefix_len)
                    : 0;
            } else {
                m_upstream_extranonce2_len = 0;
            }
        } else {
            // Open Mode: flexible headroom for downstream miners
            size_t nominal = (m_config.extranonce2_size > 0)
                ? static_cast<size_t>(m_config.extranonce2_size) + 2
                : 4;
            m_upstream_extranonce2_len = (nominal > upstream_prefix_len)
                ? static_cast<uint8_t>(nominal - upstream_prefix_len)
                : 0;
        }

        uint8_t slot_bytes = 0;
        uint8_t min_budget = 1;
        if (m_config.extranonce2_size > 0) {
            min_budget = m_config.extranonce2_size;
        }
        bool has_slicer = false;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            updateSlicerGeometryLocked(m_upstream_extranonce2_len, min_budget, slot_bytes);
            has_slicer = (m_slicer != nullptr);
        }

        auto tvouts = job.getTemplateVouts();
        jd.template_vouts.assign(tvouts.begin(), tvouts.end());
        jd.template_vout_count = job.getTemplateVoutCount();

        uint8_t extranonce1_len = static_cast<uint8_t>(m_session_extranonce.size() + (has_slicer ? slot_bytes : 0));
        uint8_t en2_len = (m_upstream_extranonce2_len >= slot_bytes)
            ? static_cast<uint8_t>(m_upstream_extranonce2_len - slot_bytes)
            : ((m_config.extranonce2_size > 0) ? m_config.extranonce2_size : 4);

        MiningJobData jd_copy = jd;
        uint32_t job_height = jd.height;
        uint32_t job_id_log = jd.job_id;
        bool clean_jobs = false;
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            clean_jobs = (!m_has_job || jd.prev_hash != m_active_prev_hash);
            if (clean_jobs) {
                m_active_prev_hash = jd.prev_hash;
                m_duplicate_shares.clear();
            }
            m_network_target = target_from_nbits(jd.nbits);
            m_current_job_version = jd.version;
            m_current_version_mask = jd.version_rolling_mask;
            m_has_job = true;

            auto miner_graf = effectiveMinerGraffiti(jd);
            if (auto built = buildNotifyForJobAndPayout(
                    jd, extranonce1_len, en2_len, m_locked_payout_script, miner_graf)) {
                m_current_notify = std::move(*built);
                m_current_notify.clean_jobs = clean_jobs;
            } else {
                m_current_notify = {};
            }

            uint32_t effective_server_mask = (jd.version_rolling_mask != 0)
                ? jd.version_rolling_mask
                : m_config.version_rolling_mask;
            bool updated = false;
            for (auto& entry : m_recent_jobs) {
                if (entry.job_data.job_id == jd.job_id) {
                    entry.job_data = std::move(jd);
                    entry.server_mask = effective_server_mask;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                if (m_recent_jobs.size() >= kMaxRecentJobs) {
                    m_recent_jobs.pop_front();
                }
                m_recent_jobs.push_back(CachedGatewayJob{std::move(jd), effective_server_mask});
            }
        }

        SL_LOG_INFO("[JOB] Received: height=" << job_height << " id=" << job_id_log
                    << " clean=" << (clean_jobs ? "true" : "false"));
        m_tip_height.store(job_height, std::memory_order_relaxed);
        broadcastVersionMask(currentServerVersionMask());

        // Broadcast notification tailored to each session's payout script
        std::unordered_map<std::string, std::shared_ptr<const std::string>> notify_cache;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            auto miner_graf = effectiveMinerGraffiti(jd_copy);
            for (auto& [sid, session] : m_sessions) {
                if (!session || !session->authorized) continue;
                uint8_t sess_en1_len = static_cast<uint8_t>(session->extranonce1.size());
                uint8_t sess_en2_len = session->extranonce2_size;
                std::string cache_key = to_hex(session->payout_script) + ":" +
                    std::to_string(sess_en1_len) + ":" + std::to_string(sess_en2_len);
                auto it = notify_cache.find(cache_key);
                if (it == notify_cache.end()) {
                    auto sess_notify = buildNotifyForJobAndPayout(
                        jd_copy, sess_en1_len, sess_en2_len, session->payout_script, miner_graf);
                    std::shared_ptr<const std::string> msg_str;
                    if (sess_notify) {
                        sess_notify->clean_jobs = clean_jobs;
                        msg_str = std::make_shared<const std::string>(Sv1Protocol::format_notify(*sess_notify));
                    } else {
                        SL_LOG_WARN("[JOB] Skipping SV1 notify for job " << job_id_log
                                    << " (conn=" << sid << "): cannot construct valid coinbase");
                    }
                    it = notify_cache.emplace(std::move(cache_key), std::move(msg_str)).first;
                }
                if (it->second) {
                    enqueueToClient(session, it->second);
                }
            }
        }

    } else if (msg.isSetTarget()) {
        auto st = msg.getSetTarget();
        if (st.getTarget().size() != 32) {
            return;
        }
        std::array<uint8_t, 32> target{};
        std::memcpy(target.data(), st.getTarget().begin(), 32);
        double diff = difficulty_from_target(target);
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            m_upstream_target = target;
            m_upstream_target_id = st.getTargetId();
            m_has_upstream_target = true;
        }
        SL_LOG_INFO("[UPSTREAM] " << upstream_name() << " set target: diff " << format_difficulty(diff));

    } else if (msg.isShareResponse()) {
        auto sr = msg.getShareResponse();
        uint8_t share_id = sr.getShareId();

        PendingShare ps;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_shares_mutex);
            auto it = m_pending_shares.find(share_id);
            if (it != m_pending_shares.end()) {
                ps = std::move(it->second);
                m_pending_shares.erase(it);
                found = true;
            }
        }

        if (found) {
            std::shared_ptr<Sv1Session> sess;
            bool accepted = (sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            bool retargeted = false;
            double old_diff = 1.0;
            double new_diff = 1.0;
            std::string worker;
            {
                std::lock_guard<std::mutex> lock(m_sessions_mutex);
                auto sit = m_sessions.find(ps.session_id);
                if (sit != m_sessions.end()) {
                    sess = sit->second;
                }
                if (sess) {
                    worker = sess->worker_name;
                    if (accepted) {
                        m_total_difficulty_accepted += ps.credited_diff;
                        old_diff = sess->vardiff_state.current_difficulty;
                        auto next_target = m_vardiff.recordShare(
                            sess->vardiff_state,
                            ps.net_target,
                            std::chrono::steady_clock::now(),
                            ps.credited_diff);
                        if (next_target.has_value()) {
                            new_diff = sess->vardiff_state.current_difficulty;
                            sess->difficulty = new_diff;
                            retargeted = true;
                        }
                    } else {
                        m_vardiff.recordRejectedShare(sess->vardiff_state);
                    }
                }
            }
            if (sess) {
                if (accepted) {
                    m_total_shares_accepted.fetch_add(1, std::memory_order_relaxed);
                } else {
                    m_total_shares_rejected.fetch_add(1, std::memory_order_relaxed);
                }
                int err_code = 0;
                std::string reason_str = sr.hasReason() ? sr.getReason().cStr() : "";
                if (!accepted) {
                    if (sr.getStatus() == stratum::capnp::ShareStatus::STALE) {
                        err_code = 21;
                    } else {
                        if (reason_str.rfind("stale", 0) == 0) {
                            err_code = 21;
                        } else if (reason_str.rfind("duplicate", 0) == 0) {
                            err_code = 22;
                        } else if (reason_str.rfind("low-difficulty", 0) == 0 || reason_str.rfind("pow-failure", 0) == 0) {
                            err_code = 23;
                        } else {
                            err_code = 20;
                        }
                    }
                }
                auto resp_line = std::make_shared<const std::string>(
                    Sv1Protocol::format_submit_response(ps.req_id_str, accepted, err_code, reason_str.c_str()));
                enqueueToClient(sess, std::move(resp_line));

                if (retargeted) {
                    SL_LOG_INFO("[VARDIFF] conn=" << sess->session_id
                                << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                                << " retarget: diff " << format_difficulty(old_diff)
                                << " -> " << format_difficulty(new_diff));
                    auto diff_msg = std::make_shared<const std::string>(
                        Sv1Protocol::format_set_difficulty(new_diff));
                    enqueueToClient(sess, std::move(diff_msg));
                }
            }
        }
    }
}

kj::Promise<void> Sv1DownstreamGateway::listenDownstream() {
    auto ep = m_config.listen_endpoint;
    return ep.listen(m_context, m_config.reuse_port).then([this, ep](kj::Own<kj::ConnectionReceiver> receiver) {
        auto receiver_ptr = receiver.get();
        SL_LOG_INFO("[NET] Listening: peer=" << ep.to_string()
                    << " role=downstream proto=sv1"
                    << (m_config.reuse_port ? " reuseport=true" : ""));
        m_tasks.add(acceptLoop(*receiver_ptr).attach(kj::mv(receiver)));
    });
}

kj::Promise<void> Sv1DownstreamGateway::acceptLoop(kj::ConnectionReceiver& receiver) {
    if (!m_running.load()) {
        return kj::READY_NOW;
    }
    // accept() can throw synchronously (EMFILE); evalNow routes that to the error handler too.
    return kj::evalNow([&receiver]() { return receiver.accept(); }).then(
        [this, &receiver](kj::Own<kj::AsyncIoStream> client_stream) {
            m_tasks.add(handleClient(kj::mv(client_stream)));
            return acceptLoop(receiver);
        },
        [this, &receiver](kj::Exception&& e) -> kj::Promise<void> {
            std::string_view desc(e.getDescription().cStr());
            if (!m_running.load() ||
                e.getType() == kj::Exception::Type::DISCONNECTED ||
                e.getType() == kj::Exception::Type::UNIMPLEMENTED ||
                desc.find("accept:") == std::string_view::npos) {
                return kj::READY_NOW;
            }
            SL_LOG_WARN("[SV1] accept() failed (retrying): "
                        << sanitize_log_field(desc, 256));
            return m_context.provider->getTimer().afterDelay(100 * kj::MILLISECONDS).then([this, &receiver]() {
                return acceptLoop(receiver);
            });
        });
}

kj::Promise<void> Sv1DownstreamGateway::handleClient(kj::Own<kj::AsyncIoStream> stream) {
    const size_t max_conns = m_max_connections.load(std::memory_order_relaxed);
    if (max_conns > 0) {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        if (m_sessions.size() >= max_conns) {
            static std::atomic<int64_t> last_warn_sec{-1};
            if (should_log_rate_limited(last_warn_sec)) {
                SL_LOG_WARN("[SV1] Connection cap reached (" << m_sessions.size()
                            << "/" << max_conns << "), dropping incoming connection");
            }
            return kj::READY_NOW; // dropping the stream closes the connection
        }
    }
    auto session = std::make_shared<Sv1Session>();
    session->stream = stream.get();
    session->extranonce2_size = m_config.extranonce2_size;

    std::array<uint8_t, 32> net_target{};
    {
        std::lock_guard<std::mutex> lock(m_job_mutex);
        net_target = m_network_target;
    }

    uint64_t sid = 0;
    bool prefix_exhausted = false;
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        if (m_slicer) {
            auto alloc = m_slicer->allocate();
            if (alloc.has_value()) {
                session->prefix_alloc = *alloc;
                session->has_prefix_alloc = true;
                session->extranonce1 = alloc->session_extranonce;
                session->extranonce2_size = alloc->extranonce2_len;
            } else {
                prefix_exhausted = true;
            }
        }
        if (!prefix_exhausted) {
            sid = m_next_session_id++;
            session->session_id = sid;
            session->vardiff_state = m_vardiff.initSession(static_cast<uint32_t>(sid), 0, net_target);
            session->difficulty = session->vardiff_state.current_difficulty;
            m_sessions[sid] = session;
        }
    }

    if (prefix_exhausted) {
        SL_LOG_WARN("[CLIENT REGISTER REJECT] no extranonce prefix available for SV1 session");
        return kj::READY_NOW;
    }

    SL_LOG_INFO("[CLIENT CONNECT] conn=" << sid
                 << " extranonce1=" << to_hex(session->extranonce1));

    struct ClientState {
        kj::Own<kj::AsyncIoStream> stream;
        std::shared_ptr<Sv1Session> session;
    };
    auto state = kj::heap<ClientState>(ClientState{kj::mv(stream), session});

    auto release_session = [this, sid, session]() -> kj::Promise<void> {
        session->is_closed = true;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            m_sessions.erase(sid);
            if (session->has_prefix_alloc && m_slicer) {
                // A client that never subscribed was never told its prefix, so the
                // slot can be reused at once. Otherwise idle connect/disconnect
                // cycles park every slot in quarantine and lock miners out.
                m_slicer->release(session->prefix_alloc, std::chrono::steady_clock::now(),
                                  session->subscribed);
                session->has_prefix_alloc = false;
            }
        }
        return kj::mv(session->outbound_chain);
    };

    auto finalize_stream = [sid, session]() {
        session->stream = nullptr;
        session->outbound_chain = kj::READY_NOW;
        SL_LOG_INFO("[CLIENT DISCONNECT] conn=" << sid);
    };

    return clientReadLoop(session)
        .then([release_session]() mutable {
            return release_session();
        }, [sid, release_session](kj::Exception&& e) mutable {
            SL_LOG_DEBUG("[NET] Client conn=" << sid << " disconnected: "
                         << sanitize_log_field(e.getDescription().cStr(), 512));
            return release_session();
        })
        .then([finalize_stream]() {
            finalize_stream();
        }, [finalize_stream](kj::Exception&&) {
            finalize_stream();
        })
        .attach(kj::mv(state));
}

kj::Promise<void> Sv1DownstreamGateway::clientReadLoop(std::shared_ptr<Sv1Session> session) {
    if (!m_running.load() || session->is_closed || session->stream == nullptr) {
        return kj::READY_NOW;
    }

    bool is_authorized = false;
    {
        std::lock_guard<std::mutex> lock(m_sessions_mutex);
        is_authorized = session->authorized;
    }

    const auto& vcfg = m_vardiff.getConfig();
    bool apply_timeout = false;
    kj::Duration timeout = 30 * kj::SECONDS;
    double drought_interval_s = 0.0;

    if (!is_authorized) {
        apply_timeout = true;
        timeout = 30 * kj::SECONDS;
    } else {
        if (vcfg.target_share_interval_s > 0.0) {
            drought_interval_s = (vcfg.vardiff_trigger_interval_s > 0.0)
                ? vcfg.vardiff_trigger_interval_s
                : 60.0;
        }
        if (m_config.inactivity_timeout_seconds > 0 &&
            (drought_interval_s <= 0.0 || m_config.inactivity_timeout_seconds < drought_interval_s)) {
            drought_interval_s = static_cast<double>(m_config.inactivity_timeout_seconds);
        }
        if (drought_interval_s > 0.0) {
            apply_timeout = true;
            timeout = static_cast<uint64_t>(drought_interval_s * 1000.0) * kj::MILLISECONDS;
        }
    }

    auto read_promise = session->stream->read(
        session->read_chunk.data(), 1, session->read_chunk.size());
    auto wait_promise = apply_timeout
        ? m_context.provider->getTimer().timeoutAfter(timeout, kj::mv(read_promise))
        : kj::mv(read_promise);

    return wait_promise.then([this, session](size_t amount) -> kj::Promise<void> {
        if (amount == 0 || session->is_closed) {
            return kj::READY_NOW; // Client closed connection
        }

        session->read_buffer.append(
            reinterpret_cast<const char*>(session->read_chunk.data()), amount);

        // Process line by line sequentially in arrival order
        size_t newline_pos = std::string::npos;
        while ((newline_pos = session->read_buffer.find('\n')) != std::string::npos) {
            std::string line = session->read_buffer.substr(0, newline_pos);
            session->read_buffer.erase(0, newline_pos + 1);

            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (!line.empty() && !session->is_closed) {
                processClientLine(session, line);
            }
        }

        if (session->read_buffer.size() > kMaxClientReadBufferBytes) {
            return KJ_EXCEPTION(FAILED, "Downstream SV1 client exceeded maximum line length");
        }

        return clientReadLoop(session);
    }).catch_([this, session, drought_interval_s](kj::Exception&& e) -> kj::Promise<void> {
        if (e.getType() != kj::Exception::Type::OVERLOADED) {
            return kj::cp(e);
        }
        if (!m_running.load() || session->is_closed || session->stream == nullptr) {
            return kj::READY_NOW;
        }

        bool authorized_now = false;
        std::string worker;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            authorized_now = session->authorized;
            worker = session->worker_name;
        }
        if (!authorized_now) {
            return KJ_EXCEPTION(DISCONNECTED, "SV1 handshake timeout exceeded");
        }

        if (m_vardiff.getConfig().target_share_interval_s <= 0.0) {
            SL_LOG_INFO("[CLIENT DISCONNECT] conn=" << session->session_id
                        << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                        << " inactivity timeout exceeded");
            return KJ_EXCEPTION(DISCONNECTED, "Worker dead: inactivity timeout exceeded");
        }

        std::array<uint8_t, 32> net_target{};
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            net_target = m_network_target;
        }

        double old_diff = 1.0;
        RetargetResult res;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            old_diff = session->vardiff_state.current_difficulty;
            res = m_vardiff.evaluateDrought(
                session->vardiff_state,
                net_target,
                std::chrono::steady_clock::now(),
                drought_interval_s);
            if (res.action == RetargetAction::UPDATE_TARGET) {
                session->difficulty = res.new_difficulty;
            }
        }

        if (res.action == RetargetAction::UPDATE_TARGET) {
            SL_LOG_INFO("[VARDIFF] conn=" << session->session_id
                        << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                        << " retarget: diff " << format_difficulty(old_diff)
                        << " -> " << format_difficulty(res.new_difficulty));
            auto diff_msg = std::make_shared<const std::string>(
                Sv1Protocol::format_set_difficulty(res.new_difficulty));
            enqueueToClient(session, std::move(diff_msg));
            return clientReadLoop(session);
        }

        if (res.action == RetargetAction::FLOOR_TIMEOUT) {
            SL_LOG_INFO("[CLIENT DISCONNECT] conn=" << session->session_id
                        << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                        << " dead: timed out at minimum difficulty floor");
            return KJ_EXCEPTION(DISCONNECTED, "Worker dead: timed out at minimum difficulty floor");
        }

        return clientReadLoop(session);
    });
}

void Sv1DownstreamGateway::processClientLine(const std::shared_ptr<Sv1Session>& session, std::string_view line) {
    Sv1Message msg;
    if (!Sv1Protocol::parse_line(line, msg)) {
        return;
    }

    if (msg.method == Sv1Method::SUBSCRIBE) {
        std::vector<uint8_t> en1;
        uint8_t en2_size = 2;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            session->subscribed = true;
            if (!msg.params.empty()) {
                session->client_agent = msg.params[0];
            }
            en1 = session->extranonce1;
            en2_size = session->extranonce2_size;
        }
        auto resp = std::make_shared<const std::string>(
            Sv1Protocol::format_subscribe_response(msg.id_str, en1, en2_size));
        enqueueToClient(session, std::move(resp));

    } else if (msg.method == Sv1Method::AUTHORIZE) {
        std::string worker;
        std::string agent;
        std::string slot_field;
        std::vector<uint8_t> en1;
        double sess_diff = 1.0;
        std::string payout_log_addr;
        bool locked_payout = false;
        std::vector<uint8_t> session_payout_script;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            if (!msg.params.empty()) {
                session->worker_name = msg.params[0];
            }
            if (!m_locked_payout_script.empty()) {
                session->payout_address = m_locked_payout_address;
                session->payout_script = m_locked_payout_script;
                locked_payout = true;
            } else {
                if (!parse_bitcoin_address_script(session->worker_name, session->payout_address, session->payout_script)) {
                    session->payout_address.clear();
                    session->payout_script.clear();
                }
            }
            payout_log_addr = session->payout_address;
            session_payout_script = session->payout_script;
            session->authorized = true;
            auto now = std::chrono::steady_clock::now();
            session->vardiff_state.nominal_hashrate = 1; // Enroll SV1 miner for drought evaluation
            session->vardiff_state.last_share_time = now;
            session->vardiff_state.window_start = now;
            worker = session->worker_name;
            agent = session->client_agent;
            en1 = session->extranonce1;
            sess_diff = session->difficulty;
            if (session->has_prefix_alloc) {
                slot_field = " slot=" + std::to_string(session->prefix_alloc.slot_id);
            }
        }
        SL_LOG_INFO("[CLIENT REGISTER] conn=" << session->session_id
                    << slot_field
                    << " en=" << to_hex(en1)
                    << " user=" << sanitize_log_field(worker)
                    << " agent=" << sanitize_log_field(agent.empty() ? "-" : agent)
                    << " initial_diff=" << format_difficulty(sess_diff));

        if (!payout_log_addr.empty()) {
            SL_LOG_INFO("[PAYOUT] conn=" << session->session_id
                        << " worker=" << sanitize_log_field(worker)
                        << " payout=" << payout_log_addr
                        << (locked_payout ? " (locked by config)" : " (open, parsed from user)"));
        } else {
            bool has_unallocated = false;
            uint64_t unalloc_sats = 0;
            {
                std::lock_guard<std::mutex> jlock(m_job_mutex);
                if (m_has_job && !m_recent_jobs.empty() && m_recent_jobs.back().job_data.unallocated_sats > 0) {
                    has_unallocated = true;
                    unalloc_sats = m_recent_jobs.back().job_data.unallocated_sats;
                }
            }
            if (has_unallocated) {
                SL_LOG_WARN("[PAYOUT] conn=" << session->session_id
                            << " worker=" << sanitize_log_field(worker)
                            << " no valid payout address; unallocated block reward ("
                            << unalloc_sats << " sats) cannot be claimed");
            }
        }

        auto auth_resp = std::make_shared<const std::string>(
            Sv1Protocol::format_authorize_response(msg.id_str, true));
        enqueueToClient(session, std::move(auth_resp));

        uint32_t server_mask = currentServerVersionMask();
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            syncSessionVersionMask(session, server_mask);
        }

        auto diff_msg = std::make_shared<const std::string>(
            Sv1Protocol::format_set_difficulty(sess_diff));
        enqueueToClient(session, std::move(diff_msg));

        std::shared_ptr<const std::string> notify_msg;
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            if (m_has_job && !m_recent_jobs.empty()) {
                const auto& jd = m_recent_jobs.back().job_data;
                uint8_t extranonce1_len = static_cast<uint8_t>(session->extranonce1.size());
                uint8_t en2_len = session->extranonce2_size;
                auto miner_graf = effectiveMinerGraffiti(jd);
                if (auto sess_notify = buildNotifyForJobAndPayout(
                        jd, extranonce1_len, en2_len, session_payout_script, miner_graf)) {
                    sess_notify->clean_jobs = true;
                    notify_msg = std::make_shared<const std::string>(
                        Sv1Protocol::format_notify(*sess_notify));
                } else {
                    SL_LOG_WARN("[JOB] Skipping initial SV1 notify for job " << jd.job_id
                                << " (conn=" << session->session_id << "): cannot construct valid coinbase");
                }
            }
        }
        if (notify_msg) {
            enqueueToClient(session, std::move(notify_msg));
        }

    } else if (msg.method == Sv1Method::CONFIGURE) {
        uint32_t client_mask = 0xffffffff;
        Sv1Protocol::parse_configure_mask(msg, client_mask);

        uint32_t negotiated = currentServerVersionMask() & client_mask;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            session->requested_version_mask = client_mask;
            session->version_mask = negotiated;
            session->version_rolling_negotiated = (negotiated != 0);
        }
        auto resp = std::make_shared<const std::string>(
            Sv1Protocol::format_configure_response(msg.id_str, negotiated));
        enqueueToClient(session, std::move(resp));

    } else if (msg.method == Sv1Method::EXTRANONCE_SUBSCRIBE) {
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            session->extranonce_subscribed = true;
        }
        auto resp = std::make_shared<const std::string>(
            Sv1Protocol::format_authorize_response(msg.id_str, true));
        enqueueToClient(session, std::move(resp));

    } else if (msg.method == Sv1Method::SUGGEST_DIFFICULTY) {
        double suggested = 0.0;
        if (!Sv1Protocol::parse_difficulty_param(msg, suggested)) {
            SL_LOG_DEBUG("[VARDIFF] conn=" << session->session_id
                         << " ignoring invalid mining.suggest_difficulty");
            return;
        }

        std::array<uint8_t, 32> net_target{};
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            net_target = m_network_target;
        }

        const auto& vcfg = m_vardiff.getConfig();
        double net_diff = difficulty_from_target(net_target);
        double effective_min_diff = (net_diff < 1.0 && net_diff > 0.0)
            ? std::min(vcfg.min_difficulty, net_diff)
            : vcfg.min_difficulty;
        double effective_max_diff = (net_diff > 1.001)
            ? std::min(vcfg.max_difficulty, net_diff)
            : vcfg.max_difficulty;
        if (effective_max_diff < effective_min_diff) {
            effective_max_diff = effective_min_diff;
        }
        double clamped = std::clamp(suggested, effective_min_diff, effective_max_diff);

        bool changed = false;
        bool should_push_diff = false;
        double old_diff = 1.0;
        std::string worker;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            old_diff = session->vardiff_state.current_difficulty;
            worker = session->worker_name;
            if (std::abs(clamped - old_diff) > 1e-12) {
                changed = true;
                auto now = std::chrono::steady_clock::now();
                auto new_target = target_from_difficulty(clamped, net_target);
                if (session->authorized) {
                    VardiffEngine::pushTarget(session->vardiff_state, clamped, new_target, now);
                } else {
                    session->vardiff_state.current_difficulty = clamped;
                    session->vardiff_state.current_target = new_target;
                    session->vardiff_state.current_target_id = 0;
                    session->vardiff_state.active_targets = {
                        ActiveTargetEntry{0, new_target, clamped, {}}};
                }
                session->vardiff_state.window_shares = 0;
                session->vardiff_state.shares_since_diff_change = 0;
                session->vardiff_state.window_start = now;
                session->vardiff_state.last_share_time = now;
                if (session->vardiff_state.total_shares_accepted > 0) {
                    session->vardiff_state.last_retarget_time = now;
                }
                session->vardiff_state.at_min_diff_drought = false;
                double target_interval = (vcfg.target_share_interval_s > 0.0)
                    ? vcfg.target_share_interval_s
                    : 10.0;
                session->vardiff_state.dsps = clamped / target_interval;
                session->difficulty = clamped;
                should_push_diff = session->authorized;
            }
        }

        if (changed) {
            SL_LOG_INFO("[VARDIFF] conn=" << session->session_id
                        << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                        << " suggest_difficulty: diff " << format_difficulty(old_diff)
                        << " -> " << format_difficulty(clamped));
        }
        if (should_push_diff) {
            auto diff_msg = std::make_shared<const std::string>(
                Sv1Protocol::format_set_difficulty(clamped));
            enqueueToClient(session, std::move(diff_msg));
        }

    } else if (msg.method == Sv1Method::SUBMIT) {
        auto reject_share = [&](int err_code, std::string_view reason) {
            m_total_shares_rejected.fetch_add(1, std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lock(m_sessions_mutex);
                m_vardiff.recordRejectedShare(session->vardiff_state);
            }
            auto fail = std::make_shared<const std::string>(
                Sv1Protocol::format_submit_response(msg.id_str, false, err_code, reason));
            enqueueToClient(session, std::move(fail));
        };

        // params: [0: user, 1: job_id, 2: extranonce2, 3: ntime, 4: nonce, (optional) 5: version_bits]
        if (msg.params.size() < 5) {
            reject_share(20, "Missing submit params");
            return;
        }

        auto parsed_job_id = parse_uint32(msg.params[1], false);
        if (!parsed_job_id) {
            parsed_job_id = parse_uint32(msg.params[1], true);
        }
        if (!parsed_job_id) {
            reject_share(20, "Invalid job_id");
            return;
        }
        uint32_t job_id = *parsed_job_id;

        std::vector<uint8_t> en1;
        uint8_t expected_en2_size = 0;
        bool vr_negotiated = false;
        uint32_t requested_mask = 0;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            en1 = session->extranonce1;
            expected_en2_size = session->extranonce2_size;
            vr_negotiated = session->version_rolling_negotiated;
            requested_mask = session->requested_version_mask;
        }

        auto en2_bytes = from_hex(msg.params[2]);
        if (msg.params[2].size() != static_cast<size_t>(expected_en2_size) * 2 ||
            en2_bytes.size() != expected_en2_size) {
            reject_share(20, "Invalid extranonce2 size");
            return;
        }

        std::vector<uint8_t> miner_en = std::move(en1);
        miner_en.insert(miner_en.end(), en2_bytes.begin(), en2_bytes.end());

        auto parsed_ntime = parse_uint32(msg.params[3], false);
        auto parsed_nonce = parse_uint32(msg.params[4], false);
        if (!parsed_ntime || !parsed_nonce) {
            reject_share(20, "Invalid ntime or nonce");
            return;
        }
        uint32_t ntime = *parsed_ntime;
        uint32_t nonce = *parsed_nonce;

        CachedGatewayJob cached_job;
        bool found_job = false;
        bool stale_prevhash = false;
        std::array<uint8_t, 32> upstream_target{};
        uint8_t upstream_target_id = 0;
        bool has_upstream_target = false;
        {
            std::lock_guard<std::mutex> lock(m_job_mutex);
            upstream_target = m_upstream_target;
            upstream_target_id = m_upstream_target_id;
            has_upstream_target = m_has_upstream_target;
            for (const auto& entry : m_recent_jobs) {
                if (entry.job_data.job_id == job_id) {
                    found_job = true;
                    if (entry.job_data.prev_hash != m_active_prev_hash) {
                        stale_prevhash = true;
                    } else {
                        cached_job = entry;
                    }
                    break;
                }
            }
        }

        if (!found_job) {
            reject_share(21, "Job not found");
            return;
        }
        if (stale_prevhash) {
            reject_share(21, "Stale job");
            return;
        }

        uint32_t base_version = cached_job.job_data.version;
        uint32_t job_server_mask = cached_job.server_mask;
        uint32_t sess_mask = vr_negotiated ? (requested_mask & job_server_mask) : 0;
        uint32_t full_version = base_version;

        if (msg.params.size() >= 6 && !msg.params[5].empty()) {
            auto parsed_vbits = parse_uint32(msg.params[5], false);
            if (!parsed_vbits) {
                reject_share(20, "Invalid version_bits");
                return;
            }
            uint32_t version_bits = *parsed_vbits;

            if ((version_bits & ~sess_mask) == 0) {
                // Standard BIP 310: miner sends only the rolled bits within the negotiated mask.
                full_version = (base_version & ~sess_mask) | (version_bits & sess_mask);
            } else if (((version_bits ^ base_version) & ~sess_mask) == 0) {
                // Non-standard miner supplied full nVersion with only permitted mask bits rolled.
                full_version = version_bits;
            } else {
                reject_share(20, "Invalid version mask");
                return;
            }
        }

        const uint64_t now_unix = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        if (ntime < cached_job.job_data.ntime) {
            reject_share(20, "Time too old");
            return;
        }
        if (static_cast<uint64_t>(ntime) > now_unix + 7200ULL) {
            reject_share(20, "Time too new");
            return;
        }

        if (!m_running.load() || !m_upstream || !m_upstream->isConnected()) {
            reject_share(20, "Upstream disconnected");
            return;
        }

        const auto& jd = cached_job.job_data;
        auto miner_graffiti = effectiveMinerGraffiti(jd);
        std::vector<uint8_t> miner_vouts;
        uint16_t miner_vout_count = 0;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            build_gateway_miner_vouts(
                jd, session->payout_script, miner_en.size(),
                miner_graffiti, miner_vouts, miner_vout_count);
        }

        if (jd.template_vout_count == 0 && miner_vout_count == 0) {
            reject_share(20, "Empty coinbase outputs");
            return;
        }
        const size_t total_script_len = jd.script_sig_head.size() + miner_en.size() +
            jd.template_graffiti.size() + miner_graffiti.size() + jd.script_sig_tail.size();
        if (total_script_len < 2 || total_script_len > MAX_SCRIPTSIG_LEN) {
            reject_share(20, "Invalid coinbase scriptSig length");
            return;
        }

        auto pow = evaluate_share_pow(
            jd.coinbase_version,
            jd.script_sig_head,
            jd.script_sig_tail,
            miner_en,
            jd.template_graffiti,
            miner_graffiti,
            miner_vouts,
            miner_vout_count,
            jd.template_vouts,
            jd.template_vout_count,
            jd.coinbase_sequence,
            jd.coinbase_lock_time,
            jd.merkle_path,
            full_version,
            jd.prev_hash,
            ntime,
            jd.nbits,
            nonce);

        auto now = std::chrono::steady_clock::now();
        bool meets_worker = false;
        double effective_target_diff = 1.0;
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            const auto& vs = session->vardiff_state;
            if (check_target(pow.header_hash, vs.current_target)) {
                meets_worker = true;
                effective_target_diff = vs.current_difficulty;
            } else {
                for (size_t i = vs.active_targets.size(); i > 0; --i) {
                    const auto& entry = vs.active_targets[i - 1];
                    if (entry.superseded_at != std::chrono::steady_clock::time_point{} &&
                        now < entry.superseded_at + VardiffEngine::SUPERSEDED_TARGET_MAX_AGE &&
                        check_target(pow.header_hash, entry.target)) {
                        meets_worker = true;
                        effective_target_diff = entry.difficulty > 0.0
                            ? entry.difficulty
                            : difficulty_from_target(entry.target);
                        break;
                    }
                }
                if (!meets_worker && pow.block_found) {
                    meets_worker = true;
                    effective_target_diff = difficulty_from_target(pow.net_target);
                }
            }
        }

        if (!meets_worker) {
            reject_share(23, "Low difficulty share");
            return;
        }

        // Per-tip duplicate share check so locally absorbed shares cannot be replayed
        {
            bool tip_changed = false;
            {
                std::lock_guard<std::mutex> lock(m_job_mutex);
                tip_changed = (jd.prev_hash != m_active_prev_hash);
            }
            bool duplicate = !tip_changed && !m_duplicate_shares.checkAndInsert(pow.header_hash);
            if (tip_changed) {
                reject_share(21, "Stale job");
                return;
            }
            if (duplicate) {
                reject_share(22, "Duplicate share");
                return;
            }
        }

        const auto effective_upstream_target = has_upstream_target
            ? upstream_target
            : target_from_difficulty(1.0);
        bool meets_upstream = pow.block_found ||
            check_target(pow.header_hash, effective_upstream_target);

        if (!meets_upstream) {
            // Valid share for this SV1 worker's vardiff target, below upstream's aggregate target:
            // absorb locally and evaluate per-client vardiff.
            m_total_shares_accepted.fetch_add(1, std::memory_order_relaxed);
            bool retargeted = false;
            double old_diff = 1.0;
            double new_diff = 1.0;
            std::string worker;
            {
                std::lock_guard<std::mutex> lock(m_sessions_mutex);
                worker = session->worker_name;
                m_total_difficulty_accepted += effective_target_diff;
                old_diff = session->vardiff_state.current_difficulty;
                auto next_target = m_vardiff.recordShare(
                    session->vardiff_state,
                    pow.net_target,
                    now,
                    effective_target_diff);
                if (next_target.has_value()) {
                    new_diff = session->vardiff_state.current_difficulty;
                    session->difficulty = new_diff;
                    retargeted = true;
                }
            }

            auto ok_resp = std::make_shared<const std::string>(
                Sv1Protocol::format_submit_response(msg.id_str, true));
            enqueueToClient(session, std::move(ok_resp));

            if (retargeted) {
                SL_LOG_INFO("[VARDIFF] conn=" << session->session_id
                            << " worker=" << (worker.empty() ? "unknown" : sanitize_log_field(worker))
                            << " retarget: diff " << format_difficulty(old_diff)
                            << " -> " << format_difficulty(new_diff));
                auto diff_msg = std::make_shared<const std::string>(
                    Sv1Protocol::format_set_difficulty(new_diff));
                enqueueToClient(session, std::move(diff_msg));
            }
            return;
        }

        uint8_t share_id = 0;
        bool allocated_share_id = false;
        bool session_window_full = false;
        {
            std::lock_guard<std::mutex> lock(m_shares_mutex);
            size_t session_in_flight = 0;
            for (const auto& [id, pending] : m_pending_shares) {
                (void)id;
                if (pending.session_id == session->session_id) {
                    ++session_in_flight;
                }
            }
            if (session_in_flight >= kMaxInFlightSharesPerSession) {
                session_window_full = true;
            } else {
                for (size_t attempt = 0; attempt < kMaxInFlightShares; ++attempt) {
                    uint8_t candidate = m_next_share_id++;
                    if (m_pending_shares.find(candidate) == m_pending_shares.end()) {
                        share_id = candidate;
                        m_pending_shares[share_id] = PendingShare{
                            session->session_id,
                            msg.id_str,
                            effective_target_diff,
                            pow.net_target};
                        allocated_share_id = true;
                        break;
                    }
                }
            }
        }
        if (session_window_full) {
            reject_share(20, "Too many in-flight shares for session");
            return;
        }
        if (!allocated_share_id) {
            reject_share(20, "Too many in-flight shares");
            return;
        }

        ::capnp::MallocMessageBuilder submit_msg;
        auto root = submit_msg.initRoot<stratum::capnp::StratumMessage>();
        auto sub = root.initSubmitShare();
        sub.setShareId(share_id);
        sub.setJobId(job_id);
        sub.setTargetId(upstream_target_id);
        sub.setMinerExtranonce(capnp::Data::Reader(miner_en.data(), miner_en.size()));
        sub.setNonce(nonce);
        sub.setNtime(ntime);
        sub.setVersion(full_version);
        if (!miner_graffiti.empty()) {
            sub.setMinerGraffiti(capnp::Data::Reader(miner_graffiti.data(), miner_graffiti.size()));
        }
        if (miner_vout_count > 0 && !miner_vouts.empty()) {
            sub.setMinerVouts(capnp::Data::Reader(miner_vouts.data(), miner_vouts.size()));
            sub.setMinerVoutCount(miner_vout_count);
        }
        // Report the exact coinbase weight this SV1 miner's share needs, including
        // the mandatory 32-byte coinbase witness reserved value.
        const std::array<uint8_t, 32> witness_reserved{};
        sub.setCoinbaseWeightNeed(static_cast<uint32_t>(
            compute_coinbase_weight(pow.legacy_coinbase.size(), witness_reserved)));

        if (!m_upstream->enqueueFrame(submit_msg)) {
            {
                std::lock_guard<std::mutex> lock(m_shares_mutex);
                m_pending_shares.erase(share_id);
            }
            reject_share(20, "Upstream disconnected");
        }
    }
}

void Sv1DownstreamGateway::enqueueToClient(
    const std::shared_ptr<Sv1Session>& session,
    std::shared_ptr<const std::string> msg) {

    if (!session || session->is_closed || session->stream == nullptr || !msg || msg->empty()) {
        return;
    }

    auto next_step = session->outbound_chain
        .then([session, msg = std::move(msg)]() mutable -> kj::Promise<void> {
            if (session->is_closed || session->stream == nullptr) {
                return kj::READY_NOW;
            }
            const char* ptr = msg->data();
            size_t len = msg->size();
            return session->stream->write(ptr, len).attach(std::move(msg));
        })
        .catch_([session](kj::Exception&&) {
            session->is_closed = true;
        });

    session->outbound_chain = next_step.eagerlyEvaluate(nullptr);
}

void Sv1DownstreamGateway::enqueueClientShutdown(const std::shared_ptr<Sv1Session>& session) {
    if (!session || session->is_closed || session->stream == nullptr) {
        return;
    }
    session->is_closed = true;
    auto next_step = session->outbound_chain
        .then([session]() {
            if (session->stream != nullptr) {
                session->stream->shutdownWrite();
            }
        })
        .catch_([](kj::Exception&&) {});

    session->outbound_chain = next_step.eagerlyEvaluate(nullptr);
}

void Sv1DownstreamGateway::broadcastNotify(const Sv1NotifyParams& notify) {
    auto msg = std::make_shared<const std::string>(Sv1Protocol::format_notify(notify));
    std::lock_guard<std::mutex> lock(m_sessions_mutex);
    for (auto& [sid, session] : m_sessions) {
        (void)sid;
        if (session && session->authorized) {
            enqueueToClient(session, msg);
        }
    }
}

uint32_t Sv1DownstreamGateway::currentServerVersionMask() {
    std::lock_guard<std::mutex> lock(m_job_mutex);
    if (m_has_job && m_current_version_mask != 0) {
        return m_current_version_mask;
    }
    return m_config.version_rolling_mask;
}

void Sv1DownstreamGateway::syncSessionVersionMask(
    const std::shared_ptr<Sv1Session>& session,
    uint32_t server_mask) {

    if (!session || !session->version_rolling_negotiated) {
        return;
    }
    uint32_t mask = server_mask & session->requested_version_mask;
    if (mask == session->version_mask) {
        return;
    }
    session->version_mask = mask;
    auto msg = std::make_shared<const std::string>(Sv1Protocol::format_set_version_mask(mask));
    enqueueToClient(session, std::move(msg));
}

void Sv1DownstreamGateway::broadcastVersionMask(uint32_t server_mask) {
    std::lock_guard<std::mutex> lock(m_sessions_mutex);
    for (auto& [sid, session] : m_sessions) {
        (void)sid;
        syncSessionVersionMask(session, server_mask);
    }
}

kj::Promise<void> Sv1DownstreamGateway::startPeriodicMiningTicker() {
    return m_context.provider->getTimer().afterDelay(60 * kj::SECONDS).then([this]() -> kj::Promise<void> {
        if (!m_running.load()) return kj::READY_NOW;

        size_t active_miners = 0;
        size_t active_observers = 0;
        double total_hashrate = 0.0;
        double total_diff = 0.0;
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lock(m_sessions_mutex);
            for (const auto& [sid, session] : m_sessions) {
                (void)sid;
                if (session->authorized) {
                    active_miners++;
                    if (session->vardiff_state.total_shares_accepted > 0) {
                        total_hashrate += m_vardiff.getEstimatedHashrate(session->vardiff_state, now);
                    }
                } else {
                    active_observers++;
                }
            }
            total_diff = m_total_difficulty_accepted;
        }

        m_ticker.maybeTick(
            active_miners,
            active_observers,
            total_hashrate,
            m_total_shares_accepted.load(std::memory_order_relaxed),
            m_total_shares_rejected.load(std::memory_order_relaxed),
            m_tip_height.load(std::memory_order_relaxed),
            total_diff);

        return startPeriodicMiningTicker();
    });
}

} // namespace stratum_local
