#include "stratum-local/server/stratum_server_daemon.h"
#include "stratum-local/ipc/mining_client.h"
#include "stratum-local/job.h"
#include "stratum-local/common.h"
#include "stratum-local/daemon_runner.h"
#include "stratum-local/logging.h"
#include "stratum-local/message_validator.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <limits>
#include <sstream>
#include <unistd.h>

namespace stratum_local {

void StratumServerDaemon::logStartupBanner(const ServerConfig& config, const std::string& sha_impl) {
    SL_LOG_STARTUP("sl-server: Stratum Local Server");
    char magic_hex[16];
    std::snprintf(magic_hex, sizeof(magic_hex), "0x%08x", config.magic);
    SL_LOG_STARTUP("  Network Magic             : " << magic_hex);
    SL_LOG_STARTUP("  Log Level                 : " << log_level_to_string(config.log_level));
    if (!config.identity.empty()) {
        SL_LOG_STARTUP("  Server Identity           : " << config.identity);
    }
    SL_LOG_STARTUP("  Server Agent              : " << config.server_agent);
    if (!config.config_file_path.empty()) {
        SL_LOG_STARTUP("  Config File               : " << config.config_file_path);
    }
    if (config.listen_endpoints.empty()) {
        SL_LOG_STARTUP("  Listeners                 : DISABLED");
    }
    for (const auto& ep : config.listen_endpoints) {
        SL_LOG_STARTUP("  Listener                  : " << ep.to_string());
    }
    if (config.enable_multicast) {
        SL_LOG_STARTUP("  UDP Multicast             : ENABLED (" << config.mcast_group << ":" << config.mcast_port
                       << ", TTL=" << static_cast<int>(config.mcast_ttl) << ")");
    } else {
        SL_LOG_STARTUP("  UDP Multicast             : DISABLED");
    }
    SL_LOG_STARTUP("  Bitcoin Core IPC          : " << config.socket_path);
    SL_LOG_STARTUP("  Template Interval         : " << config.template_interval_s << "s (watchdog & wait timeout)");
    SL_LOG_STARTUP("  Template Expiry Window    : " << config.template_expiry_seconds()
                   << "s (max(120s, 3 intervals) same-tip retention)");
    if (config.fee_threshold == std::numeric_limits<int64_t>::max()) {
        SL_LOG_STARTUP("  Fee Threshold             : DISABLED (tip changes only)");
    } else {
        SL_LOG_STARTUP("  Fee Threshold             : " << config.fee_threshold << " sats");
    }
    SL_LOG_STARTUP("  Validation Cache          : " << config.val_cache_size << " scripts (LRU)");
    SL_LOG_STARTUP("  Unallocated Funds         : " << (config.allow_unallocated
                   ? "ALLOWED (unallocated funds permitted)"
                   : "DISALLOWED (shares leaving unallocated funds rejected)"));
    SL_LOG_STARTUP("  Non-standard Payouts      : " << (config.allow_non_standard_payouts
                   ? "ALLOWED (non-standard scripts permitted)"
                   : "DISALLOWED (standard scripts only)"));
    SL_LOG_STARTUP("  SHA-256 Acceleration      : " << sha_impl);
    SL_LOG_STARTUP("  Workers                   : " << config.workers
                   << (config.workers == 1 ? " (single reactor)" : " (SO_REUSEPORT multi-reactor)"));
    SL_LOG_STARTUP("  Coinbase Reserved Weight  : starts at "
                   << std::min(config.block_reserved_weight_max, DEFAULT_BLOCK_RESERVED_WEIGHT)
                   << " WU, floor " << MIN_BLOCK_RESERVED_WEIGHT
                   << " WU, max " << config.block_reserved_weight_max
                   << " WU (sized from reported need + 332 WU)");
    SL_LOG_STARTUP("  Min PoW Difficulty        : " << format_difficulty(config.vardiff.min_difficulty));
    SL_LOG_STARTUP("  Target Share Interval     : " << config.vardiff.target_share_interval_s << "s");
    SL_LOG_STARTUP("  Retarget Interval         : " << config.vardiff.retarget_interval_s << "s (retarget cooldown)");
    SL_LOG_STARTUP("  Vardiff Trigger Interval  : " << config.vardiff.vardiff_trigger_interval_s << "s");
    SL_LOG_STARTUP("  Initial Difficulty        : " << format_difficulty(config.vardiff.initial_difficulty));
    if (config.max_hashrate > 0) {
        SL_LOG_STARTUP("  Worker Hashrate Cap       : " << format_hashrate(static_cast<double>(config.max_hashrate)));
    }
    if (config.vardiff.max_difficulty < 1e15) {
        SL_LOG_STARTUP("  Max Difficulty            : " << format_difficulty(config.vardiff.max_difficulty));
    }
    SL_LOG_STARTUP("  Inactivity Timeout        : " << config.inactivity_timeout_seconds << "s");
    if (!config.graffiti.empty()) {
        SL_LOG_STARTUP("  Server Graffiti           : \"" << config.graffiti << "\"");
    }
    if (!config.payouts.empty()) {
        SL_LOG_STARTUP("  Server Payouts (" << config.payouts.size() << ")        :");
        for (const auto& p : config.payouts) {
            std::ostringstream payout;
            payout << "    - " << p.address << " (";
            if (p.type == PayoutType::FIXED_SATS) {
                payout << p.value << " sats fixed)";
            } else if (p.type == PayoutType::BASIS_POINTS) {
                payout << (static_cast<double>(p.value) / 100.0) << "% / " << p.value << " bps)";
            } else {
                payout << (static_cast<double>(p.value) / 10000.0) << "% / " << p.value << " ppm)";
            }
            SL_LOG_STARTUP(payout.str());
        }
    }
}

StratumServerDaemon::StratumServerDaemon(
    kj::AsyncIoContext& context,
    ServerConfig config,
    bool use_host_io_context)
    : m_context(context),
      m_config(std::move(config)),
      m_use_host_io_context(use_host_io_context),
      m_val_cache(m_config.val_cache_size),
      m_template_handle(std::make_shared<TemplateThreadHandle>()),
      m_stats_writer(m_config.stats_file),
      m_tasks(m_task_error_handler) {

    // Any inproc:// listener must live on the host KJ event loop so kj::TwoWayPipe
    // connections stay single-threaded with peer components in sld.
    for (const auto& ep : m_config.listen_endpoints) {
        if (ep.type == EndpointType::IN_PROCESS) {
            m_use_host_io_context = true;
            break;
        }
    }

    VardiffConfig vardiff_cfg = m_config.vardiff;
    if (m_config.max_hashrate > 0 && vardiff_cfg.max_difficulty >= 1e15) {
        double max_d = difficulty_for_hashrate(
            static_cast<double>(m_config.max_hashrate), vardiff_cfg.target_share_interval_s) * 1.5;
        vardiff_cfg.max_difficulty = std::max(vardiff_cfg.min_difficulty, max_d);
    }
    m_vardiff = std::make_shared<VardiffEngine>(vardiff_cfg);

    m_validator = std::make_shared<StratumValidator>();
    m_validator->setEnabled(true);
    m_validator->setAllowUnallocated(m_config.allow_unallocated);
    m_validator->setAllowNonStandardPayouts(m_config.allow_non_standard_payouts);
    m_validator->setMinDifficulty(m_config.vardiff.min_difficulty);
    m_validator->setMaxHashrate(m_config.max_hashrate);
    m_validator->setMaxJobAge(std::chrono::seconds(m_config.template_expiry_seconds()));
    m_validator->setObservedCoinbaseWeightCallback(
        [this](uint32_t session_id, uint32_t coinbase_weight) {
            noteSessionNeed(session_id, coinbase_weight);
        });

    m_slicer = std::make_shared<PrefixSlicer>(std::vector<uint8_t>{}, 8, 1, 0);

    uint64_t configured_payout_bytes = 0;
    for (const auto& r : m_config.payouts) {
        configured_payout_bytes += 8 + compact_size_len(r.script_pubkey.size()) + r.script_pubkey.size();
    }
    m_configured_payout_floor_need = m_config.payouts.empty() ? 0 :
        (120ULL + m_config.graffiti.size() + configured_payout_bytes
         + compact_size_len(m_config.payouts.size() + 2)) * 4ULL
        + 36ULL + 244ULL;
    m_weight_reserve.reserve = reserveForNeedLocked(0);
}

StratumServerDaemon::~StratumServerDaemon() {
    stop();
}

uint32_t StratumServerDaemon::maxSessionNeedLocked() const {
    uint32_t max_need = 0;
    for (const auto& entry : m_weight_reserve.need_by_session) {
        max_need = std::max(max_need, entry.second);
    }
    return max_need;
}

uint32_t StratumServerDaemon::reserveForNeedLocked(uint32_t max_need) const {
    const uint64_t default_floor = std::max<uint64_t>(
        DEFAULT_BLOCK_RESERVED_WEIGHT,
        m_configured_payout_floor_need > 0
            ? m_configured_payout_floor_need + kCoinbaseEnvelopeWeightWu
            : 0);
    const uint64_t needed = (max_need == 0)
        ? default_floor
        : std::max<uint64_t>(m_configured_payout_floor_need, max_need) + kCoinbaseEnvelopeWeightWu;
    return static_cast<uint32_t>(std::min<uint64_t>(
        std::max<uint64_t>(needed, MIN_BLOCK_RESERVED_WEIGHT),
        m_config.block_reserved_weight_max));
}

void StratumServerDaemon::noteSessionNeed(uint32_t session_id, uint32_t need) {
    if (need == 0) {
        return;
    }
    uint32_t max_need = 0;
    uint32_t next_reserve = 0;
    bool warn_cap = false;
    {
        std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
        auto [it, inserted] = m_weight_reserve.need_by_session.try_emplace(session_id, need);
        if (!inserted && it->second == need) {
            return;
        }
        it->second = need;
        max_need = maxSessionNeedLocked();
        const uint32_t needed = reserveForNeedLocked(max_need);
        if (needed <= m_weight_reserve.reserve) {
            return;
        }
        m_weight_reserve.reserve = needed;
        m_weight_reserve.raise_pending = true;
        next_reserve = needed;
        if (next_reserve >= m_config.block_reserved_weight_max) {
            const auto now = std::chrono::steady_clock::now();
            if (!m_weight_reserve.cap_warned ||
                now - m_weight_reserve.last_cap_warn >= std::chrono::seconds(60)) {
                m_weight_reserve.cap_warned = true;
                m_weight_reserve.last_cap_warn = now;
                warn_cap = true;
            }
        }
    }
    if (warn_cap) {
        SL_LOG_WARN("[JOB] Session coinbase need " << max_need << " WU reaches blockreservedweightmax "
                    << m_config.block_reserved_weight_max
                    << " WU; downstream payouts beyond it will be folded.");
    }
    SL_LOG_INFO("[JOB] Downstream needs " << max_need << " WU coinbase; raising reservation to "
                << next_reserve << " WU");
    wakeTemplateThread();
}

void StratumServerDaemon::forgetSessionNeed(uint32_t session_id) {
    std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
    m_weight_reserve.need_by_session.erase(session_id);
}

void StratumServerDaemon::wakeTemplateThread() {
    kj::Maybe<kj::Own<const kj::Executor>> exec_ref{nullptr};
    {
        std::lock_guard<std::mutex> lock(m_template_handle->mutex);
        KJ_IF_MAYBE(e, m_template_handle->executor) {
            if (m_template_handle->client != nullptr && (*e)->isLive()) {
                exec_ref = (*e)->addRef();
            }
        }
    }
    KJ_IF_MAYBE(e, exec_ref) {
        auto handle = m_template_handle;
        try {
            (*e)->executeAsync([handle]() {
                std::lock_guard<std::mutex> lock(handle->mutex);
                if (handle->client != nullptr) {
                    handle->client->interruptWait();
                }
            }).detach([](kj::Exception&&) {});
        } catch (...) {}
    }
}

namespace {

struct FulfillmentCancelGuard {
    std::shared_ptr<std::function<void()>> on_cancel;

    explicit FulfillmentCancelGuard(std::shared_ptr<std::function<void()>> fn) noexcept
        : on_cancel(std::move(fn)) {}
    FulfillmentCancelGuard(FulfillmentCancelGuard&& other) noexcept
        : on_cancel(std::move(other.on_cancel)) {
        other.on_cancel.reset();
    }
    FulfillmentCancelGuard(const FulfillmentCancelGuard&) = delete;
    FulfillmentCancelGuard& operator=(const FulfillmentCancelGuard&) = delete;
    FulfillmentCancelGuard& operator=(FulfillmentCancelGuard&&) = delete;

    ~FulfillmentCancelGuard() noexcept {
        if (on_cancel && *on_cancel) {
            try { (*on_cancel)(); } catch (...) {}
        }
    }
};

} // namespace

kj::Promise<StratumServer::ShareResult> StratumServerDaemon::handleAsyncShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::shared_ptr<ClientSession> session) {

    if (!session) {
        SL_LOG_WARN("[SHARE REJECT] share=" << static_cast<unsigned int>(share.getShareId())
                    << " invalid session");
        if (m_validator) m_validator->recordRejectedShare();
        return StratumServer::ShareResult{
            stratum::capnp::ShareStatus::REJECTED, "invalid-session", false, std::nullopt};
    }

    auto val = m_validator->validateShare(
        share,
        session->session_extranonce,
        session->target,
        &session->vardiff_state,
        m_vardiff,
        m_config.max_hashrate,
        session.get());
    if (val.status != stratum::capnp::ShareStatus::ACCEPTED) {
        m_validator->recordRejectedShare();
        StratumValidator::logShareReject(
            share.getShareId(), session->user_identity, val.reason, val.detail);
        return StratumServer::ShareResult{val.status, val.reason, false, std::nullopt};
    }

    const auto& user_identity = session->user_identity;
    const auto& job = val.job;

    noteSessionNeed(session->session_id,
                    std::max(share.getCoinbaseWeightNeed(), val.coinbase_weight));

    auto miner_vouts_capnp = share.getMinerVouts();
    std::span<const uint8_t> miner_vouts(
        reinterpret_cast<const uint8_t*>(miner_vouts_capnp.begin()), miner_vouts_capnp.size());
    auto val_key = compute_payout_script_key(miner_vouts);
    std::string val_key_hex = to_hex(val_key);

    {
        std::lock_guard<std::mutex> lock(m_val_mutex);
        ScriptValidationEntry cached_entry;
        if (m_val_cache.get(val_key_hex, cached_entry)) {
            // Never let the advisory consensus-shape cache drop a winning block.
            if (!val.meets_network &&
                (!cached_entry.valid || cached_entry.status == ScriptValidationStatus::INVALID)) {
                m_validator->recordRejectedShare();
                StratumValidator::logShareReject(
                    share.getShareId(), user_identity, "consensus-invalid", cached_entry.reason);
                return StratumServer::ShareResult{
                    stratum::capnp::ShareStatus::REJECTED, "consensus-invalid", false, std::nullopt};
            }
        } else if (m_in_flight_keys.find(val_key_hex) == m_in_flight_keys.end()) {
            constexpr size_t MAX_PENDING_VALIDATIONS = 64;
            std::lock_guard<std::mutex> lock_task(m_val_task_mutex);
            if (m_pending_validations.size() >= MAX_PENDING_VALIDATIONS) {
                m_val_cache.put(val_key_hex, {true, "queue-saturated", ScriptValidationStatus::PROVISIONALLY_VALID});
                SL_LOG_WARN("[CONSENSUS] Pre-validation queue saturated (" << m_pending_validations.size()
                            << " tasks); provisionally accepting share for worker="
                            << sanitize_log_field(user_identity));
            } else {
                m_in_flight_keys.insert(val_key_hex);
                m_pending_validations.push_back({val_key_hex, job.job_id, val.header, val.extended_cb});
                m_val_cv.notify_one();
            }
        }
    }

    m_validator->recordAcceptedShare();

    std::optional<std::array<uint8_t, 32>> new_target_opt;
    if (m_vardiff) {
        double old_diff = session->vardiff_state.current_difficulty;
        new_target_opt = m_vardiff->recordShare(
            session->vardiff_state, val.net_target, std::chrono::steady_clock::now(), val.target_diff, val.share_diff);
        if (new_target_opt.has_value()) {
            session->target = *new_target_opt;
            SL_LOG_INFO("[VARDIFF] conn=" << session->session_id
                        << " worker=" << (user_identity.empty() ? "unknown" : sanitize_log_field(user_identity))
                        << " retarget: diff " << format_difficulty(old_diff)
                        << " -> " << format_difficulty(session->vardiff_state.current_difficulty));
        }
    }

    double target_diff = m_vardiff ? session->vardiff_state.current_difficulty : val.target_diff;
    std::string stats_str;
    if (m_vardiff) {
        double rate_h_s = m_vardiff->getEstimatedHashrate(session->vardiff_state);
        double conf_margin = m_vardiff->getConfidenceMarginPct(session->vardiff_state);

        std::ostringstream ss;
        ss << " rate=" << format_hashrate(rate_h_s)
           << " (±" << std::fixed << std::setprecision(0) << conf_margin << "% conf)";
        stats_str = ss.str();
    }

    if (val.meets_network) {
        auto paf = kj::newPromiseAndFulfiller<StratumServer::ShareResult>();
        auto fulfillment = std::make_shared<PendingShareFulfillment>();
        fulfillment->executor = kj::getCurrentThreadExecutor().addRef();
        fulfillment->fulfiller = kj::mv(paf.fulfiller);
        fulfillment->base_result = StratumServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, new_target_opt, val.target_diff, val.share_diff};

        // Ensure the KJ fulfiller is cleared on this originating KJ thread if
        // the caller cancels/drops the promise (e.g. client disconnect or stop).
        auto cancel_fn = std::make_shared<std::function<void()>>([fulfillment]() {
            std::lock_guard<std::mutex> lock(fulfillment->mutex);
            fulfillment->resolved = true;
            fulfillment->fulfiller = nullptr;
            fulfillment->executor = nullptr;
        });

        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lock(m_sub_mutex);
            m_pending_submissions.push_back({
                job.job_id,
                job.height,
                share.getVersion(),
                share.getNtime(),
                share.getNonce(),
                val.extended_cb,
                fulfillment,
                0,
                {},
                {},
                now,
                now
            });
        }
        wakeTemplateThread();
        SL_LOG_INFO("[SHARE ACCEPTED] share=" << static_cast<unsigned int>(share.getShareId())
                    << " worker=" << sanitize_log_field(user_identity)
                    << " job=" << job.job_id
                    << " nonce=0x" << std::hex << share.getNonce() << std::dec
                    << " diff=" << format_difficulty(target_diff)
                    << " share_diff=" << format_difficulty(val.share_diff)
                    << stats_str
                    << " network_target=queued_for_relay");
        return paf.promise.attach(FulfillmentCancelGuard{std::move(cancel_fn)});
    }

    SL_LOG_DEBUG("[SHARE ACCEPTED] share=" << static_cast<unsigned int>(share.getShareId())
                 << " worker=" << sanitize_log_field(user_identity)
                 << " job=" << job.job_id
                 << " nonce=0x" << std::hex << share.getNonce() << std::dec
                 << " diff=" << format_difficulty(target_diff)
                 << " share_diff=" << format_difficulty(val.share_diff)
                 << stats_str);

    return StratumServer::ShareResult{
        stratum::capnp::ShareStatus::ACCEPTED, "", false, new_target_opt, val.target_diff, val.share_diff};
}

kj::Promise<void> StratumServerDaemon::start() {
    if (m_running.exchange(true)) {
        return kj::READY_NOW;
    }
    m_producers_stopped.store(false, std::memory_order_relaxed);

    if (m_config.enable_multicast) {
        if (!m_mcast.init(m_config.mcast_group, m_config.mcast_port, m_config.mcast_ttl)) {
            SL_LOG_WARN("[MCAST] Failed to initialize UDP multicast broadcaster on "
                        << m_config.mcast_group << ":" << m_config.mcast_port);
        } else {
            SL_LOG_INFO("[MCAST] UDP multicast broadcaster active on "
                        << m_config.mcast_group << ":" << m_config.mcast_port
                        << " (TTL=" << static_cast<int>(m_config.mcast_ttl) << ")");
        }
    }

    uint16_t primary_tcp_port = 0;
    for (const auto& ep : m_config.listen_endpoints) {
        if (ep.type == EndpointType::TCP) {
            primary_tcp_port = ep.port;
            break;
        }
    }

    auto make_configured_server = [&]() {
        auto srv = std::make_shared<StratumServer>(primary_tcp_port);
        init_stratum_server(*srv, {
            .server_identity = m_config.identity,
            .server_agent = m_config.server_agent,
            .magic = m_config.magic,
            .inactivity_timeout_seconds = m_config.inactivity_timeout_seconds,
            .vardiff = m_vardiff,
            .validator = m_validator,
            .slicer = m_slicer,
            .max_hashrate = m_config.max_hashrate,
            .enable_mining_ticker = false,
            .max_connections = m_config.max_connections,
        });
        srv->setAsyncShareCallback(
            [this](const stratum::capnp::SubmitShare::Reader& share,
                   std::shared_ptr<ClientSession> session) {
                return handleAsyncShare(share, std::move(session));
            });
        srv->setDisconnectCallback([this](uint32_t sid) { forgetSessionNeed(sid); });
        srv->setInitialTargetForZeroNominal(true);
        return srv;
    };

    if (m_use_host_io_context) {
        auto worker = std::make_unique<WorkerReactor>();
        worker->id = 0;
        worker->server = make_configured_server();
        worker->server->setTimer(&m_context.provider->getTimer());
        worker->executor = kj::getCurrentThreadExecutor().addRef();

        auto* srv_ptr = worker->server.get();
        m_workers.push_back(std::move(worker));

        kj::Vector<kj::Promise<void>> bind_promises;
        for (const auto& ep : m_config.listen_endpoints) {
            if (ep.type == EndpointType::TCP && ep.port == 0) {
                continue;
            }
            bind_promises.add(ep.listen(m_context).then([this, ep, srv_ptr](kj::Own<kj::ConnectionReceiver> rx) {
                auto* rx_ptr = rx.get();
                m_host_listeners.push_back(kj::mv(rx));
                const char* transport = (ep.type == EndpointType::IN_PROCESS)
                    ? "inproc"
                    : (ep.type == EndpointType::UNIX_SOCKET ? "unix" : "tcp");
                SL_LOG_INFO("[NET] Listening: peer=" << ep.to_string()
                            << " role=downstream proto=stratum-local transport=" << transport);
                m_tasks.add(runServerAcceptLoop(*rx_ptr, *srv_ptr, &m_tasks));
            }));
        }

        return kj::joinPromises(bind_promises.releaseAsArray()).then([this]() {
            SL_LOG_INFO("[NET] Listeners bound: count=" << m_host_listeners.size()
                        << " workers=1 reuseport=false");
            m_val_thread = std::thread([this]() { runValidationThread(); });
            m_template_thread = std::thread([this]() { runTemplateThread(); });
            m_tasks.add(tickerAndBroadcastLoop());
        });
    }

    uint32_t num_workers = m_config.workers;
    if (num_workers == 0) {
        num_workers = std::max(1u, std::thread::hardware_concurrency());
    }

    std::vector<std::promise<bool>> startup_promises(num_workers);
    std::vector<std::future<bool>> startup_futures;
    startup_futures.reserve(num_workers);
    for (auto& p : startup_promises) {
        startup_futures.push_back(p.get_future());
    }

    m_workers.reserve(num_workers);
    for (uint32_t i = 0; i < num_workers; ++i) {
        auto worker = std::make_unique<WorkerReactor>();
        worker->id = i;
        worker->server = make_configured_server();
        // The fd limit is per process: split the cap across the workers.
        worker->server->setMaxConnections(
            std::max<size_t>(1, worker->server->getMaxConnections() / num_workers));

        worker->thread = std::thread([this, &startup_promises, w_ptr = worker.get(), idx = i, num_workers]() {
            try {
                auto ioCtx = kj::setupAsyncIo();
                auto& w_waitScope = ioCtx.waitScope;
                auto& w_timer = ioCtx.provider->getTimer();
                w_ptr->server->setTimer(&w_timer);
                w_ptr->executor = kj::getCurrentThreadExecutor().addRef();

                LoggingTaskErrorHandler errorHandler;
                kj::TaskSet tasks(errorHandler);

                std::vector<kj::Own<kj::ConnectionReceiver>> listeners;
                std::vector<kj::Promise<void>> accept_promises;
                for (const auto& ep : m_config.listen_endpoints) {
                    if (ep.type == EndpointType::UNIX_SOCKET) {
                        if (idx != 0) continue;
                        try {
                            listeners.push_back(ep.listen(ioCtx).wait(w_waitScope));
                            SL_LOG_INFO("[NET] worker=" << idx << " Listening: peer=" << ep.to_string()
                                        << " role=downstream proto=stratum-local transport=unix");
                        } catch (const std::exception& e) {
                            SL_LOG_WARN("[NET] Failed to bind UNIX domain socket " << ep.to_string() << ": "
                                        << sanitize_log_field(e.what(), 512));
                            continue;
                        } catch (const kj::Exception& e) {
                            SL_LOG_WARN("[NET] Failed to bind UNIX domain socket " << ep.to_string() << ": "
                                        << sanitize_log_field(e.getDescription().cStr(), 512));
                            continue;
                        }
                    } else if (ep.port > 0) {
                        listeners.push_back(ep.listen(ioCtx, /*reuse_port=*/num_workers > 1).wait(w_waitScope));
                        SL_LOG_INFO("[NET] worker=" << idx << " Listening: peer=" << ep.to_string()
                                    << " role=downstream proto=stratum-local transport=tcp");
                    } else {
                        continue;
                    }

                    auto& bound = *listeners.back();
                    accept_promises.push_back(
                        runServerAcceptLoop(bound, *w_ptr->server, &tasks)
                            .eagerlyEvaluate([idx](kj::Exception&& e) {
                                SL_LOG_ERROR("[NET] worker=" << idx << " accept error: "
                                             << sanitize_log_field(e.getDescription().cStr(), 512));
                            }));
                }

                startup_promises[idx].set_value(true);

                while (m_running.load(std::memory_order_relaxed)) {
                    w_ptr->server->processPendingBroadcasts();
                    w_timer.afterDelay(10 * kj::MILLISECONDS).wait(w_waitScope);
                }

                accept_promises.clear();
                tasks.clear();
                listeners.clear();
                w_ptr->executor = nullptr;
                w_waitScope.poll();
            } catch (const std::exception& e) {
                SL_LOG_ERROR("[FATAL] worker=" << idx << ": " << e.what());
                try { startup_promises[idx].set_value(false); } catch (...) {}
            } catch (const kj::Exception& e) {
                SL_LOG_ERROR("[FATAL] worker=" << idx << " KJ: "
                             << sanitize_log_field(e.getDescription().cStr(), 1024));
                try { startup_promises[idx].set_value(false); } catch (...) {}
            }
        });

        m_workers.push_back(std::move(worker));
    }

    bool all_ok = true;
    for (auto& fut : startup_futures) {
        if (!fut.get()) {
            all_ok = false;
        }
    }
    if (!all_ok) {
        stop();
        return KJ_EXCEPTION(FAILED, "One or more server worker reactor threads failed to start");
    }

    SL_LOG_INFO("[NET] Listeners bound: count=" << m_config.listen_endpoints.size()
                << " workers=" << num_workers
                << " reuseport=" << (num_workers == 1 ? "false" : "true"));

    m_val_thread = std::thread([this]() { runValidationThread(); });
    m_template_thread = std::thread([this]() { runTemplateThread(); });
    m_tasks.add(tickerAndBroadcastLoop());
    return kj::READY_NOW;
}

kj::Promise<void> StratumServerDaemon::tickerAndBroadcastLoop() {
    if (!m_running.load(std::memory_order_relaxed)) {
        return kj::READY_NOW;
    }
    return m_context.provider->getTimer()
        .afterDelay(250 * kj::MILLISECONDS)
        .then([this]() -> kj::Promise<void> {
            if (!m_running.load(std::memory_order_relaxed)) {
                return kj::READY_NOW;
            }
            size_t total_miners = 0;
            size_t total_observers = 0;
            double total_hashrate = 0.0;
            double total_diff = 0.0;
            for (const auto& worker : m_workers) {
                if (m_use_host_io_context) {
                    worker->server->processPendingBroadcasts();
                }
                auto w_stats = worker->server->getMiningStats();
                total_miners += w_stats.active_miners;
                total_observers += w_stats.active_observers;
                total_hashrate += w_stats.estimated_hashrate_h_s;
                total_diff += w_stats.total_difficulty_accepted;
            }

            m_mining_ticker.maybeTick(
                total_miners,
                total_observers,
                total_hashrate,
                m_validator->totalSharesAccepted(),
                m_validator->totalSharesRejected(),
                m_last_tip_height.load(std::memory_order_relaxed),
                total_diff);

            if (m_stats_writer.enabled()) {
                UpstreamTelemetrySnapshot snap;
                snap.active_miners = total_miners;
                snap.active_observers = total_observers;
                snap.active_workers = total_miners + total_observers;
                snap.estimated_hashrate_h_s = total_hashrate;
                snap.total_shares_accepted = m_validator->totalSharesAccepted();
                snap.total_shares_rejected = m_validator->totalSharesRejected();
                snap.tip_height = m_last_tip_height.load(std::memory_order_relaxed);
                m_stats_writer.maybeWrite(snap);
            }

            return tickerAndBroadcastLoop();
        });
}

void StratumServerDaemon::stop() {
    if (!m_running.exchange(false)) {
        return;
    }

    m_val_cv.notify_all();
    if (m_val_thread.joinable()) {
        m_val_thread.join();
    }

    // Stop worker reactor threads before draining the template thread's
    // solution queue so no new winning share can be enqueued after the drain.
    for (auto& worker : m_workers) {
        if (!m_use_host_io_context) {
            KJ_IF_MAYBE(exec, worker->executor) {
                if ((*exec)->isLive()) {
                    try {
                        (*exec)->executeAsync([]() {}).detach([](kj::Exception&&) {});
                    } catch (...) {}
                }
            }
        }
    }
    for (auto& worker : m_workers) {
        if (worker->thread.joinable()) {
            worker->thread.join();
        }
        worker->executor = nullptr;
    }

    m_producers_stopped.store(true, std::memory_order_release);
    wakeTemplateThread();
    if (m_template_thread.joinable()) {
        m_template_thread.join();
    }

    m_tasks.clear();
    if (m_use_host_io_context) {
        m_host_listeners.clear();
    }
    m_workers.clear();
}

void StratumServerDaemon::runValidationThread() {
    MiningClient validationClient(m_config.socket_path);
    validationClient.setBlockReservedWeight(MIN_BLOCK_RESERVED_WEIGHT);

    while (m_running.load(std::memory_order_relaxed) && !validationClient.isConnected()) {
        if (validationClient.connect()) {
            SL_LOG_INFO("[IPC] Consensus validation client connected to Bitcoin Core!");
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    while (m_running.load(std::memory_order_relaxed)) {
        std::vector<ValidationTask> tasks;
        {
            std::unique_lock<std::mutex> lock(m_val_task_mutex);
            m_val_cv.wait_for(lock, std::chrono::milliseconds(100), [this]() {
                return !m_pending_validations.empty() || !m_running.load(std::memory_order_relaxed);
            });
            if (!m_running.load(std::memory_order_relaxed)) break;
            if (m_pending_validations.empty()) continue;
            tasks = std::move(m_pending_validations);
            m_pending_validations.clear();
        }

        if (!validationClient.isConnected()) {
            if (!validationClient.connect()) {
                std::lock_guard<std::mutex> lock(m_val_mutex);
                for (auto& task : tasks) {
                    m_in_flight_keys.erase(task.val_key_hex);
                    m_val_cache.put(task.val_key_hex, {true, "validation-client-disconnected", ScriptValidationStatus::PROVISIONALLY_VALID});
                    SL_LOG_WARN("[CONSENSUS] Node checkBlock returned inconclusive (validation-client-disconnected); accepted share provisionally on local structural checks.");
                }
                continue;
            }
        }

        for (auto& task : tasks) {
            std::vector<uint8_t> candidate_raw_block;
            bool job_active = false;
            if (auto job_opt = m_validator->getJob(task.job_id);
                job_opt && job_opt->root_context.has_value()) {
                job_active = true;
                candidate_raw_block = assemble_raw_block(
                    task.header,
                    job_opt->root_context->total_tx_count,
                    task.extended_cb,
                    job_opt->root_context->raw_template_block,
                    job_opt->root_context->vtx1_offset);
            }

            if (!job_active) {
                std::lock_guard<std::mutex> lock(m_val_mutex);
                m_in_flight_keys.erase(task.val_key_hex);
                m_val_cache.put(task.val_key_hex, {true, "job-expired", ScriptValidationStatus::PROVISIONALLY_VALID});
                continue;
            }

            auto res = validationClient.checkBlock(candidate_raw_block, /*check_pow=*/false);
            {
                std::lock_guard<std::mutex> lock(m_val_mutex);
                m_in_flight_keys.erase(task.val_key_hex);
                if (res.valid) {
                    m_val_cache.put(task.val_key_hex, {true, res.reason, ScriptValidationStatus::VALID});
                } else if (is_inconclusive_error(res.reason)) {
                    m_val_cache.put(task.val_key_hex, {true, res.reason, ScriptValidationStatus::PROVISIONALLY_VALID});
                    SL_LOG_WARN("[CONSENSUS] Node checkBlock returned inconclusive ("
                                << res.reason << "); accepted share provisionally on local structural checks.");
                } else {
                    m_val_cache.put(task.val_key_hex, {false, res.reason, ScriptValidationStatus::INVALID});
                    SL_LOG_WARN("[PRE-VALIDATION REJECT] " << res.reason << " (" << res.debug << ")");
                }
            }
        }
    }
    validationClient.disconnect();
}

void StratumServerDaemon::runTemplateThread() {
    MiningClient templateClient(m_config.socket_path);
    {
        std::lock_guard<std::mutex> lock(m_template_handle->mutex);
        m_template_handle->client = &templateClient;
    }

    auto reserve_snapshot = [this]() -> uint32_t {
        std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
        return m_weight_reserve.reserve;
    };
    auto raise_is_pending = [this]() -> bool {
        std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
        return m_weight_reserve.raise_pending;
    };
    auto clear_raise_pending = [this]() {
        std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
        m_weight_reserve.raise_pending = false;
    };
    auto adopt_needed_reserve = [this]() -> uint32_t {
        std::lock_guard<std::mutex> lock(m_weight_reserve.mutex);
        const uint32_t needed = reserveForNeedLocked(maxSessionNeedLocked());
        if (needed < m_weight_reserve.reserve) {
            SL_LOG_INFO("[JOB] Coinbase weight reserve " << m_weight_reserve.reserve
                        << " -> " << needed << " WU (downstream coinbase need)");
            m_weight_reserve.reserve = needed;
        }
        return m_weight_reserve.reserve;
    };

    templateClient.setBlockReservedWeight(reserve_snapshot());
    uint32_t last_height = 0;
    std::array<uint8_t, 32> last_prev_hash{};
    auto last_watchdog = std::chrono::steady_clock::now();

    auto broadcast_job = [this](const std::vector<uint8_t>& job_bytes) {
        if (job_bytes.size() > MAX_FRAME_SIZE) {
            SL_LOG_ERROR("[JOB] Refusing to broadcast MiningJob: payload exceeds 1 MiB ceiling ("
                         << job_bytes.size() << " bytes)");
            return;
        }
        auto shared_job = makeJobBuffer(job_bytes);
        for (auto& worker : m_workers) {
            worker->server->queueBroadcast(shared_job);
            KJ_IF_MAYBE(exec, worker->executor) {
                if ((*exec)->isLive()) {
                    try {
                        (*exec)->executeAsync([s = worker->server.get()]() {
                            s->processPendingBroadcasts();
                        }).detach([](kj::Exception&&) {});
                    } catch (...) {}
                }
            }
        }
        if (m_mcast.isEnabled()) {
            m_mcast.broadcastJob(job_bytes);
        }
    };

    auto drop_downstreams_for_outage = [this]() {
        m_validator->clearJobs();
        for (auto& worker : m_workers) {
            worker->server->clearCurrentJob();
            KJ_IF_MAYBE(exec, worker->executor) {
                if ((*exec)->isLive()) {
                    try {
                        (*exec)->executeAsync([s = worker->server.get()]() {
                            s->disconnectAllSessions(/*disable_ticker=*/false);
                        }).detach([](kj::Exception&&) {});
                    } catch (...) {}
                }
            }
        }
    };

    std::deque<SubmissionTask> active_solution_queue;
    std::optional<MiningJobData> last_template_job;
    uint32_t quiet_watchdog_ticks = 0;
    constexpr uint32_t kMaxQuietWatchdogTicksBeforeRebuild = 2;
    bool had_ipc_session = false;
    bool outage_notified = false;
    std::chrono::steady_clock::time_point ipc_disconnected_since{};
    constexpr auto kIpcOutageGrace = std::chrono::seconds(3);

    auto handle_new_template = [&](MiningJobData& job, const std::string& update_reason, bool policy_already_applied = false) {
        if (!policy_already_applied) {
            apply_server_policy(m_config, job);
        }
        bool is_new_tip = (job.height != last_height || job.prev_hash != last_prev_hash);
        last_height = job.height;
        m_last_tip_height.store(job.height, std::memory_order_relaxed);
        last_prev_hash = job.prev_hash;
        last_watchdog = std::chrono::steady_clock::now();
        last_template_job = job;

        auto keep_ids = m_validator->upsertAndPruneJobs(
            job, std::chrono::seconds(m_config.template_expiry_seconds()));
        for (const auto& s : active_solution_queue) {
            keep_ids.insert(s.job_id);
        }
        templateClient.retainTemplates(keep_ids);
        auto job_bytes = serialize_mining_job(job);

        if (is_new_tip && update_reason != "initial") {
            SL_LOG_INFO("[IPC] Template update received: height=" << job.height
                        << " job_id=" << job.job_id
                        << " reward=" << job.unallocated_sats << " sats (NEW BLOCK TIP)");
        } else if (update_reason == "initial") {
            SL_LOG_INFO("[IPC] Initial block template: height=" << job.height
                        << " reward=" << job.unallocated_sats << " sats ("
                        << job_bytes.size() << " bytes)");
        } else if (update_reason.empty() || update_reason == "fee-increase") {
            SL_LOG_INFO("[IPC] Template update received: height=" << job.height
                        << " job_id=" << job.job_id
                        << " reward=" << job.unallocated_sats << " sats (FEE INCREASE >= 50k sats)");
        } else {
            SL_LOG_DEBUG("[IPC] " << update_reason << ": height=" << job.height
                         << " job_id=" << job.job_id
                         << " reward=" << job.unallocated_sats << " sats");
        }

        auto tip_target = target_from_nbits(job.nbits);
        for (auto& worker : m_workers) {
            worker->server->setNetworkTarget(tip_target);
        }
        broadcast_job(job_bytes);
    };

    auto drain_pending_submissions = [&]() {
        std::lock_guard<std::mutex> lock(m_sub_mutex);
        if (!m_pending_submissions.empty()) {
            for (auto& s : m_pending_submissions) {
                active_solution_queue.push_back(std::move(s));
            }
            m_pending_submissions.clear();
        }
    };

    auto resolve_submission = [](SubmissionTask& task, bool block_accepted) {
        auto state = std::move(task.fulfillment);
        if (!state) {
            return;
        }
        kj::Maybe<kj::Own<const kj::Executor>> exec_copy;
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (state->resolved) {
                return;
            }
            KJ_IF_MAYBE(e, state->executor) {
                exec_copy = (*e)->addRef();
            }
        }
        KJ_IF_MAYBE(exec, exec_copy) {
            try {
                (*exec)->executeAsync([state, block_accepted]() {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (state->resolved) {
                        return;
                    }
                    state->resolved = true;
                    KJ_IF_MAYBE(f, state->fulfiller) {
                        if ((*f)->isWaiting()) {
                            auto res = std::move(state->base_result);
                            res.block_found = block_accepted;
                            (*f)->fulfill(std::move(res));
                        }
                    }
                    state->fulfiller = nullptr;
                    state->executor = nullptr;
                }).detach([](kj::Exception&&) {});
            } catch (...) {}
        }
    };

    auto process_solution_queue = [&](
        std::chrono::steady_clock::time_point now_sol,
        std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt) {
        for (auto it = active_solution_queue.begin(); it != active_solution_queue.end();) {
            if (last_height > 0 && it->height > 0 && last_height >= it->height + 2) {
                SL_LOG_WARN("[SOLUTION QUEUE] Expiring stale solution at height "
                            << it->height << " (current tip=" << last_height << ")");
                resolve_submission(*it, false);
                it = active_solution_queue.erase(it);
                continue;
            }
            if (now_sol - it->first_attempt >= std::chrono::seconds(15)) {
                SL_LOG_WARN("[SOLUTION QUEUE] Solution submission timed out after 15s ("
                            << it->attempts << " attempts) at height " << it->height
                            << " last_reason=" << it->last_reason
                            << " last_debug=" << it->last_debug);
                resolve_submission(*it, false);
                it = active_solution_queue.erase(it);
                continue;
            }
            if (now_sol < it->next_attempt) {
                ++it;
                continue;
            }
            if (deadline.has_value() && std::chrono::steady_clock::now() >= *deadline) {
                break;
            }

            it->attempts++;
            SubmitSolutionResult result;
            try {
                result = templateClient.submitSolution(
                    it->job_id, it->version, it->timestamp, it->nonce, it->coinbase);
            } catch (const std::exception& e) {
                result.status = SubmitStatus::IPC_ERROR;
                result.reason = std::string("exception: ") + e.what();
            }
            it->last_reason = result.reason;
            it->last_debug = result.debug;

            switch (result.status) {
            case SubmitStatus::ACCEPTED:
                SL_LOG_INFO("[WINNING BLOCK] Solution accepted by Bitcoin Core and relayed to P2P network!");
                resolve_submission(*it, true);
                it = active_solution_queue.erase(it);
                break;
            case SubmitStatus::DUPLICATE: {
                // If an earlier attempt timed out or returned INCONCLUSIVE after
                // Bitcoin Core accepted the block, this retry sees DUPLICATE.
                const bool accepted_on_prior_attempt = (it->attempts > 1);
                SL_LOG_INFO("[WINNING BLOCK] Solution already accepted by Bitcoin Core (duplicate, attempt="
                            << it->attempts << "); no retry needed.");
                resolve_submission(*it, accepted_on_prior_attempt);
                it = active_solution_queue.erase(it);
                break;
            }
            case SubmitStatus::REJECTED:
                SL_LOG_ERROR("[SOLUTION QUEUE] Bitcoin Core rejected the solution at height "
                             << it->height << " (reason=" << result.reason
                             << ", debug=" << result.debug << "); not retrying.");
                resolve_submission(*it, false);
                it = active_solution_queue.erase(it);
                break;
            case SubmitStatus::INCONCLUSIVE:
            case SubmitStatus::IPC_ERROR:
                SL_LOG_WARN("[SOLUTION QUEUE] Upstream submitSolution inconclusive/pending (reason="
                            << result.reason << ", debug=" << result.debug
                            << "). Retrying (attempt " << it->attempts << ")...");
                it->next_attempt = now_sol + std::chrono::milliseconds(150 * it->attempts);
                ++it;
                break;
            }
        }
    };

    while (m_running.load(std::memory_order_relaxed)) {
        drain_pending_submissions();

        if (!templateClient.isConnected()) {
            {
                std::lock_guard<std::mutex> lock(m_template_handle->mutex);
                m_template_handle->executor = nullptr;
            }
            if (had_ipc_session && !outage_notified) {
                auto now_disc = std::chrono::steady_clock::now();
                if (ipc_disconnected_since == std::chrono::steady_clock::time_point{}) {
                    ipc_disconnected_since = now_disc;
                } else if (now_disc - ipc_disconnected_since >= kIpcOutageGrace) {
                    SL_LOG_WARN("[IPC] Bitcoin Core disconnected for >= "
                                << kIpcOutageGrace.count()
                                << "s; clearing active jobs and disconnecting downstream sessions");
                    drop_downstreams_for_outage();
                    last_template_job.reset();
                    quiet_watchdog_ticks = 0;
                    outage_notified = true;
                }
            }
            if (templateClient.connect()) {
                SL_LOG_INFO("[IPC] Connected to Bitcoin Core!");
                {
                    std::lock_guard<std::mutex> lock(m_template_handle->mutex);
                    m_template_handle->executor = kj::getCurrentThreadExecutor().addRef();
                }
                templateClient.setBlockReservedWeight(reserve_snapshot());
                auto job_opt = templateClient.createNewBlock();
                if (job_opt) {
                    apply_server_policy(m_config, *job_opt);

                    if (job_opt->root_context.has_value()) {
                        const auto& rctx = *job_opt->root_context;
                        std::vector<uint8_t> dummy_miner_vouts;
                        uint16_t dummy_miner_vout_count = 0;
                        if (job_opt->unallocated_sats > 0) {
                            dummy_miner_vout_count = 1;
                            uint64_t miner_sats = job_opt->unallocated_sats;
                            for (int b = 0; b < 8; ++b) {
                                dummy_miner_vouts.push_back(static_cast<uint8_t>((miner_sats >> (8 * b)) & 0xff));
                            }
                            dummy_miner_vouts.push_back(22);
                            dummy_miner_vouts.push_back(0x00);
                            dummy_miner_vouts.push_back(0x14);
                            dummy_miner_vouts.insert(dummy_miner_vouts.end(), 20, 0x11);
                        }

                        auto ext_cb = assemble_extended_coinbase(
                            job_opt->coinbase_version,
                            job_opt->script_sig_head,
                            job_opt->script_sig_tail,
                            {},
                            job_opt->template_graffiti,
                            {},
                            dummy_miner_vouts,
                            dummy_miner_vout_count,
                            job_opt->template_vouts,
                            job_opt->template_vout_count,
                            rctx.witness_reserved,
                            job_opt->coinbase_sequence,
                            job_opt->coinbase_lock_time);
                        auto leg_cb = assemble_legacy_coinbase(
                            job_opt->coinbase_version,
                            job_opt->script_sig_head,
                            job_opt->script_sig_tail,
                            {},
                            job_opt->template_graffiti,
                            {},
                            dummy_miner_vouts,
                            dummy_miner_vout_count,
                            job_opt->template_vouts,
                            job_opt->template_vout_count,
                            job_opt->coinbase_sequence,
                            job_opt->coinbase_lock_time);
                        auto cb_txid = sha256d(leg_cb);
                        auto merkle_root = fold_merkle_root(cb_txid, job_opt->merkle_path);
                        auto header = assemble_block_header(
                            job_opt->version,
                            job_opt->prev_hash,
                            merkle_root,
                            job_opt->ntime,
                            job_opt->nbits,
                            0);
                        auto test_block = assemble_raw_block(
                            header,
                            rctx.total_tx_count,
                            ext_cb,
                            rctx.raw_template_block,
                            rctx.vtx1_offset);

                        auto res = templateClient.checkBlock(test_block, /*check_pow=*/false);
                        if (!res.valid) {
                            if (is_inconclusive_error(res.reason)) {
                                SL_LOG_WARN("[CONSENSUS] Startup template checkBlock returned inconclusive ("
                                            << res.reason << "); proceeding with local structural checks.");
                            } else {
                                SL_LOG_ERROR("[FATAL] Startup template REJECTED by Bitcoin Core consensus: "
                                             << res.reason << " (" << res.debug << ")");
                                DaemonSignalWatcher::request_stop();
                                break;
                            }
                        } else {
                            SL_LOG_INFO("[IPC] Verified initial template ACCEPTED by Bitcoin Core consensus!");
                        }
                    }

                    had_ipc_session = true;
                    outage_notified = false;
                    ipc_disconnected_since = {};
                    quiet_watchdog_ticks = 0;
                    handle_new_template(*job_opt, "initial", /*policy_already_applied=*/true);
                    clear_raise_pending();
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                    continue;
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                continue;
            }
        }

        process_solution_queue(std::chrono::steady_clock::now());

        const uint32_t reserve_used = reserve_snapshot();
        if (reserve_used != templateClient.getTemplateReserve()) {
            const bool raised = raise_is_pending();
            templateClient.setBlockReservedWeight(reserve_used);
            auto fresh_job = templateClient.createNewBlock();
            if (fresh_job) {
                quiet_watchdog_ticks = 0;
                handle_new_template(*fresh_job,
                                    raised ? "Coinbase weight raise" : "Coinbase weight change");
                clear_raise_pending();
            }
        } else {
            // Cap periodic same-tip refresh cadence at 25s (Spec §2.2 keepalive)
            // even when --template-interval is configured higher.
            constexpr double kMaxKeepaliveIntervalS = 25.0;
            const double refresh_interval_s =
                std::min(m_config.template_interval_s, kMaxKeepaliveIntervalS);
            double wait_timeout = active_solution_queue.empty() ? refresh_interval_s : 0.05;
            auto next_job = templateClient.waitNext(wait_timeout, m_config.fee_threshold);
            if (next_job) {
                last_watchdog = std::chrono::steady_clock::now();
                quiet_watchdog_ticks = 0;
                handle_new_template(*next_job, "fee-increase");
                clear_raise_pending();
            } else if (templateClient.isConnected()) {
                auto now = std::chrono::steady_clock::now();
                if (now - last_watchdog >= std::chrono::duration<double>(refresh_interval_s)) {
                    last_watchdog = now;
                    const uint32_t needed_reserve = adopt_needed_reserve();
                    // On testnet3/4/5, skip the lightweight ntime-bump clone while
                    // nBits is harder than pow_limit (0x1d00ffff): Bitcoin Core's
                    // Mining IPC does not expose prev_block_time, so bumping ntime
                    // locally could cross the 20-minute min-diff boundary with stale
                    // hard nBits. Always rebuild via createNewBlock() instead.
                    constexpr uint32_t kTestnet3Magic = 0x0709110B;
                    constexpr uint32_t kTestnet4Magic = 0x283F161C;
                    constexpr uint32_t kTestnet5Magic = 0x45564946;
                    constexpr uint32_t kTestnetPowLimitBits = 0x1d00ffff;
                    const bool is_min_diff_testnet =
                        (m_config.magic == kTestnet3Magic ||
                         m_config.magic == kTestnet4Magic ||
                         m_config.magic == kTestnet5Magic);
                    const bool testnet_may_drop_nbits =
                        is_min_diff_testnet &&
                        last_template_job.has_value() &&
                        last_template_job->nbits != kTestnetPowLimitBits;

                    bool need_full_rebuild =
                        (needed_reserve != templateClient.getTemplateReserve()) ||
                        !last_template_job.has_value() ||
                        testnet_may_drop_nbits ||
                        (quiet_watchdog_ticks >= kMaxQuietWatchdogTicksBeforeRebuild);

                    if (!need_full_rebuild) {
                        auto tip_opt = templateClient.getTip();
                        if (!tip_opt) {
                            // IPC disconnect or node has no tip yet; let outer loop handle outage/reconnect.
                            continue;
                        }
                        if (tip_opt->hash != last_prev_hash) {
                            need_full_rebuild = true;
                        } else {
                            uint32_t new_jid = templateClient.cloneLatestTemplateJobId();
                            if (new_jid != 0) {
                                MiningJobData refreshed = *last_template_job;
                                refreshed.job_id = new_jid;
                                refreshed.created_at = now;
                                uint32_t now_unix = static_cast<uint32_t>(std::time(nullptr));
                                if (now_unix > refreshed.ntime) {
                                    refreshed.ntime = now_unix;
                                }
                                ++quiet_watchdog_ticks;
                                handle_new_template(refreshed,
                                                    "Periodic lightweight watchdog refresh broadcasted",
                                                    /*policy_already_applied=*/true);
                                continue;
                            }
                            need_full_rebuild = true;
                        }
                    }

                    if (need_full_rebuild) {
                        quiet_watchdog_ticks = 0;
                        templateClient.setBlockReservedWeight(needed_reserve);
                        auto fresh_job = templateClient.createNewBlock();
                        if (fresh_job) {
                            handle_new_template(*fresh_job, "Periodic watchdog refresh broadcasted");
                            clear_raise_pending();
                        }
                    }
                }
            }
        }
    }

    // Drain any already-queued winning block solutions before disconnecting from
    // Bitcoin Core so a graceful shutdown never drops a solved block. Wait until
    // all worker submission producers have stopped before exiting the drain so a
    // share accepted concurrently with stop() cannot be missed.
    constexpr auto kShutdownDrainTimeout = std::chrono::seconds(5);
    std::optional<std::chrono::steady_clock::time_point> drain_deadline;
    bool logged_drain = false;
    while (templateClient.isConnected()) {
        // Load `m_producers_stopped` BEFORE draining so any share enqueued
        // prior to worker exit + release-store is guaranteed to be seen.
        const bool producers_done = m_producers_stopped.load(std::memory_order_acquire);
        drain_pending_submissions();
        if (active_solution_queue.empty() && producers_done) {
            break;
        }
        auto now = std::chrono::steady_clock::now();
        if (producers_done && !drain_deadline.has_value()) {
            drain_deadline = now + kShutdownDrainTimeout;
        }
        if (!active_solution_queue.empty() && !logged_drain) {
            logged_drain = true;
            SL_LOG_INFO("[SHUTDOWN] Draining " << active_solution_queue.size()
                        << " pending winning block solution(s)...");
        }
        if (drain_deadline.has_value() && now >= *drain_deadline) {
            if (!active_solution_queue.empty()) {
                SL_LOG_WARN("[SHUTDOWN] Timed out draining " << active_solution_queue.size()
                            << " pending winning block solution(s)");
            }
            break;
        }
        if (!active_solution_queue.empty()) {
            process_solution_queue(now, drain_deadline);
            const bool done_after = m_producers_stopped.load(std::memory_order_acquire);
            drain_pending_submissions();
            if (active_solution_queue.empty() && done_after) {
                break;
            }
        }
        if (!templateClient.isConnected()) {
            break;
        }
        const auto poll_step = active_solution_queue.empty()
            ? std::chrono::milliseconds(10)
            : std::chrono::milliseconds(50);
        auto wake_at = std::chrono::steady_clock::now() + poll_step;
        if (drain_deadline.has_value() && wake_at > *drain_deadline) {
            wake_at = *drain_deadline;
        }
        std::this_thread::sleep_until(wake_at);
    }
    for (auto& s : active_solution_queue) {
        resolve_submission(s, false);
    }
    active_solution_queue.clear();

    {
        std::lock_guard<std::mutex> lock(m_template_handle->mutex);
        m_template_handle->executor = nullptr;
        m_template_handle->client = nullptr;
    }
    templateClient.interruptWait();
    templateClient.disconnect();
}

} // namespace stratum_local
