#include "stratum-local/router/stratum_router.h"
#include "stratum-local/common.h"

#include <algorithm>
#include <limits>
#include <unordered_set>

namespace stratum_local {

namespace {
constexpr size_t kMaxVirtualJobsPerUpstream = 64;
constexpr size_t kNoUpstream = std::numeric_limits<size_t>::max();
} // namespace

StratumRouter::StratumRouter(kj::AsyncIoContext& context, RouterConfig config)
    : m_context(context),
      m_config(std::move(config)),
      m_virtual_jobs(kMaxVirtualJobsPerUpstream),
      m_tasks(m_task_error_handler) {

    for (size_t i = 0; i < m_config.upstreams.size(); ++i) {
        auto upstream = std::make_unique<UpstreamState>();
        upstream->index = i;
        upstream->config = m_config.upstreams[i];
        upstream->connection = std::make_unique<UpstreamConnection>(
            m_context,
            upstream->config.endpoint,
            UpstreamConnection::Callbacks{
                .display_name = [this, i]() { return m_upstreams[i]->name(); },
                .on_connect = [this, i](kj::AsyncIoStream& stream) { return onUpstreamConnect(i, stream); },
                .read_loop = [this, i](kj::AsyncIoStream& stream) { return upstreamReadLoop(i, stream); },
                .on_disconnect = [this, i](bool was_connected) { onUpstreamDisconnect(i, was_connected); },
            },
            2 * kj::SECONDS,
            m_config.upstream_timeout_seconds * kj::SECONDS);
        m_upstreams.push_back(std::move(upstream));
    }
    m_work_delivered.assign(m_upstreams.size(), 0.0);

    if (!m_config.graffiti.empty()) {
        SL_LOG_STARTUP("  graffiti: \"" << m_config.graffiti << "\" (active on open block templates)");
    }

    const uint16_t primary_port = m_config.listen_endpoints.empty()
        ? 3332
        : m_config.listen_endpoints.front().port;
    m_downstream_server = create_intermediary_downstream_server(
        primary_port,
        ServerInitOptions{
            .server_identity = m_config.identity,
            .server_agent = m_config.server_agent,
            .magic = m_config.magic,
            .inactivity_timeout_seconds = m_config.inactivity_timeout_seconds,
            .vardiff = std::make_shared<VardiffEngine>(m_config.vardiff),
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
}

StratumRouter::~StratumRouter() {
    stop();
}

void StratumRouter::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    m_tasks.clear();
    if (m_downstream_server) {
        m_downstream_server->disablePeriodicMiningTicker();
    }
    m_share_tracker.clear();
    for (auto& upstream : m_upstreams) {
        if (upstream->connection) {
            upstream->connection->stop();
        }
    }
    m_downstream_receivers.clear();
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        m_session_routes.clear();
    }
    m_virtual_jobs.clear();
}

bool StratumRouter::isUpstreamConnected(size_t idx) const {
    if (idx < m_upstreams.size()) {
        return m_upstreams[idx]->isConnected();
    }
    return false;
}

size_t StratumRouter::activeWorkersOnUpstream(size_t idx) const {
    std::lock_guard<std::mutex> lock(m_routes_mutex);
    if (idx < m_upstreams.size()) {
        return m_upstreams[idx]->worker_count;
    }
    return 0;
}

uint64_t StratumRouter::allocatedHashrateOnUpstream(size_t idx) const {
    std::lock_guard<std::mutex> lock(m_routes_mutex);
    if (idx < m_upstreams.size()) {
        return m_upstreams[idx]->allocated_hashrate;
    }
    return 0;
}

kj::Promise<void> StratumRouter::start() {
    for (auto& upstream : m_upstreams) {
        if (upstream->connection) {
            upstream->connection->start();
        }
    }

    return listen_intermediary_downstreams(
        m_context,
        m_config.listen_endpoints,
        m_downstream_receivers,
        *m_downstream_server,
        &m_tasks,
        m_config.reuse_port);
}

kj::Promise<void> StratumRouter::onUpstreamConnect(size_t idx, kj::AsyncIoStream& stream) {
    auto& upstream = *m_upstreams[idx];
    upstream.resetBeforeConnect();

    UpstreamRegistrationConfig reg_cfg;
    reg_cfg.user_identity = !m_config.identity.empty() ? m_config.identity : "sl-router";
    reg_cfg.user_agent = m_config.user_agent;
    reg_cfg.expected_magic = m_config.magic;

    return performUpstreamRegistration(
               stream, upstream.config.endpoint.to_string(), reg_cfg)
        .then([this, idx](UpstreamSessionInfo info) {
            auto& upstream = *m_upstreams[idx];
            upstream.applyRegistration(std::move(info));
            upstream.has_job = false;
            upstream.job_fresh = false;
            upstream.downstream_job.reset();
        });
}

kj::Promise<void> StratumRouter::upstreamReadLoop(size_t idx, kj::AsyncIoStream& stream) {
    if (idx >= m_upstreams.size()) {
        return kj::READY_NOW;
    }
    auto& upstream = *m_upstreams[idx];
    return upstream.runMessageLoop(
        stream, upstream.name(), m_running,
        [this, idx](const stratum::capnp::StratumMessage::Reader& msg) {
            handleUpstreamMessage(idx, msg);
        });
}

void StratumRouter::handleUpstreamMessage(size_t idx, const stratum::capnp::StratumMessage::Reader& msg) {
    if (msg.isMiningJob()) {
        MiningJobData incoming;
        unpack_mining_job(msg.getMiningJob(), incoming);
        if (isLoopedJob(incoming)) {
            m_looped_jobs_rejected.fetch_add(1);
            SL_LOG_ERROR("[ROUTE] Topology loop detected on " << m_upstreams[idx]->name()
                         << " (" << m_upstreams[idx]->config.endpoint.to_string()
                         << "): incoming MiningJob echoes a job broadcast by this router; dropping job");
            return;
        }
        cacheJob(idx, std::move(incoming));
        applyVardiffForFleet();
        if (m_config.mode == RouterMode::WEIGHTED) {
            // All sessions share one job. The active upstream's jobs publish
            // immediately; another upstream's job switches only if that
            // upstream is owed work, otherwise it stays cached and fresh.
            size_t active = m_active_upstream_idx.load();
            if (idx != active) {
                bool active_ready = active < m_upstreams.size() &&
                                    m_upstreams[active]->isConnected() &&
                                    m_upstreams[active]->has_job;
                if (active_ready) {
                    maybeRotateForDeficit(true);
                    return;
                }
                setActiveUpstream(idx);
            }
            publishJob(idx);
            return;
        }
        if (evaluateSwitchOnJob(idx)) {
            setActiveUpstream(idx);
        }
        publishJob(idx);
    } else if (msg.isSetTarget()) {
        auto& upstream = *m_upstreams[idx];
        upstream.applySetTarget(msg.getSetTarget(), upstream.name());
        refreshDownstreamCeiling();
    } else if (msg.isShareResponse()) {
        m_share_tracker.handleShareResponse(idx, msg.getShareResponse());
    }
}

void StratumRouter::onUpstreamDisconnect(size_t idx, bool was_connected) {
    if (idx >= m_upstreams.size()) {
        return;
    }

    auto& upstream = *m_upstreams[idx];
    upstream.has_job = false;
    upstream.job_fresh = false;
    upstream.downstream_job.reset();
    upstream.resetOnDisconnect();

    m_share_tracker.cancelUpstreamShares(idx);
    m_virtual_jobs.clearGroup(idx);
    applyVardiffForFleet();
    refreshDownstreamCeiling();

    if (!m_running.load() || !was_connected) {
        return;
    }

    size_t active = m_active_upstream_idx.load();
    if (idx == active) {
        size_t next = selectFleetFailover();
        if (next != kNoUpstream) {
            SL_LOG_INFO("[ROUTE] Switching active upstream to " << m_upstreams[next]->name()
                        << " (" << m_upstreams[next]->config.endpoint.to_string() << ")");
            setActiveUpstream(next);
            if (m_upstreams[next]->has_job) {
                publishJob(next);
            }
        }
    }
}

double StratumRouter::totalBudgetWeightLocked() const {
    double total = 0.0;
    for (const auto& upstream : m_upstreams) {
        if (upstream->config.weight > 0.0) {
            total += upstream->config.weight;
        }
    }
    return total;
}

double StratumRouter::deficitCapLocked() const {
    if (m_work_total <= 0.0 || m_work_epoch == std::chrono::steady_clock::time_point{}) {
        return 0.0;
    }
    constexpr double kMaxCatchUpSeconds = 600.0;
    double elapsed_s = std::max(
        std::chrono::duration<double>(m_work_now - m_work_epoch).count(), 1.0);
    return kMaxCatchUpSeconds * (m_work_total / elapsed_s);
}

double StratumRouter::deficitLocked(size_t idx, double total_weight) const {
    if (idx >= m_work_delivered.size() || total_weight <= 0.0) {
        return 0.0;
    }
    double deficit = m_work_total * m_upstreams[idx]->config.weight / total_weight -
                     m_work_delivered[idx];
    double cap = deficitCapLocked();
    if (cap > 0.0) {
        deficit = std::clamp(deficit, -cap, cap);
    }
    return deficit;
}

double StratumRouter::upstreamDeficit(size_t idx) const {
    std::lock_guard<std::mutex> lock(m_routes_mutex);
    return deficitLocked(idx, totalBudgetWeightLocked());
}

void StratumRouter::maybeRotateForDeficit(bool require_fresh) {
    if (!m_running.load() || m_config.mode != RouterMode::WEIGHTED) {
        return;
    }

    size_t selected = kNoUpstream;
    double selected_deficit = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        double total_weight = totalBudgetWeightLocked();
        if (total_weight <= 0.0) {
            return;
        }
        size_t active = m_active_upstream_idx.load();
        double best_deficit = deficitLocked(active, total_weight);
        for (size_t i = 0; i < m_upstreams.size(); ++i) {
            if (i == active) {
                continue;
            }
            const auto& upstream = *m_upstreams[i];
            if (!upstream.isConnected() || !upstream.has_job ||
                upstream.config.weight <= 0.0) {
                continue;
            }
            if (require_fresh && !upstream.job_fresh) {
                continue;
            }
            double deficit = deficitLocked(i, total_weight);
            if (deficit > best_deficit) {
                best_deficit = deficit;
                selected = i;
                selected_deficit = deficit;
            }
        }
    }

    if (selected == kNoUpstream) {
        return;
    }

    SL_LOG_INFO("[ROUTE] " << m_upstreams[selected]->name()
                << " (" << m_upstreams[selected]->config.endpoint.to_string()
                << ") is owed work (deficit " << selected_deficit << "), switching");
    setActiveUpstream(selected);
    publishJob(selected);
}

void StratumRouter::rotateWeighted() {
    if (!m_running.load() || m_config.mode != RouterMode::WEIGHTED) {
        return;
    }

    // Forced rotation for tests: pick the largest deficit regardless of
    // freshness, so a cached job can be republished.
    size_t selected = kNoUpstream;
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        double total_weight = totalBudgetWeightLocked();
        if (total_weight <= 0.0) {
            return;
        }
        size_t active = m_active_upstream_idx.load();
        double best_deficit = -std::numeric_limits<double>::infinity();
        for (size_t i = 0; i < m_upstreams.size(); ++i) {
            if (i == active) {
                continue;
            }
            const auto& upstream = *m_upstreams[i];
            if (!upstream.isConnected() || !upstream.has_job ||
                upstream.config.weight <= 0.0) {
                continue;
            }
            double deficit = deficitLocked(i, total_weight);
            if (deficit > best_deficit) {
                best_deficit = deficit;
                selected = i;
            }
        }
    }

    if (selected == kNoUpstream) {
        return;
    }

    setActiveUpstream(selected);
    publishJob(selected);
}

void StratumRouter::recordWeightedWork(double work, size_t upstream_idx,
                                       std::chrono::steady_clock::time_point at) {
    if (!m_running.load() || m_config.mode != RouterMode::WEIGHTED || work <= 0.0) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        if (upstream_idx < m_work_delivered.size()) {
            if (m_work_epoch == std::chrono::steady_clock::time_point{}) {
                m_work_epoch = at;
            }
            m_work_now = std::max(m_work_now, at);
            m_work_delivered[upstream_idx] += work;
            m_work_total += work;
        }
    }
    // A share is the moment to hand work to an owed upstream, but only if it
    // holds a job the fleet has not seen yet.
    maybeRotateForDeficit(true);
}

size_t StratumRouter::selectUpstreamLocked() {
    if (m_upstreams.empty()) {
        return 0;
    }

    size_t active = m_active_upstream_idx.load();
    if (active < m_upstreams.size() && m_upstreams[active]->isConnected()) {
        return active;
    }
    for (size_t i = 0; i < m_upstreams.size(); ++i) {
        if (m_upstreams[i]->isConnected()) {
            return i;
        }
    }
    return active < m_upstreams.size() ? active : 0;
}

size_t StratumRouter::selectFleetFailover() {
    size_t best = kNoUpstream;
    if (m_config.mode == RouterMode::HIGHEST_REWARD) {
        for (size_t i = 0; i < m_upstreams.size(); ++i) {
            const auto& upstream = *m_upstreams[i];
            if (!upstream.isConnected()) {
                continue;
            }
            if (best == kNoUpstream ||
                upstream.last_height > m_upstreams[best]->last_height ||
                (upstream.last_height == m_upstreams[best]->last_height &&
                 upstream.last_reward_sats > m_upstreams[best]->last_reward_sats)) {
                best = i;
            }
        }
        return best;
    }

    if (m_config.mode == RouterMode::WEIGHTED) {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        double total_weight = totalBudgetWeightLocked();
        // Prefer a fresh job: republishing a cached job is still correct, but a
        // fresh one has never been broadcast and cannot collide with work the
        // fleet already sent.
        for (int pass = 0; pass < 2 && best == kNoUpstream; ++pass) {
            bool require_fresh = pass == 0;
            double best_deficit = -std::numeric_limits<double>::infinity();
            for (size_t i = 0; i < m_upstreams.size(); ++i) {
                const auto& upstream = *m_upstreams[i];
                if (!upstream.isConnected() || !upstream.has_job ||
                    upstream.config.weight <= 0.0) {
                    continue;
                }
                if (require_fresh && !upstream.job_fresh) {
                    continue;
                }
                double deficit = deficitLocked(i, total_weight);
                if (best == kNoUpstream || deficit > best_deficit) {
                    best = i;
                    best_deficit = deficit;
                }
            }
        }
        if (best != kNoUpstream) {
            return best;
        }
    }

    for (size_t i = 0; i < m_upstreams.size(); ++i) {
        if (m_upstreams[i]->isConnected()) {
            return i;
        }
    }
    return kNoUpstream;
}

void StratumRouter::moveRouteLocked(SessionRoute& route, size_t new_idx) {
    if (new_idx >= m_upstreams.size() || route.upstream_idx == new_idx) {
        return;
    }
    if (route.upstream_idx < m_upstreams.size()) {
        auto& old_upstream = *m_upstreams[route.upstream_idx];
        if (old_upstream.allocated_hashrate >= route.nominal_hashrate) {
            old_upstream.allocated_hashrate -= route.nominal_hashrate;
        } else {
            old_upstream.allocated_hashrate = 0;
        }
        if (old_upstream.worker_count > 0) {
            --old_upstream.worker_count;
        }
    }
    auto& new_upstream = *m_upstreams[new_idx];
    new_upstream.allocated_hashrate += route.nominal_hashrate;
    ++new_upstream.worker_count;
    route.upstream_idx = new_idx;
}

void StratumRouter::setActiveUpstream(size_t idx) {
    if (idx >= m_upstreams.size()) {
        return;
    }
    auto& upstream = *m_upstreams[idx];
    size_t previous = m_active_upstream_idx.load();
    m_active_upstream_idx.store(idx);
    m_active_height = upstream.last_height;
    m_active_prev_hash = upstream.last_prev_hash;
    m_active_reward_sats = upstream.last_reward_sats;

    if (previous == idx) {
        return;
    }

    SL_LOG_INFO("[ROUTE] Active upstream is now " << upstream.name()
                << " (" << upstream.config.endpoint.to_string() << ")");

    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        for (auto& [session_id, route] : m_session_routes) {
            (void)session_id;
            if (route.upstream_idx != idx) {
                moveRouteLocked(route, idx);
            }
        }
    }
}

VardiffConfig StratumRouter::vardiffConfig() const {
    auto engine = m_downstream_server ? m_downstream_server->getVardiffEngine() : nullptr;
    return engine ? engine->getConfig() : m_config.vardiff;
}

void StratumRouter::applyVardiffForFleet() {
    if (m_config.mode != RouterMode::WEIGHTED) {
        return;
    }
    auto engine = m_downstream_server ? m_downstream_server->getVardiffEngine() : nullptr;
    if (!engine) {
        return;
    }

    // Only upstreams that can actually receive the next rotation count toward
    // the split. A disconnected or jobless upstream redistributes its share.
    // The smallest share sets the cadence, so even the least-served upstream
    // receives shares at the configured rate no matter which one is active.
    double total_weight = 0.0;
    double min_weight = std::numeric_limits<double>::infinity();
    for (const auto& upstream : m_upstreams) {
        if (!upstream->isConnected() || !upstream->has_job || upstream->config.weight <= 0.0) {
            continue;
        }
        total_weight += upstream->config.weight;
        min_weight = std::min(min_weight, upstream->config.weight);
    }

    VardiffConfig cfg = m_config.vardiff;
    if (total_weight > 0.0 && std::isfinite(min_weight) && min_weight > 0.0 &&
        cfg.target_share_interval_s > 0.0) {
        double scaled = cfg.target_share_interval_s * std::min(min_weight / total_weight, 1.0);
        // Never scale a >= 1s interval below 1 share/second (BIP §5 rule 2),
        // respecting ASIC hardware difficulty floors on skewed weight splits.
        double floor_s = std::min(cfg.target_share_interval_s, 1.0);
        cfg.target_share_interval_s = std::max(scaled, floor_s);
    }

    // Upstream difficulty is a one-way ceiling (BIP §6.1): downstream sessions
    // never exceed D_up, while easier sessions continue operating locally and
    // forward any share that also meets D_up.
    if (m_downstream_ceiling_diff > 0.0) {
        cfg.max_difficulty = std::min(cfg.max_difficulty, m_downstream_ceiling_diff);
        cfg.min_difficulty = std::min(cfg.min_difficulty, cfg.max_difficulty);
        cfg.initial_difficulty = std::min(cfg.initial_difficulty, cfg.max_difficulty);
    }
    engine->setConfig(cfg);
}

void StratumRouter::refreshDownstreamCeiling() {
    if (!m_downstream_server) {
        return;
    }

    // Enforce T_block <= T_up <= T_down (D_down <= D_up, BIP §6.1) across all
    // connected upstreams using the easiest announced upstream difficulty as a
    // one-way ceiling. Sessions harder than D_up are clamped down to D_up so
    // valid upstream shares are never suppressed; easier sessions are untouched
    // because the router absorbs shares between D_down and D_up locally.
    double ceiling_diff = 0.0;
    std::array<uint8_t, 32> ceiling_target{};
    for (const auto& upstream : m_upstreams) {
        if (!upstream->isConnected() || !upstream->has_upstream_target) {
            continue;
        }
        double diff = difficulty_from_target(upstream->upstream_target);
        if (diff <= 0.0) {
            continue;
        }
        if (ceiling_diff == 0.0 || diff < ceiling_diff) {
            ceiling_diff = diff;
            ceiling_target = upstream->upstream_target;
        }
    }
    if (ceiling_diff == 0.0) {
        if (m_downstream_ceiling_diff != 0.0) {
            m_downstream_ceiling_diff = 0.0;
            if (auto engine = m_downstream_server->getVardiffEngine()) {
                auto cfg = engine->getConfig();
                cfg.max_difficulty = m_config.vardiff.max_difficulty;
                cfg.min_difficulty = m_config.vardiff.min_difficulty;
                cfg.initial_difficulty = m_config.vardiff.initial_difficulty;
                engine->setConfig(cfg);
            }
        }
        return;
    }
    if (ceiling_diff == m_downstream_ceiling_diff) {
        return;
    }

    m_downstream_ceiling_diff = ceiling_diff;
    if (auto engine = m_downstream_server->getVardiffEngine()) {
        auto cfg = engine->getConfig();
        cfg.max_difficulty = std::min(m_config.vardiff.max_difficulty, ceiling_diff);
        cfg.min_difficulty = std::min(m_config.vardiff.min_difficulty, cfg.max_difficulty);
        cfg.initial_difficulty = std::min(m_config.vardiff.initial_difficulty, cfg.max_difficulty);
        engine->setConfig(cfg);
    }
    m_downstream_server->setInitialTargetForZeroNominal(true);
    m_downstream_server->clampTargetCeilingForAll(ceiling_diff, ceiling_target);
    SL_LOG_INFO("[TARGET] Downstream ceiling: diff=" << format_difficulty(ceiling_diff));
}

void StratumRouter::reassignOrphans(size_t publishing_idx) {
    std::vector<RerouteMove> moves;
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        for (auto& [session_id, route] : m_session_routes) {
            if (route.upstream_idx < m_upstreams.size() &&
                m_upstreams[route.upstream_idx]->isConnected()) {
                continue;
            }
            size_t new_idx = selectUpstreamLocked();
            if (new_idx == route.upstream_idx || new_idx >= m_upstreams.size() ||
                !m_upstreams[new_idx]->isConnected()) {
                continue;
            }
            moveRouteLocked(route, new_idx);
            moves.push_back(RerouteMove{session_id, new_idx});
        }
    }

    if (moves.empty()) {
        return;
    }

    std::unordered_map<size_t, std::vector<uint32_t>> groups;
    for (const auto& move : moves) {
        if (move.new_upstream_idx == publishing_idx) {
            continue;
        }
        groups[move.new_upstream_idx].push_back(move.session_id);
    }

    SL_LOG_INFO("[ROUTE] Re-routed " << moves.size() << " orphaned session(s)");

    for (auto& [idx, session_ids] : groups) {
        auto& upstream = *m_upstreams[idx];
        if (upstream.downstream_job && !upstream.downstream_job->empty()) {
            broadcastToSessionIds(upstream.downstream_job, session_ids);
        }
    }
}

bool StratumRouter::isLoopedJob(const MiningJobData& incoming) const {
    for (const auto& b : m_recent_broadcasts) {
        if (b.prev_hash == incoming.prev_hash &&
            b.total_sats == incoming.total_sats &&
            b.script_sig_tail == incoming.script_sig_tail &&
            b.merkle_path == incoming.merkle_path &&
            incoming.script_sig_head.size() >= b.script_sig_head.size() &&
            std::equal(b.script_sig_head.begin(), b.script_sig_head.end(),
                       incoming.script_sig_head.begin())) {
            return true;
        }
    }
    return false;
}

void StratumRouter::recordBroadcastFingerprint(const MiningJobData& job) {
    if (m_recent_broadcasts.size() >= kMaxBroadcastFingerprints) {
        m_recent_broadcasts.pop_front();
    }
    m_recent_broadcasts.push_back(BroadcastFingerprint{
        .prev_hash = job.prev_hash,
        .merkle_path = job.merkle_path,
        .total_sats = job.total_sats,
        .script_sig_tail = job.script_sig_tail,
        .script_sig_head = job.script_sig_head,
    });
}

void StratumRouter::cacheJob(size_t idx, MiningJobData job) {
    auto& upstream = *m_upstreams[idx];
    m_virtual_jobs.updateTip(job.prev_hash, idx);
    upstream.cached_job = std::move(job);
    upstream.has_job = true;
    upstream.job_fresh = true;
    upstream.last_prev_hash = upstream.cached_job.prev_hash;
    upstream.last_height = upstream.cached_job.height;
    upstream.last_reward_sats = upstream.cached_job.total_sats;
}

bool StratumRouter::evaluateSwitchOnJob(size_t idx) {
    if (idx >= m_upstreams.size() || m_config.mode == RouterMode::WEIGHTED) {
        return false;
    }

    const auto& upstream = *m_upstreams[idx];
    size_t active = m_active_upstream_idx.load();
    if (active >= m_upstreams.size()) {
        return false;
    }

    if (idx == active) {
        m_active_height = upstream.last_height;
        m_active_prev_hash = upstream.last_prev_hash;
        m_active_reward_sats = upstream.last_reward_sats;
        return false;
    }

    if (m_config.mode == RouterMode::HIGHEST_REWARD) {
        if (upstream.last_height > m_active_height) {
            SL_LOG_INFO("[ROUTE] " << upstream.name() << " has a newer tip at height "
                        << upstream.last_height);
            return true;
        }
        if (!m_upstreams[active]->isConnected()) {
            return true;
        }
        if (upstream.last_height == m_active_height &&
            upstream.last_prev_hash == m_active_prev_hash &&
            upstream.last_reward_sats > m_active_reward_sats) {
            SL_LOG_INFO("[ROUTE] " << upstream.name() << " offers a higher reward ("
                        << upstream.last_reward_sats << " sats)");
            return true;
        }
        return false;
    }

    if (!m_upstreams[active]->isConnected()) {
        for (size_t i = 0; i < idx; ++i) {
            if (m_upstreams[i]->isConnected()) {
                return false;
            }
        }
        return true;
    }
    return idx < active;
}

void StratumRouter::publishJob(size_t idx) {
    if (!m_running.load() || idx >= m_upstreams.size()) {
        return;
    }

    // Only the active upstream's job is multicast downstream. Inactive jobs
    // stay cached until a rotation or failover makes them active.
    if (idx != m_active_upstream_idx.load()) {
        return;
    }

    auto& upstream = *m_upstreams[idx];
    if (!upstream.has_job) {
        return;
    }

    reassignOrphans(idx);
    upstream.job_fresh = false;

    uint32_t virtual_job_id = m_virtual_jobs.allocateJobId();
    const auto& cached = upstream.cached_job;

    MiningJobData downstream_job = cached;
    downstream_job.job_id = virtual_job_id;
    append_upstream_extranonce_to_job(downstream_job, upstream.session_extranonce);

    std::vector<uint8_t> router_graffiti;
    append_open_mode_graffiti(downstream_job, m_config.graffiti, &router_graffiti);

    if (!has_valid_downstream_scriptsig(downstream_job)) {
        SL_LOG_ERROR("[JOB] Refusing to broadcast MiningJob from " << upstream.name()
                     << ": scriptSig static parts leave insufficient room for downstream extranonce");
        return;
    }

    JobBuffer payload = makeJobBuffer(serialize_mining_job(downstream_job));
    if (payload->size() > MAX_FRAME_SIZE) {
        SL_LOG_ERROR("[JOB] Refusing to broadcast MiningJob: payload exceeds 1 MiB ceiling ("
                     << payload->size() << " bytes)");
        return;
    }

    recordBroadcastFingerprint(downstream_job);

    auto snapshot = std::make_shared<const MiningJobData>(std::move(downstream_job));
    m_virtual_jobs.insert(
        virtual_job_id,
        VirtualJobMapping{idx, cached.job_id, std::move(snapshot), std::move(router_graffiti),
                          std::make_shared<std::atomic<uint32_t>>(0)},
        idx);

    upstream.downstream_job = payload;
    SL_LOG_INFO("[JOB] Broadcasting: id=" << virtual_job_id
                << " height=" << cached.height
                << " reward=" << cached.total_sats << " sats"
                << " upstream=" << upstream.name());
    m_downstream_server->setTipHeight(cached.height);
    m_downstream_server->setNetworkTarget(target_from_nbits(cached.nbits));
    m_downstream_server->setCurrentJob(payload);
    broadcastToUpstreamSessions(idx, payload);
}

void StratumRouter::broadcastToUpstreamSessions(size_t idx, JobBuffer payload) {
    if (!payload || payload->empty()) {
        return;
    }
    m_downstream_server->broadcastToFilter(payload, [this, idx](const ClientSession& session) {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        auto it = m_session_routes.find(session.session_id);
        return it != m_session_routes.end() && it->second.upstream_idx == idx;
    });
}

void StratumRouter::broadcastToSessionIds(JobBuffer payload,
                                          const std::vector<uint32_t>& session_ids) {
    if (!payload || payload->empty() || session_ids.empty()) {
        return;
    }
    auto targets = std::make_shared<std::unordered_set<uint32_t>>(session_ids.begin(), session_ids.end());
    m_downstream_server->broadcastToFilter(payload, [targets](const ClientSession& session) {
        return targets->contains(session.session_id);
    });
}

void StratumRouter::onClientRegister(
    std::shared_ptr<ClientSession> session,
    const stratum::capnp::RegisterRequest::Reader& req) {

    if (m_upstreams.empty() || !session) {
        return;
    }

    std::string identity = req.getUserIdentity().cStr();
    uint64_t nominal_hashrate = req.getNominalHashRate();

    size_t upstream_idx = 0;
    size_t workers_now = 0;
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        upstream_idx = selectUpstreamLocked();

        auto& upstream = *m_upstreams[upstream_idx];
        upstream.allocated_hashrate += nominal_hashrate;
        ++upstream.worker_count;
        workers_now = upstream.worker_count;
        m_session_routes[session->session_id] = SessionRoute{
            upstream_idx, nominal_hashrate
        };
    }

    auto& upstream = *m_upstreams[upstream_idx];

    SL_LOG_INFO("[ROUTE] conn=" << session->session_id
                << " user=" << sanitize_log_field(identity)
                << " agent=" << sanitize_log_field(session->user_agent)
                << " upstream=" << upstream.name()
                << " workers=" << workers_now);
}

JobBuffer StratumRouter::onClientGetJob(const ClientSession& session) {
    size_t upstream_idx = kNoUpstream;
    {
        std::lock_guard<std::mutex> lock(m_routes_mutex);
        auto it = m_session_routes.find(session.session_id);
        if (it != m_session_routes.end()) {
            upstream_idx = it->second.upstream_idx;
        }
    }

    if (upstream_idx == kNoUpstream) {
        upstream_idx = m_active_upstream_idx.load();
    }
    if (upstream_idx >= m_upstreams.size()) {
        return {};
    }
    return m_upstreams[upstream_idx]->downstream_job;
}

void StratumRouter::onClientDisconnect(uint32_t session_id) {
    std::lock_guard<std::mutex> lock(m_routes_mutex);
    auto it = m_session_routes.find(session_id);
    if (it == m_session_routes.end()) {
        return;
    }

    const auto& route = it->second;
    if (route.upstream_idx < m_upstreams.size()) {
        auto& upstream = *m_upstreams[route.upstream_idx];
        if (upstream.allocated_hashrate >= route.nominal_hashrate) {
            upstream.allocated_hashrate -= route.nominal_hashrate;
        } else {
            upstream.allocated_hashrate = 0;
        }
        if (upstream.worker_count > 0) {
            --upstream.worker_count;
        }
        SL_LOG_INFO("[ROUTE] conn=" << session_id
                    << " released upstream=" << upstream.name()
                    << " workers_remaining=" << upstream.worker_count);
    }
    m_session_routes.erase(it);
}

kj::Promise<StratumTcpServer::ShareResult> StratumRouter::handleDownstreamShare(
    const stratum::capnp::SubmitShare::Reader& share,
    std::shared_ptr<ClientSession> session) {

    auto mapping = m_virtual_jobs.find(share.getJobId());
    if (!mapping.has_value()) {
        const bool is_stale_tip = m_virtual_jobs.isStaleTip(share.getJobId());
        SL_LOG_DEBUG("[SHARE] stale job=" << share.getJobId()
                     << " conn=" << session->session_id);
        StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::STALE;
        result.reason = is_stale_tip ? "stale-prevhash" : "stale-job";
        return kj::Promise<StratumTcpServer::ShareResult>(result);
    }

    size_t upstream_idx = mapping->upstream_idx;
    if (upstream_idx >= m_upstreams.size() ||
        !m_upstreams[upstream_idx]->isConnected() ||
        !mapping->downstream_job) {
        SL_LOG_DEBUG("[SHARE] rejected upstream-disconnected job=" << share.getJobId()
                     << " conn=" << session->session_id);
        StratumTcpServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::REJECTED;
        result.reason = "upstream-disconnected";
        return kj::Promise<StratumTcpServer::ShareResult>(result);
    }

    auto& upstream = *m_upstreams[upstream_idx];
    auto eval = evaluate_intermediary_share(
        share,
        *mapping->downstream_job,
        session.get(),
        IntermediaryShareEvalOptions{
            .allow_unallocated = true,
            .allow_non_standard_payouts = m_config.allow_non_standard_payouts,
            .has_upstream_target = upstream.has_upstream_target,
            .upstream_target = upstream.upstream_target,
            .duplicate_filter = &upstream.duplicate_shares,
            .upstream_extranonce_len = upstream.session_extranonce.size(),
        });

    if (eval.decision == IntermediaryShareDecision::REJECT) {
        SL_LOG_DEBUG("[SHARE] reject job=" << share.getJobId()
                     << " conn=" << session->session_id
                     << " reason=" << eval.immediate_result.reason);
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    // Track the largest need reported on this virtual job, including shares
    // absorbed locally. The router adds no coinbase content of its own (its
    // graffiti is already part of the published job), so it forwards the max
    // unchanged.
    const uint32_t reported_need = share.getCoinbaseWeightNeed();
    uint32_t previous = mapping->max_need_wu->load(std::memory_order_relaxed);
    while (reported_need > previous &&
           !mapping->max_need_wu->compare_exchange_weak(
               previous, reported_need, std::memory_order_relaxed)) {
    }

    if (eval.decision == IntermediaryShareDecision::ABSORB_LOCALLY) {
        // Absorbed locally, but the work still counts toward the weighted split.
        recordWeightedWork(eval.effective_target_diff, upstream_idx);
        return kj::Promise<StratumTcpServer::ShareResult>(std::move(eval.immediate_result));
    }

    // Deliberately no retransmission filter: a rotation publishes a job the
    // fleet has not seen, so a repeat only reaches the pool on the rare cached
    // failover republish. The pool rejects that one as a duplicate.
    recordWeightedWork(eval.effective_target_diff, upstream_idx);
    return forward_intermediary_share_upstream(
        upstream, m_share_tracker, upstream_idx, mapping->real_job_id, share, session.get(), eval,
        {}, 0, mapping->router_graffiti, mapping->max_need_wu->load(std::memory_order_relaxed));
}

} // namespace stratum_local
