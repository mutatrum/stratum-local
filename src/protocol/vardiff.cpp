#include "stratum-local/vardiff.h"

#include <cmath>
#include <algorithm>
#include <cstring>
#include <iostream>

namespace stratum_local {

namespace {
// 2^32 = 4294967296 hashes per diff 1 share
constexpr double HASHRATE_DIFF1_FACTOR = 4294967296.0;
}

std::array<uint8_t, 32> target_from_difficulty(double difficulty, const std::array<uint8_t, 32>& max_target) {
    if (difficulty <= 0.0) {
        difficulty = 1.0;
    }
    // Base diff 1: target = (65535.0 / difficulty) * 2^208
    double val = 65535.0 / difficulty;
    int exp = 26; // offset for 2^(8*26) = 2^208

    while (val < 0x800000 && exp > 0) {
        val *= 256.0;
        exp -= 1;
    }
    while (val >= 0x80000000 && exp < 31) {
        val /= 256.0;
        exp += 1;
    }

    std::array<uint8_t, 32> target{};
    if (exp >= 31 && val > 255.0) {
        target.fill(0xff);
    } else {
        auto uval = static_cast<uint64_t>(std::round(val));
        for (size_t i = 0; i < 8; ++i) {
            if (exp + static_cast<int>(i) < 32) {
                target[static_cast<size_t>(exp + static_cast<int>(i))] = static_cast<uint8_t>((uval >> (8 * i)) & 0xff);
            }
        }
    }

    // Clamp to max_target if max_target is non-zero
    bool has_max = false;
    for (uint8_t b : max_target) {
        if (b != 0) { has_max = true; break; }
    }
    if (has_max) {
        double max_diff = difficulty_from_target(max_target);
        if (max_diff < 1.0 && !check_target(target, max_target)) {
            // Regtest: network target is easier than diff 1.0 -> clamp if target is easier than max_target
            target = max_target;
        } else if (max_diff >= 1.0 && check_target(target, max_target)) {
            // Mainnet/Testnet/Signet: network target is diff >= 1.0 -> clamp if target is harder than a block
            target = max_target;
        }
    }

    return target;
}

double difficulty_for_hashrate(double hashrate_h_s, double target_interval_s) {
    if (hashrate_h_s <= 0.0 || target_interval_s <= 0.0) {
        return 1.0;
    }
    return (hashrate_h_s * target_interval_s) / HASHRATE_DIFF1_FACTOR;
}

double hashrate_from_shares(double total_difficulty, double elapsed_s) {
    if (elapsed_s <= 0.0 || total_difficulty <= 0.0) {
        return 0.0;
    }
    return (total_difficulty * HASHRATE_DIFF1_FACTOR) / elapsed_s;
}

VardiffEngine::VardiffEngine(VardiffConfig config)
    : m_config(config) {}

VardiffSessionState VardiffEngine::initSession(
    uint32_t session_id,
    uint64_t nominal_hashrate,
    const std::array<uint8_t, 32>& max_target) {

    VardiffSessionState state;
    state.session_id = session_id;
    state.nominal_hashrate = nominal_hashrate;
    auto now = std::chrono::steady_clock::now();
    state.session_start = now;
    state.window_start = now;
    state.last_share_time = now;
    state.at_min_diff_drought = false;
    state.last_retarget_time = std::chrono::steady_clock::time_point{};

    double net_diff = difficulty_from_target(max_target);
    if (nominal_hashrate > 0 && m_config.target_share_interval_s > 0.0) {
        double nominal_h_s = static_cast<double>(nominal_hashrate);
        state.current_difficulty = difficulty_for_hashrate(nominal_h_s, m_config.target_share_interval_s);
    } else {
        // Initial difficulty: if network difficulty is lower (e.g. regtest), use net_diff, otherwise use initial_difficulty
        state.current_difficulty = (net_diff < 1.0 && net_diff > 0.0) ? net_diff : m_config.initial_difficulty;
    }

    // Clamp difficulty to configured limits
    double effective_min_diff = (net_diff < 1.0 && net_diff > 0.0)
        ? std::min(m_config.min_difficulty, net_diff)
        : m_config.min_difficulty;

    if (state.current_difficulty < effective_min_diff) {
        state.current_difficulty = effective_min_diff;
    }
    if (state.current_difficulty > m_config.max_difficulty) {
        state.current_difficulty = m_config.max_difficulty;
    }

    if (net_diff < 1.0 && net_diff > 0.0 && state.current_difficulty <= net_diff * 1.001) {
        state.current_target = max_target;
        state.current_difficulty = net_diff;
    } else {
        state.current_target = target_from_difficulty(state.current_difficulty, max_target);
        if (net_diff >= 1.0 && state.current_target == max_target && state.current_difficulty > net_diff) {
            state.current_difficulty = net_diff;
        }
    }
    state.current_target_id = 0;
    state.active_targets.clear();
    state.active_targets.push_back(ActiveTargetEntry{0, state.current_target, state.current_difficulty});

    state.shares_since_diff_change = 0;
    state.window_shares = 0;
    if (m_config.target_share_interval_s > 0.0) {
        state.dsps = state.current_difficulty / m_config.target_share_interval_s;
    } else {
        state.dsps = state.current_difficulty / 10.0;
    }

    return state;
}

uint8_t VardiffEngine::nextTargetId(uint8_t current_id) {
    return (current_id == 255) ? 1 : static_cast<uint8_t>(current_id + 1);
}

uint8_t VardiffEngine::promoteInitialTarget(VardiffSessionState& state) {
    state.current_target_id = 1;
    state.active_targets.clear();
    state.active_targets.push_back(ActiveTargetEntry{1, state.current_target, state.current_difficulty});
    return 1;
}

uint8_t VardiffEngine::pushTarget(
    VardiffSessionState& state,
    double new_diff,
    const std::array<uint8_t, 32>& new_target,
    std::chrono::steady_clock::time_point now) {

    const uint8_t next_id = nextTargetId(state.current_target_id);
    if (state.active_targets.empty()) {
        // Preserve any prior implicit target if state was manually initialized without active_targets
        bool has_current = false;
        for (uint8_t b : state.current_target) {
            if (b != 0) { has_current = true; break; }
        }
        if (has_current) {
            state.active_targets.push_back(
                ActiveTargetEntry{state.current_target_id, state.current_target, state.current_difficulty, now});
        }
    } else if (state.active_targets.back().superseded_at == std::chrono::steady_clock::time_point{}) {
        state.active_targets.back().superseded_at = now;
    }
    state.current_target_id = next_id;
    state.current_target = new_target;
    state.current_difficulty = new_diff;
    state.active_targets.push_back(ActiveTargetEntry{next_id, new_target, new_diff, {}});
    if (state.active_targets.size() > MAX_RETAINED_TARGETS) {
        state.active_targets.erase(
            state.active_targets.begin(),
            state.active_targets.begin() +
                static_cast<std::ptrdiff_t>(state.active_targets.size() - MAX_RETAINED_TARGETS));
    }
    return next_id;
}

ShareTargetResolution VardiffEngine::resolveShareTarget(
    VardiffSessionState& state,
    uint8_t target_id,
    const std::array<uint8_t, 32>& header_hash,
    const std::array<uint8_t, 32>& network_target,
    std::chrono::steady_clock::time_point now) {

    const double net_diff = difficulty_from_target(network_target);
    const bool meets_network = check_target(header_hash, network_target);

    if (state.active_targets.empty()) {
        // Fallback for manually constructed VardiffSessionState in tests
        state.active_targets.push_back(
            ActiveTargetEntry{state.current_target_id, state.current_target, state.current_difficulty, {}});
    }

    // Backstop eviction: drop superseded targets older than SUPERSEDED_TARGET_MAX_AGE
    // (never evict the current target at active_targets.back()).
    while (state.active_targets.size() > 1) {
        const auto& oldest = state.active_targets.front();
        if (oldest.superseded_at != std::chrono::steady_clock::time_point{} &&
            now >= oldest.superseded_at + SUPERSEDED_TARGET_MAX_AGE) {
            state.active_targets.erase(state.active_targets.begin());
        } else {
            break;
        }
    }

    // Search newest -> oldest by equality (BIP Section 5 rule 3)
    size_t found_idx = state.active_targets.size();
    for (size_t i = state.active_targets.size(); i > 0; --i) {
        if (state.active_targets[i - 1].target_id == target_id) {
            found_idx = i - 1;
            break;
        }
    }

    if (found_idx == state.active_targets.size()) {
        if (meets_network) {
            return {ShareTargetStatus::ACCEPTED, net_diff, false};
        }
        return {ShareTargetStatus::STALE_TARGET, 0.0, false};
    }

    const ActiveTargetEntry entry = state.active_targets[found_idx];
    const bool purged_older = (found_idx > 0);
    if (purged_older) {
        state.active_targets.erase(
            state.active_targets.begin(),
            state.active_targets.begin() + static_cast<std::ptrdiff_t>(found_idx));
    }

    // Clamp entry target to the job's network target on production networks (net_diff >= 1.0)
    std::array<uint8_t, 32> effective_target = entry.target;
    double effective_diff = (entry.difficulty > 0.0)
        ? entry.difficulty
        : difficulty_from_target(entry.target);
    if (net_diff >= 1.0 && check_target(entry.target, network_target)) {
        effective_target = network_target;
        effective_diff = net_diff;
    }

    if (check_target(header_hash, effective_target) || meets_network) {
        return {ShareTargetStatus::ACCEPTED, effective_diff, purged_older};
    }
    return {ShareTargetStatus::LOW_DIFFICULTY, effective_diff, purged_older};
}

std::optional<std::array<uint8_t, 32>> VardiffEngine::recordShare(
    VardiffSessionState& state,
    const std::array<uint8_t, 32>& max_target,
    std::chrono::steady_clock::time_point now,
    double share_diff) {

    double credited_diff = (share_diff > 0.0) ? share_diff : state.current_difficulty;
    state.total_shares_accepted++;
    state.total_difficulty_accepted += credited_diff;
    state.window_shares++;
    state.shares_since_diff_change++;

    double dt = std::chrono::duration<double>(now - state.last_share_time).count();
    if (dt <= 0.0) dt = 0.001;
    state.last_share_time = now;
    state.at_min_diff_drought = false;

    // ckpool-style continuous exponential decay of diff-shares per second (EMA window)
    double ema_win = (m_config.ema_window_s > 0.0) ? m_config.ema_window_s : 180.0;
    double dexp = dt / ema_win;
    if (dexp > 36.0) dexp = 36.0;
    double fprop = 1.0 - 1.0 / std::exp(dexp);
    double ftotal = 1.0 + fprop;
    state.dsps += (credited_diff / dt * fprop);
    state.dsps /= ftotal;

    // Timerless, Event-Driven Retarget Evaluation
    double elapsed_s = std::chrono::duration<double>(now - state.window_start).count();
    if (elapsed_s <= 0.0) {
        elapsed_s = 0.001;
    }

    double avg_interval = elapsed_s / static_cast<double>(state.window_shares);

    // Fast-ramp flood detection for cold-start (below effective_min_diff) or severe floods (<0.2s interval)
    double net_diff = difficulty_from_target(max_target);
    double effective_min_diff = (net_diff < 1.0 && net_diff > 0.0)
        ? std::min(m_config.min_difficulty, net_diff)
        : m_config.min_difficulty;

    bool is_flood = (state.current_difficulty < effective_min_diff && state.window_shares >= 2) ||
                    (avg_interval < 0.2 && state.window_shares >= m_config.min_shares_for_retarget) ||
                    (m_config.target_share_interval_s > 0.0 && avg_interval < m_config.target_share_interval_s * 0.1 && state.window_shares >= m_config.min_shares_for_retarget);

    if (!is_flood && state.window_shares < m_config.min_shares_for_retarget) {
        return std::nullopt;
    }

    // Retarget cooldown check: even during flood, enforce a minimum cooldown
    // (default 3.0s or retarget_interval_s) so in-flight shares from old target drain without compounding retargets
    if (state.last_retarget_time != std::chrono::steady_clock::time_point{}) {
        double time_since_retarget = std::chrono::duration<double>(now - state.last_retarget_time).count();
        double min_cooldown = is_flood ? std::min(m_config.retarget_interval_s, 3.0) : m_config.retarget_interval_s;
        if (time_since_retarget < min_cooldown) {
            return std::nullopt;
        }
    }

    double target_interval = m_config.target_share_interval_s;
    double raw_factor = target_interval / avg_interval;

    // Hysteresis deadband check
    bool step_up = (avg_interval < target_interval * m_config.low_threshold_factor);
    bool step_down = (avg_interval > target_interval * m_config.high_threshold_factor);

    if (!is_flood && !step_up && !step_down) {
        // Inside deadband -> stable! Keep window open to accumulate Poisson sample size.
        return std::nullopt;
    }

    double factor = raw_factor;
    if (m_config.dampening_factor > 0.0 && m_config.dampening_factor < 1.0) {
        factor = 1.0 + m_config.dampening_factor * (raw_factor - 1.0);
    }

    if (is_flood) {
        factor = std::clamp(factor, 4.0, 10000.0);
    } else {
        if (factor > m_config.max_step_up) factor = m_config.max_step_up;
        if (factor < m_config.max_step_down) factor = m_config.max_step_down;
    }

    double new_diff = state.current_difficulty * factor;
    if (new_diff < effective_min_diff) new_diff = effective_min_diff;
    if (new_diff > m_config.max_difficulty) new_diff = m_config.max_difficulty;

    // A declared hardware rate is a trusted prior. A connection-start burst (e.g. a
    // device flushing queued shares or a duplicate probe connect) can otherwise look
    // like a flood and push the target orders of magnitude past what the hardware can
    // sustain, which then takes many drought step-downs to undo.
    if (is_flood && state.nominal_hashrate > 0 && m_config.target_share_interval_s > 0.0) {
        double nominal_diff = difficulty_for_hashrate(
            static_cast<double>(state.nominal_hashrate), m_config.target_share_interval_s);
        double flood_ceiling = std::max(nominal_diff * m_config.max_step_up, effective_min_diff);
        // SV1 sessions carry a placeholder nominal of 1 H/s, whose implied target sits
        // below the floor; only cap when the declaration is meaningful.
        if (nominal_diff * m_config.max_step_up > effective_min_diff && new_diff > flood_ceiling) {
            new_diff = flood_ceiling;
        }
    }

    if (net_diff >= 1.0 && new_diff > net_diff) {
        new_diff = net_diff;
    }

    if (new_diff == state.current_difficulty) {
        return std::nullopt;
    }

    std::array<uint8_t, 32> new_target = target_from_difficulty(new_diff, max_target);
    if (net_diff >= 1.0 && new_target == max_target && new_diff > net_diff) {
        new_diff = net_diff;
    }
    pushTarget(state, new_diff, new_target, now);

    state.window_shares = 0;
    state.shares_since_diff_change = 0;
    state.window_start = now;
    state.last_retarget_time = now;
    return state.current_target;
}

RetargetResult VardiffEngine::evaluateDrought(
    VardiffSessionState& state,
    const std::array<uint8_t, 32>& max_target,
    std::chrono::steady_clock::time_point now,
    double drought_threshold_override) {

    // 1. Enrollment check: Observers with 0 shares or proxy aggregators are completely exempt
    if (state.is_proxy || (state.nominal_hashrate == 0 && state.total_shares_accepted == 0)) {
        return {RetargetAction::NONE, state.current_target, state.current_difficulty};
    }

    if (m_config.target_share_interval_s <= 0.0) {
        return {RetargetAction::NONE, state.current_target, state.current_difficulty};
    }

    double drought_threshold = (drought_threshold_override > 0.0)
        ? drought_threshold_override
        : (m_config.vardiff_trigger_interval_s > 0.0 ? m_config.vardiff_trigger_interval_s : 60.0);

    auto last_event = std::max(state.last_share_time, state.last_retarget_time);
    double silence_since_last_event = std::chrono::duration<double>(now - last_event).count();

    if (silence_since_last_event < drought_threshold * 0.95) {
        return {RetargetAction::NONE, state.current_target, state.current_difficulty};
    }

    double net_diff = difficulty_from_target(max_target);
    double effective_min_diff = (net_diff < 1.0 && net_diff > 0.0)
        ? std::min(m_config.min_difficulty, net_diff)
        : m_config.min_difficulty;

    // 2. Floor detection: If already at or below floor and silence persisted for a drought interval, declare dead
    if (state.current_difficulty <= effective_min_diff * 1.001) {
        if (state.at_min_diff_drought) {
            return {RetargetAction::FLOOR_TIMEOUT, state.current_target, state.current_difficulty};
        }
        state.at_min_diff_drought = true;
        state.last_retarget_time = now;
        return {RetargetAction::NONE, state.current_target, state.current_difficulty};
    }

    // 3. Vardiff Drought Step-Down Calculation using the original unified vardiff formula:
    // With 0 shares in the drought window, effective interval is silence_since_last_event.
    double target_interval = (m_config.target_share_interval_s > 0.0) ? m_config.target_share_interval_s : 10.0;
    double raw_factor = std::clamp(target_interval / silence_since_last_event, 0.0, 1.0);
    double factor = raw_factor;
    if (m_config.dampening_factor > 0.0 && m_config.dampening_factor < 1.0) {
        factor = 1.0 + m_config.dampening_factor * (raw_factor - 1.0);
    }
    if (m_config.max_step_down > 0.0 && factor < m_config.max_step_down) {
        factor = m_config.max_step_down;
    }
    if (factor > 1.0) {
        factor = 1.0;
    }

    double new_diff = state.current_difficulty * factor;
    if (new_diff < effective_min_diff) {
        new_diff = effective_min_diff;
    }

    // Recover directly to the declared rate instead of decaying for minutes when the
    // target sits far above it (typically after an overshoot).
    if (state.nominal_hashrate > 0 && m_config.target_share_interval_s > 0.0) {
        double nominal_diff = difficulty_for_hashrate(
            static_cast<double>(state.nominal_hashrate), m_config.target_share_interval_s);
        double nominal_ceiling = std::max(nominal_diff * m_config.max_step_up, effective_min_diff);
        if (state.current_difficulty > nominal_ceiling && new_diff > nominal_ceiling) {
            new_diff = nominal_ceiling;
        }
    }

    if (new_diff >= state.current_difficulty) {
        if (state.current_difficulty > effective_min_diff * 1.001) {
            return {RetargetAction::NONE, state.current_target, state.current_difficulty};
        }
        if (state.at_min_diff_drought) {
            return {RetargetAction::FLOOR_TIMEOUT, state.current_target, state.current_difficulty};
        }
        state.at_min_diff_drought = true;
        state.last_retarget_time = now;
        return {RetargetAction::NONE, state.current_target, state.current_difficulty};
    }

    // Decay continuous EMA dsps during drought
    double ema_win = (m_config.ema_window_s > 0.0) ? m_config.ema_window_s : 180.0;
    state.dsps *= std::exp(-silence_since_last_event / ema_win);

    std::array<uint8_t, 32> new_target = target_from_difficulty(new_diff, max_target);
    uint8_t target_id = pushTarget(state, new_diff, new_target, now);

    state.window_shares = 0;
    state.shares_since_diff_change = 0;
    state.window_start = now;
    state.last_retarget_time = now;

    if (new_diff <= effective_min_diff * 1.001) {
        state.at_min_diff_drought = true;
    }

    return {RetargetAction::UPDATE_TARGET, state.current_target, state.current_difficulty, target_id};
}

void VardiffEngine::recordRejectedShare(VardiffSessionState& state) {
    state.total_shares_rejected++;
}

double VardiffEngine::getEstimatedHashrate(
    const VardiffSessionState& state,
    std::chrono::steady_clock::time_point now) const {
    if (state.dsps <= 0.0) {
        return 0.0;
    }
    double dsps = state.dsps;
    if (now != std::chrono::steady_clock::time_point{} && state.last_share_time != std::chrono::steady_clock::time_point{}) {
        double silence_s = std::chrono::duration<double>(now - state.last_share_time).count();
        double target_interval = (m_config.target_share_interval_s > 0.0) ? m_config.target_share_interval_s : 10.0;
        if (silence_s > target_interval) {
            double ema_win = (m_config.ema_window_s > 0.0) ? m_config.ema_window_s : 180.0;
            double excess_s = silence_s - target_interval;
            dsps *= std::exp(-excess_s / ema_win);
        }
    }
    return dsps * HASHRATE_DIFF1_FACTOR;
}

double VardiffEngine::getConfidenceMarginPct(const VardiffSessionState& state) const {
    double n = std::max(static_cast<double>(state.total_shares_accepted), 1.0);
    return (1.96 / std::sqrt(n)) * 100.0;
}

double VardiffEngine::getSessionHashrate(
    const VardiffSessionState& state,
    std::chrono::steady_clock::time_point now) const {

    double elapsed_s = std::chrono::duration<double>(now - state.session_start).count();
    return hashrate_from_shares(state.total_difficulty_accepted, elapsed_s);
}

} // namespace stratum_local
