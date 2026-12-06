#pragma once

#include "stratum-local/common.h"

#include <cstdint>
#include <array>
#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace stratum_local {

// ==============================================================================
// 1. Difficulty & Target Conversion Utilities
// ==============================================================================

/**
 * Converts a floating-point difficulty into a 32-byte difficulty target (LE).
 * Base diff 1: target = (65535.0 / difficulty) * 2^208
 */
std::array<uint8_t, 32> target_from_difficulty(double difficulty, const std::array<uint8_t, 32>& max_target = {});

/**
 * Derives floating-point difficulty from a 32-byte target (LE).
 */
double difficulty_from_target(const std::array<uint8_t, 32>& target);

/**
 * Calculates required difficulty for a given nominal hashrate to achieve a target share interval.
 * D = (hashrate_h_s * target_interval_s) / 2^32
 */
double difficulty_for_hashrate(double hashrate_h_s, double target_interval_s = 10.0);

/**
 * Estimates hashrate in H/s from difficulty solved over an elapsed interval.
 * H = (difficulty * 2^32) / elapsed_s
 */
double hashrate_from_shares(double total_difficulty, double elapsed_s);

// ==============================================================================
// 2. Vardiff Configuration & Session Tracker (Clean, Timerless ckpool Architecture)
// ==============================================================================

struct VardiffConfig {
    double target_share_interval_s{10.0};   // Target interval between shares (nominal 10s)
    double min_difficulty{0.00001};         // Minimum allowed difficulty
    double max_difficulty{1e15};            // Maximum allowed difficulty
    double initial_difficulty{1.0};         // Initial starting difficulty for undeclared workers
    double low_threshold_factor{0.50};      // Share interval < (target * low_factor) triggers step-up
    double high_threshold_factor{1.75};     // Share interval > (target * high_factor) triggers step-down
    size_t min_shares_for_retarget{4};      // Minimum shares in window before evaluating retarget
    double max_step_up{4.0};                // Maximum multiplier increase per retarget
    double max_step_down{0.25};             // Maximum multiplier decrease per retarget
    double retarget_interval_s{30.0};       // Minimum interval (cooldown) between retargets (default: 30s)
    double dampening_factor{0.50};          // Dampening coefficient (0.0 to 1.0) to smooth adjustments
    double ema_window_s{180.0};             // Continuous EMA smoothing window (default 180s = 3 min)
    double vardiff_trigger_interval_s{60.0}; // Silence interval in seconds before triggering vardiff step-down (default: 60s)
};

enum class RetargetAction {
    NONE,           // Inside deadband or drought threshold not reached
    UPDATE_TARGET,  // Step-up or step-down: send SetTarget lifeline
    FLOOR_TIMEOUT   // Already at min_difficulty floor and silence persisted: disconnect
};

struct RetargetResult {
    RetargetAction action{RetargetAction::NONE};
    std::array<uint8_t, 32> new_target{};
    double new_difficulty{0.0};
    uint8_t target_id{0};
};

struct ActiveTargetEntry {
    uint8_t target_id{0};
    std::array<uint8_t, 32> target{};
    double difficulty{1.0};
    std::chrono::steady_clock::time_point superseded_at{}; // Non-zero once a newer targetId is issued
};

enum class ShareTargetStatus {
    ACCEPTED,       // Header hash satisfies the target identified by targetId (or network target)
    LOW_DIFFICULTY, // Known targetId, but header hash does not satisfy its target
    STALE_TARGET    // Unknown or already-purged targetId (and does not satisfy network target)
};

struct ShareTargetResolution {
    ShareTargetStatus status{ShareTargetStatus::LOW_DIFFICULTY};
    double target_diff{1.0};
    bool purged_older{false};
};

struct VardiffSessionState {
    uint32_t session_id{0};
    double current_difficulty{1.0};
    std::array<uint8_t, 32> current_target{};
    uint8_t current_target_id{0};
    std::vector<ActiveTargetEntry> active_targets; // Ordered oldest -> newest; back is current target

    // Session timestamps
    std::chrono::steady_clock::time_point session_start{};
    std::chrono::steady_clock::time_point window_start{};
    std::chrono::steady_clock::time_point last_share_time{};
    std::chrono::steady_clock::time_point last_retarget_time{};
    bool at_min_diff_drought{false};        // Flagged if silence persists at min_difficulty floor

    // Window share counter
    size_t window_shares{0};
    size_t shares_since_diff_change{0}; // ckpool ssdc: shares since last retarget

    // ckpool dsps: diff-shares per second (continuous EMA)
    double dsps{0.0};

    // Cumulative session telemetry
    uint64_t nominal_hashrate{0};
    uint64_t total_shares_accepted{0};
    uint64_t total_shares_rejected{0};
    double total_difficulty_accepted{0.0};
    bool is_proxy{false};
};

class VardiffEngine {
public:
    explicit VardiffEngine(VardiffConfig config = VardiffConfig{});

    // Initialize session state on worker registration
    VardiffSessionState initSession(
        uint32_t session_id,
        uint64_t nominal_hashrate,
        const std::array<uint8_t, 32>& max_target);

    static constexpr size_t MAX_RETAINED_TARGETS = 16;
    static constexpr std::chrono::seconds SUPERSEDED_TARGET_MAX_AGE{60};

    // Next session-scoped targetId (1..255 wrapping; 0 is reserved for the initial default target).
    static uint8_t nextTargetId(uint8_t current_id);

    // Promote the session's initial default target (id=0) to id=1 when an initial SetTarget is sent.
    static uint8_t promoteInitialTarget(VardiffSessionState& state);

    // Push a newly issued target onto the session's active target history and return its assigned targetId.
    static uint8_t pushTarget(
        VardiffSessionState& state,
        double new_diff,
        const std::array<uint8_t, 32>& new_target,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

    // Resolve and validate a share against the target identified by target_id (clamped to network_target).
    // Evicts superseded targets past SUPERSEDED_TARGET_MAX_AGE and purges any older retained targets
    // once a share referencing a newer target_id arrives.
    static ShareTargetResolution resolveShareTarget(
        VardiffSessionState& state,
        uint8_t target_id,
        const std::array<uint8_t, 32>& header_hash,
        const std::array<uint8_t, 32>& network_target,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

    // Record accepted share, update telemetry, and evaluate if retarget is needed (timerless / event-driven)
    // Returns new 32-byte target if retarget was triggered, otherwise std::nullopt
    std::optional<std::array<uint8_t, 32>> recordShare(
        VardiffSessionState& state,
        const std::array<uint8_t, 32>& max_target,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now(),
        double share_diff = 0.0);

    // Evaluate silence / drought on worker sessions and step down difficulty (or detect floor timeout)
    RetargetResult evaluateDrought(
        VardiffSessionState& state,
        const std::array<uint8_t, 32>& max_target,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now(),
        double drought_threshold_override = 0.0);

    // Record rejected share for hardware integrity tracking
    void recordRejectedShare(VardiffSessionState& state);

    // Real-time estimated hashrate in H/s from continuous dsps
    double getEstimatedHashrate(
        const VardiffSessionState& state,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) const;

    // 95% Confidence margin of error as a percentage (e.g. 8 means +/- 8%)
    double getConfidenceMarginPct(const VardiffSessionState& state) const;

    // Hashrate estimate over lifetime of session
    double getSessionHashrate(
        const VardiffSessionState& state,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) const;

    const VardiffConfig& getConfig() const { return m_config; }
    void setConfig(VardiffConfig cfg) { m_config = cfg; }

private:
    VardiffConfig m_config;
};

} // namespace stratum_local
