#include "stratum-local/vardiff.h"
#include "stratum-local/common.h"

#include <cassert>
#include <iostream>
#include <cmath>
#include <vector>

void test_difficulty_conversions() {
    std::cout << "[TEST] Running test_difficulty_conversions..." << std::endl;

    // 1. Difficulty 1.0
    auto target_diff1 = stratum_local::target_from_difficulty(1.0);
    assert(target_diff1[26] == 0xff);
    assert(target_diff1[27] == 0xff);
    assert(target_diff1[28] == 0x00);
    assert(target_diff1[31] == 0x00);

    double d1 = stratum_local::difficulty_from_target(target_diff1);
    assert(std::abs(d1 - 1.0) < 0.001);

    // 2. Difficulty 2.0 (target should be half of diff 1)
    auto target_diff2 = stratum_local::target_from_difficulty(2.0);
    assert(stratum_local::check_target(target_diff2, target_diff1)); // target_diff2 < target_diff1
    double d2 = stratum_local::difficulty_from_target(target_diff2);
    assert(std::abs(d2 - 2.0) < 0.01);

    // 3. Difficulty 1000.0
    auto target_diff1000 = stratum_local::target_from_difficulty(1000.0);
    double d1000 = stratum_local::difficulty_from_target(target_diff1000);
    assert(std::abs(d1000 - 1000.0) < 1.0);

    // 4. Bitaxe Ultra ~500 GH/s at 10s cadence
    double bitaxe_diff = stratum_local::difficulty_for_hashrate(500e9, 10.0);
    // 500e9 * 10 / 4294967296 = ~1164.15
    assert(bitaxe_diff > 1160.0 && bitaxe_diff < 1170.0);

    auto target_bitaxe = stratum_local::target_from_difficulty(bitaxe_diff);
    double d_bitaxe = stratum_local::difficulty_from_target(target_bitaxe);
    assert(std::abs(d_bitaxe - bitaxe_diff) < 2.0);

    std::cout << "  [✓] Diff 1.0, 2.0, 1000.0, 1164.15 roundtrip conversions passed" << std::endl;
}

void test_initial_session_target() {
    std::cout << "[TEST] Running test_initial_session_target..." << std::endl;

    stratum_local::VardiffEngine engine;
    std::array<uint8_t, 32> net_target = stratum_local::target_from_nbits(0x207fffff); // regtest target

    // Client with nominal hashrate = 500 GH/s
    auto session = engine.initSession(1, 500e9f, net_target);
    assert(session.session_id == 1);
    assert(session.current_difficulty > 1160.0);
    assert(!stratum_local::check_target(net_target, session.current_target)); // session target is harder than regtest

    // Client with nominal hashrate = 0 (defaults to 1.0 on mainnet, or net_target on regtest)
    auto mainnet_target = stratum_local::target_from_difficulty(100.0);
    auto session_mainnet = engine.initSession(2, 0.0f, mainnet_target);
    assert(session_mainnet.session_id == 2);
    assert(std::abs(session_mainnet.current_difficulty - 1.0) < 0.001);
    assert(stratum_local::check_target(mainnet_target, session_mainnet.current_target)); // diff 1.0 is easier than diff 100.0
    assert(session_mainnet.current_target != mainnet_target); // MUST NOT clamp to mainnet network target!

    auto session_regtest = engine.initSession(3, 0.0f, net_target);
    assert(session_regtest.session_id == 3);
    assert(session_regtest.current_difficulty < 0.001);

    std::cout << "  [✓] Initial session target calculation passed" << std::endl;
}

void test_vardiff_retarget_step_up() {
    std::cout << "[TEST] Running test_vardiff_retarget_step_up..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    config.min_shares_for_retarget = 4;
    config.low_threshold_factor = 0.70; // interval < 7.0s triggers step-up
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 0.0f, net_target); // start at diff 1.0
    double initial_diff = session.current_difficulty;

    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;

    // Simulate 4 shares arriving rapidly (every 2.0 seconds -> 8.0s total for 4 shares -> avg 2.0s < 7.0s)
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 2);
        retarget = engine.recordShare(session, net_target, share_time);
    }

    assert(retarget.has_value());
    assert(session.current_difficulty > initial_diff); // Difficulty increased!
    // factor = 10.0 / 2.0 = 5.0 -> clamped to max_step_up (4.0)
    assert(std::abs(session.current_difficulty - (initial_diff * 4.0)) < 0.01);

    std::cout << "  [✓] Rapid shares triggered 4.0x difficulty step-up" << std::endl;
}

void test_vardiff_retarget_step_down() {
    std::cout << "[TEST] Running test_vardiff_retarget_step_down..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    config.min_shares_for_retarget = 4;
    config.high_threshold_factor = 1.35; // interval > 13.5s triggers step-down
    config.dampening_factor = 1.0;       // Raw undampened step-down verification
    config.max_step_down = 0.25;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 0.0f, net_target);
    session.current_difficulty = 100.0;
    session.current_target = stratum_local::target_from_difficulty(100.0, net_target);

    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;

    // Simulate 4 shares arriving very slowly (every 20.0 seconds -> 80s total -> avg 20.0s > 13.5s)
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 20);
        retarget = engine.recordShare(session, net_target, share_time);
    }

    assert(retarget.has_value());
    assert(session.current_difficulty < 100.0); // Difficulty decreased!
    // factor = 10.0 / 20.0 = 0.5 -> new diff = 50.0
    assert(std::abs(session.current_difficulty - 50.0) < 0.1);

    std::cout << "  [✓] Slow shares triggered 0.5x difficulty step-down (undampened)" << std::endl;
}

void test_vardiff_dampening_and_cooldown() {
    std::cout << "[TEST] Running test_vardiff_dampening_and_cooldown..." << std::endl;

    stratum_local::VardiffConfig config; // Uses default dampening 0.50, min cooldown 15s
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 0.0f, net_target);
    session.current_difficulty = 100.0;
    session.current_target = stratum_local::target_from_difficulty(100.0, net_target);

    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;

    // 1. Moderate slow shares: 4 shares arriving every 20s (raw_factor = 10 / 20 = 0.50)
    // Dampened factor = 1.0 + 0.5 * (0.5 - 1.0) = 0.75 -> new diff = 75.0 (smooth, no overshoot)
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 20);
        retarget = engine.recordShare(session, net_target, share_time);
    }
    assert(retarget.has_value());
    assert(std::abs(session.current_difficulty - 75.0) < 0.1);
    std::cout << "  [✓] Verified 50% dampening on step-down: diff dropped smoothly to 75.0" << std::endl;

    // 2. Cooldown enforcement:
    // Shares arrive every 3.0s (avg 3.0s < 5.0s low threshold, so it requests step-up, but > 2.5s so non-emergency)
    // 4 shares in 12s: time_since_retarget is 12s < 30s cooldown -> blocked by steady-state cooldown!
    auto t_retarget = t0 + std::chrono::seconds(80);
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t_retarget + std::chrono::seconds(i * 3); // 12s total < 30s cooldown
        retarget = engine.recordShare(session, net_target, share_time);
    }
    assert(!retarget.has_value()); // Must NOT retarget during cooldown!
    std::cout << "  [✓] Verified 30s retarget cooldown blocked target flapping" << std::endl;
}

void test_vardiff_deadband_stability() {
    std::cout << "[TEST] Running test_vardiff_deadband_stability..." << std::endl;

    stratum_local::VardiffConfig config; // default deadband: [0.50, 1.75] -> [5.0s, 17.5s]
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 0.0f, net_target);
    session.current_difficulty = 2000.0;
    session.current_target = stratum_local::target_from_difficulty(2000.0, net_target);

    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;

    // Simulate Poisson variance: 4 shares in 28 seconds (avg 7.0s, which previously triggered step-up)
    // Under new deadband [5.0s, 17.5s], this must stay completely stable!
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 7);
        retarget = engine.recordShare(session, net_target, share_time);
    }
    assert(!retarget.has_value());
    assert(std::abs(session.current_difficulty - 2000.0) < 0.01);
    std::cout << "  [✓] Verified deadband stability: Poisson fluctuation at 7.0s did not trip vardiff" << std::endl;
}

void test_target_id_resolution_and_purge() {
    std::cout << "[TEST] Running test_target_id_resolution_and_purge..." << std::endl;

    stratum_local::VardiffConfig config;
    config.retarget_interval_s = 30.0;
    stratum_local::VardiffEngine engine(config);

    auto mainnet_net_target = stratum_local::target_from_difficulty(100.0);
    auto session = engine.initSession(1, 0, mainnet_net_target);

    // Initial implicit target (id = 0) at diff 10.0
    auto target_d10 = stratum_local::target_from_difficulty(10.0);
    session.current_difficulty = 10.0;
    session.current_target = target_d10;
    session.current_target_id = 0;
    session.active_targets = {{0, target_d10, 10.0}};

    // Push targetId = 1 (diff 50.0) and targetId = 2 (diff 200.0, clamped to mainnet diff 100.0)
    auto target_d50 = stratum_local::target_from_difficulty(50.0);
    uint8_t id1 = stratum_local::VardiffEngine::pushTarget(session, 50.0, target_d50);
    assert(id1 == 1);

    auto target_d200 = stratum_local::target_from_difficulty(200.0);
    uint8_t id2 = stratum_local::VardiffEngine::pushTarget(session, 200.0, target_d200);
    assert(id2 == 2);
    assert(session.active_targets.size() == 3);

    // 1. In-flight share mined against id=0 (diff 10) is accepted and credited at 10.0
    {
        auto res = stratum_local::VardiffEngine::resolveShareTarget(session, 0, target_d10, mainnet_net_target);
        assert(res.status == stratum_local::ShareTargetStatus::ACCEPTED);
        assert(std::abs(res.target_diff - 10.0) < 1e-6);
        assert(!res.purged_older);
        assert(session.active_targets.size() == 3);
    }

    // 2. Share referencing id=1 with hash only meeting diff 10 is rejected as LOW_DIFFICULTY (not stale),
    //    and purges id=0 since the client has moved on to id=1.
    {
        auto res = stratum_local::VardiffEngine::resolveShareTarget(session, 1, target_d10, mainnet_net_target);
        assert(res.status == stratum_local::ShareTargetStatus::LOW_DIFFICULTY);
        assert(res.purged_older);
        assert(session.active_targets.size() == 2);
    }

    // 3. Subsequent share referencing purged id=0 returns STALE_TARGET
    {
        auto res = stratum_local::VardiffEngine::resolveShareTarget(session, 0, target_d10, mainnet_net_target);
        assert(res.status == stratum_local::ShareTargetStatus::STALE_TARGET);
    }

    // 4. Share referencing id=2 (diff 200, harder than net diff 100) is clamped to net target (diff 100)
    //    and purges id=1.
    {
        auto res = stratum_local::VardiffEngine::resolveShareTarget(session, 2, mainnet_net_target, mainnet_net_target);
        assert(res.status == stratum_local::ShareTargetStatus::ACCEPTED);
        assert(std::abs(res.target_diff - 100.0) < 1e-3);
        assert(res.purged_older);
        assert(session.active_targets.size() == 1);
    }

    // 5. Purged id=1 now returns STALE_TARGET
    {
        auto res = stratum_local::VardiffEngine::resolveShareTarget(session, 1, target_d50, mainnet_net_target);
        assert(res.status == stratum_local::ShareTargetStatus::STALE_TARGET);
    }

    // 6. Wraparound check: 255 -> 1 (0 is reserved for pre-SetTarget implicit default)
    session.current_target_id = 255;
    session.active_targets = {{255, target_d50, 50.0}};
    uint8_t wrapped_id = stratum_local::VardiffEngine::pushTarget(session, 10.0, target_d10);
    assert(wrapped_id == 1);
    {
        // Older id=255 is still valid until a share with id=1 arrives
        auto res_old = stratum_local::VardiffEngine::resolveShareTarget(session, 255, target_d50, mainnet_net_target);
        assert(res_old.status == stratum_local::ShareTargetStatus::ACCEPTED);
        assert(std::abs(res_old.target_diff - 50.0) < 1e-6);

        // Share with wrapped id=1 purges id=255
        auto res_new = stratum_local::VardiffEngine::resolveShareTarget(session, 1, target_d10, mainnet_net_target);
        assert(res_new.status == stratum_local::ShareTargetStatus::ACCEPTED);
        assert(res_new.purged_older);
        assert(session.active_targets.size() == 1);

        auto res_purged = stratum_local::VardiffEngine::resolveShareTarget(session, 255, target_d50, mainnet_net_target);
        assert(res_purged.status == stratum_local::ShareTargetStatus::STALE_TARGET);
    }

    // 7. Backstop eviction: superseded target older than SUPERSEDED_TARGET_MAX_AGE is evicted
    {
        auto t0 = std::chrono::steady_clock::now();
        session.current_target_id = 10;
        session.current_target = target_d10;
        session.current_difficulty = 10.0;
        session.active_targets = {{10, target_d10, 10.0, {}}};

        uint8_t id11 = stratum_local::VardiffEngine::pushTarget(session, 50.0, target_d50, t0);
        assert(id11 == 11);

        // Before 60s, id=10 is still accepted
        auto res_before = stratum_local::VardiffEngine::resolveShareTarget(
            session, 10, target_d10, mainnet_net_target, t0 + std::chrono::seconds(30));
        assert(res_before.status == stratum_local::ShareTargetStatus::ACCEPTED);

        // After 60s, superseded id=10 is evicted -> STALE_TARGET (while current id=11 stays valid forever)
        auto res_after = stratum_local::VardiffEngine::resolveShareTarget(
            session, 10, target_d10, mainnet_net_target, t0 + std::chrono::seconds(61));
        assert(res_after.status == stratum_local::ShareTargetStatus::STALE_TARGET);

        auto res_current = stratum_local::VardiffEngine::resolveShareTarget(
            session, 11, target_d50, mainnet_net_target, t0 + std::chrono::seconds(3600));
        assert(res_current.status == stratum_local::ShareTargetStatus::ACCEPTED);
    }

    std::cout << "  [✓] Session-scoped targetId resolution, exact credit, clamping, wraparound, purging, and backstop eviction verified" << std::endl;
}

void test_format_difficulty() {
    std::cout << "[TEST] Running test_format_difficulty..." << std::endl;

    // Million+ difficulty (must be non-scientific notation)
    assert(stratum_local::format_difficulty(1.6816e6) == "1681600.00");
    assert(stratum_local::format_difficulty(1681600.45) == "1681600.45");
    assert(stratum_local::format_difficulty(4433.78) == "4433.78");
    assert(stratum_local::format_difficulty(1.0) == "1.00");
    assert(stratum_local::format_difficulty(0.00001) == "0.00001");
    assert(stratum_local::format_difficulty(0.00004) == "0.00004");
    assert(stratum_local::format_difficulty(0.0) == "0.00");

    std::cout << "  [✓] format_difficulty non-scientific formatting passed" << std::endl;
}

void test_format_hashrate() {
    std::cout << "[TEST] Running test_format_hashrate..." << std::endl;

    assert(stratum_local::format_hashrate(0.0) == "0.00 H/s");
    assert(stratum_local::format_hashrate(500.0) == "500.00 H/s");
    assert(stratum_local::format_hashrate(55e3) == "55.00 KH/s");
    assert(stratum_local::format_hashrate(12.5e6) == "12.50 MH/s");
    assert(stratum_local::format_hashrate(500e9) == "500.00 GH/s");
    assert(stratum_local::format_hashrate(1.25e12) == "1.25 TH/s");
    assert(stratum_local::format_hashrate(2.5e15) == "2.50 PH/s");
    assert(stratum_local::format_hashrate(1.1e18) == "1.10 EH/s");

    std::cout << "  [✓] format_hashrate metric formatting passed" << std::endl;
}

void test_share_accounting_metrics() {
    std::cout << "[TEST] Running test_share_accounting_metrics..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 500e9f, net_target); // Bitaxe ~500 GH/s

    // 1. Initial State: 0 accepted, 0 rejected
    assert(session.total_shares_accepted == 0);
    assert(session.total_shares_rejected == 0);

    // 2. Submit 9 valid shares
    auto now = std::chrono::steady_clock::now();
    for (int i = 1; i <= 9; ++i) {
        engine.recordShare(session, net_target, now + std::chrono::seconds(i * 10));
    }
    assert(session.total_shares_accepted == 9);
    assert(session.total_shares_rejected == 0);

    // 3. Record rejected shares
    engine.recordRejectedShare(session);
    assert(session.total_shares_accepted == 9);
    assert(session.total_shares_rejected == 1);

    engine.recordRejectedShare(session);
    assert(session.total_shares_accepted == 9);
    assert(session.total_shares_rejected == 2);

    std::cout << "  [✓] Verified share acceptance and rejection accounting" << std::endl;
}

void test_adaptive_ewma_statistics() {
    std::cout << "[TEST] Running test_adaptive_ewma_statistics..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_nbits(0x207fffff);
    auto session = engine.initSession(1, 500e9f, net_target); // Bitaxe ~500 GH/s

    // Estimated hashrate should match nominal ~500 GH/s
    double rate_h_s = engine.getEstimatedHashrate(session);
    assert(rate_h_s > 490e9 && rate_h_s < 510e9);

    // Initial confidence margin
    double margin = engine.getConfidenceMarginPct(session);
    assert(margin > 0.0);

    std::cout << "  [✓] Estimated hashrate and confidence margin verified" << std::endl;
}

void test_micro_miner_pool_vardiff() {
    std::cout << "[TEST] Running test_micro_miner_pool_vardiff..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    config.min_difficulty = 0.001;
    config.initial_difficulty = 0.005;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_difficulty(1000000.0); // mainnet diff 1.0 net target

    // 1. Worker with undeclared nominal hashrate starts at initial_difficulty = 0.005
    auto session = engine.initSession(1, 0, net_target);
    assert(session.session_id == 1);
    assert(std::abs(session.current_difficulty - 0.005) < 1e-6);

    // 2. Toy miner (e.g. 50 KH/s = 50,000 H/s)
    // 50,000 * 10 / 4294967296 = 0.000116 -> clamped to min_difficulty (0.001)
    auto session_toy = engine.initSession(2, 50000, net_target);
    assert(std::abs(session_toy.current_difficulty - 0.001) < 1e-6);

    // 3. Toy miner produces 4 shares at normal cadence (every 10s)
    // Must NOT trip is_flood and must remain stable at diff 0.001
    auto t0 = std::chrono::steady_clock::now();
    session_toy.window_start = t0;
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 10);
        retarget = engine.recordShare(session_toy, net_target, share_time);
    }
    assert(!retarget.has_value());
    assert(std::abs(session_toy.current_difficulty - 0.001) < 1e-6);

    std::cout << "  [✓] Micro-miner pool: sub-1.0 difficulty start and deadband stability verified" << std::endl;
}

void test_high_hashrate_pool_vardiff() {
    std::cout << "[TEST] Running test_high_hashrate_pool_vardiff..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    config.min_difficulty = 5000.0; // High minimum vardiff floor
    config.initial_difficulty = 5000.0;
    config.dampening_factor = 1.0;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_difficulty(1000000.0);

    // 1. Slow miner connecting with 1 GH/s
    // 1e9 * 10 / 4294967296 = ~2.32 -> must be clamped to min_difficulty = 5000.0
    auto session = engine.initSession(1, 1000000000ULL, net_target);
    assert(std::abs(session.current_difficulty - 5000.0) < 1e-3);

    // 2. Slow miner struggles, takes 30s per share (attempting to trigger step-down)
    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::seconds(i * 30);
        retarget = engine.recordShare(session, net_target, share_time);
    }
    // Since difficulty cannot drop below min_difficulty (5000.0), new_diff is clamped to 5000.0
    // and no retarget is issued (remains at floor 5000.0)
    assert(std::abs(session.current_difficulty - 5000.0) < 1e-3);

    std::cout << "  [✓] High hashrate pool: minimum vardiff floor clamping verified" << std::endl;
}

void test_vardiff_drought_decay_lifeline() {
    std::cout << "[RUN] test_vardiff_drought_decay_lifeline..." << std::endl;

    stratum_local::VardiffConfig config;
    config.target_share_interval_s = 10.0;
    config.vardiff_trigger_interval_s = 60.0; // 60s trigger interval
    config.min_difficulty = 1.0;
    config.dampening_factor = 0.50;
    config.max_step_down = 0.25;
    stratum_local::VardiffEngine engine(config);

    auto net_target = stratum_local::target_from_difficulty(1000000.0);
    auto t0 = std::chrono::steady_clock::now();

    // 1. Passive Observer: nominal=0, shares=0 -> completely exempt
    {
        auto obs_session = engine.initSession(1, 0, net_target);
        assert(obs_session.nominal_hashrate == 0);
        assert(obs_session.total_shares_accepted == 0);
        auto res = engine.evaluateDrought(obs_session, net_target, t0 + std::chrono::seconds(100));
        assert(res.action == stratum_local::RetargetAction::NONE);
        std::cout << "  [✓] Passive observer exempt from drought lifelines" << std::endl;
    }

    // 2. Active ASIC miner: original damped vardiff formula step-down
    // At 60s silence (10s target, 50% dampening):
    // raw_factor = 10 / 60 = 0.166667
    // factor = 1.0 + 0.5 * (0.166667 - 1.0) = 0.583333 (~41.7% step-down)
    {
        auto miner_session = engine.initSession(2, 500000000000ULL, net_target);
        miner_session.current_difficulty = 1000.0;
        miner_session.session_start = t0;
        miner_session.last_share_time = t0;

        // t = 30s: below 60s trigger interval -> NONE
        auto r1 = engine.evaluateDrought(miner_session, net_target, t0 + std::chrono::seconds(30));
        assert(r1.action == stratum_local::RetargetAction::NONE);

        // t = 60s: Lifeline #1 -> diff 1000 * 0.583333 = ~583.33
        auto r2 = engine.evaluateDrought(miner_session, net_target, t0 + std::chrono::seconds(60));
        assert(r2.action == stratum_local::RetargetAction::UPDATE_TARGET);
        assert(std::abs(miner_session.current_difficulty - 583.333) < 1.0);

        // t = 120s: Lifeline #2 -> diff 583.333 * 0.583333 = ~340.28
        auto r3 = engine.evaluateDrought(miner_session, net_target, t0 + std::chrono::seconds(120));
        assert(r3.action == stratum_local::RetargetAction::UPDATE_TARGET);
        assert(std::abs(miner_session.current_difficulty - 340.278) < 1.0);
        std::cout << "  [✓] Original damped vardiff formula step-down verified (factor ~0.583 at 60s)" << std::endl;
    }

    // 3. Recovery on share arrival resets drought flag and stabilizes
    {
        auto rec_session = engine.initSession(3, 100000000000ULL, net_target);
        rec_session.current_difficulty = 100.0;
        rec_session.session_start = t0;
        rec_session.last_share_time = t0;

        // t = 60s: Drought step-down
        auto r1 = engine.evaluateDrought(rec_session, net_target, t0 + std::chrono::seconds(60));
        assert(r1.action == stratum_local::RetargetAction::UPDATE_TARGET);
        assert(std::abs(rec_session.current_difficulty - 58.333) < 1.0);

        // t = 70s: Miner finds a share!
        engine.recordShare(rec_session, net_target, t0 + std::chrono::seconds(70));
        assert(rec_session.at_min_diff_drought == false);
        assert(rec_session.total_shares_accepted == 1);

        // t = 80s: Evaluated again, only 10s since share -> NONE
        auto r2 = engine.evaluateDrought(rec_session, net_target, t0 + std::chrono::seconds(80));
        assert(r2.action == stratum_local::RetargetAction::NONE);
        std::cout << "  [✓] Share arrival successfully breaks drought and resets lifeline" << std::endl;
    }

    // 4. Zero-hashrate miner enrolls upon first accepted share
    {
        auto zh_session = engine.initSession(4, 0, net_target);
        // Initially exempt
        auto r1 = engine.evaluateDrought(zh_session, net_target, t0 + std::chrono::seconds(100));
        assert(r1.action == stratum_local::RetargetAction::NONE);

        // Submits share #1
        engine.recordShare(zh_session, net_target, t0 + std::chrono::seconds(100));
        assert(zh_session.total_shares_accepted == 1);

        // Now enrolled in drought decay: after 60s silence at floor -> FLOOR_TIMEOUT
        auto r2 = engine.evaluateDrought(zh_session, net_target, t0 + std::chrono::seconds(160));
        assert(r2.action == stratum_local::RetargetAction::NONE); // First drought interval at floor flags at_min_diff_drought
        assert(zh_session.at_min_diff_drought == true);

        auto r3 = engine.evaluateDrought(zh_session, net_target, t0 + std::chrono::seconds(220));
        assert(r3.action == stratum_local::RetargetAction::FLOOR_TIMEOUT);
        std::cout << "  [✓] Zero-hashrate miner enrolled on first share and cleaned up on drought" << std::endl;
    }

    // 5. Short trigger override (< target_share_interval_s) above floor does not falsely flag floor timeout
    {
        auto above_floor = engine.initSession(5, 100000000000ULL, net_target);
        above_floor.current_difficulty = 100.0;
        above_floor.session_start = t0;
        above_floor.last_share_time = t0;

        auto r1 = engine.evaluateDrought(above_floor, net_target, t0 + std::chrono::seconds(5), /*drought_threshold_override=*/5.0);
        assert(r1.action == stratum_local::RetargetAction::NONE);
        assert(!above_floor.at_min_diff_drought);

        auto r2 = engine.evaluateDrought(above_floor, net_target, t0 + std::chrono::seconds(10), /*drought_threshold_override=*/5.0);
        assert(r2.action == stratum_local::RetargetAction::NONE);
        assert(!above_floor.at_min_diff_drought);

        // Once cumulative silence exceeds target_share_interval_s (10s), steps down cleanly
        auto r3 = engine.evaluateDrought(above_floor, net_target, t0 + std::chrono::seconds(20), /*drought_threshold_override=*/5.0);
        assert(r3.action == stratum_local::RetargetAction::UPDATE_TARGET);
        assert(above_floor.current_difficulty < 100.0);
        std::cout << "  [✓] Sub-target drought trigger override waits until silence > target interval without false floor disconnect" << std::endl;
    }
}

void test_flood_ceiling_for_declared_hashrate() {
    std::cout << "[TEST] Running test_flood_ceiling_for_declared_hashrate..." << std::endl;
    stratum_local::VardiffEngine engine;
    auto net_target = stratum_local::target_from_difficulty(1000000.0);

    const double nominal = 4.9e12;
    auto session = engine.initSession(1, static_cast<uint64_t>(nominal), net_target);
    double nominal_diff = session.current_difficulty;
    assert(nominal_diff > 10000.0);

    // A probe connect plus queued shares deliver a burst well inside one second.
    auto t0 = std::chrono::steady_clock::now();
    std::optional<std::array<uint8_t, 32>> retarget;
    for (size_t i = 1; i <= stratum_local::VardiffConfig{}.min_shares_for_retarget; ++i) {
        retarget = engine.recordShare(session, net_target, t0 + std::chrono::milliseconds(static_cast<int64_t>(i * 20)), 1.0);
    }
    assert(retarget.has_value());
    assert(session.current_difficulty <= nominal_diff * stratum_local::VardiffConfig{}.max_step_up * 1.01);
    std::cout << "  [✓] Start burst cannot push a declared-rate session far past its hardware rate" << std::endl;
}

void test_drought_recovers_to_declared_hashrate() {
    std::cout << "[TEST] Running test_drought_recovers_to_declared_hashrate..." << std::endl;
    stratum_local::VardiffEngine engine;
    auto net_target = stratum_local::target_from_difficulty(1000000.0);

    const double nominal = 4.9e12;
    auto session = engine.initSession(1, static_cast<uint64_t>(nominal), net_target);
    double nominal_diff = session.current_difficulty;

    session.current_difficulty = 620000000.0;
    session.current_target = stratum_local::target_from_difficulty(session.current_difficulty, net_target);
    auto t0 = std::chrono::steady_clock::now();
    session.last_share_time = t0;

    auto res = engine.evaluateDrought(session, net_target, t0 + std::chrono::seconds(61));
    assert(res.action == stratum_local::RetargetAction::UPDATE_TARGET);
    assert(session.current_difficulty <= nominal_diff * stratum_local::VardiffConfig{}.max_step_up * 1.01);
    std::cout << "  [✓] Drought drops straight back to the declared rate instead of decaying for minutes" << std::endl;
}

void test_vardiff_rapid_flood_damping_and_hashrate_stability() {
    std::cout << "[TEST] Running test_vardiff_rapid_flood_damping_and_hashrate_stability..." << std::endl;
    stratum_local::VardiffEngine engine;
    auto net_target = stratum_local::target_from_difficulty(1000000.0);

    // Miner registers with nominal=0, starting at diff 1.0
    auto session = engine.initSession(1, 0, net_target);
    assert(session.current_difficulty == 1.0);

    auto t0 = std::chrono::steady_clock::now();
    session.window_start = t0;

    // 1. Initial 4 shares arrive in 16ms (4ms each, diff 1.0)
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        auto share_time = t0 + std::chrono::milliseconds(i * 4);
        retarget = engine.recordShare(session, net_target, share_time, 1.0);
    }
    assert(retarget.has_value());
    double first_step_diff = session.current_difficulty;
    assert(first_step_diff > 1.0);

    // 2. Next 8 in-flight shares arrive 4ms apart (total +32ms, well within the 3.0s flood cooldown)
    // All in-flight shares were mined at diff 1.0
    for (int i = 5; i <= 12; ++i) {
        auto share_time = t0 + std::chrono::milliseconds(i * 4);
        auto cooldown_retarget = engine.recordShare(session, net_target, share_time, 1.0);
        // Must NOT trigger another compounding retarget during cooldown!
        assert(!cooldown_retarget.has_value());
    }
    assert(session.current_difficulty == first_step_diff); // No compounding runaway!

    // 3. Hashrate must NOT explode into hundreds of TH/s!
    double est_rate = engine.getEstimatedHashrate(session);
    assert(est_rate < 10e12); // Must be reasonable (< 10 TH/s, NOT 190 TH/s!)

    std::cout << "  [✓] Verified flood retarget cooldown and in-flight share crediting" << std::endl;
}

void test_mining_telemetry_ticker() {
    std::cout << "[TEST] Running test_mining_telemetry_ticker..." << std::endl;
    auto t0 = std::chrono::steady_clock::now();

    // 1. Test format_mining_ticker
    std::string ticker_line = stratum_local::format_mining_ticker(1, 1, 1e12, 1.0, 0.0, 973406);
    assert(ticker_line.find("[MINING] 1 miner (1 observer) online") != std::string::npos);
    assert(ticker_line.find("1.00 TH/s") != std::string::npos);
    assert(ticker_line.find("1.0 shares/s") != std::string::npos);
    assert(ticker_line.find("tip=973406") != std::string::npos);

    // 2. Test MiningTickerTracker with continuous EMA hashrate and idle suppression
    stratum_local::MiningTickerTracker tracker(std::chrono::seconds(60));
    // Immediately after init, maybeTick returns false (interval not elapsed)
    assert(!tracker.maybeTick(1, 1, 1e12, 10, 0, 973406, 1000.0, t0 + std::chrono::seconds(10)));
    // After 60s, it ticks and succeeds
    assert(tracker.maybeTick(1, 1, 1e12, 70, 0, 973406, 7000.0, t0 + std::chrono::seconds(70)));
    // Idle component (0 hashrate and 0 share delta) skips ticker line entirely
    assert(!tracker.maybeTick(0, 0, 0.0, 70, 0, 973406, 7000.0, t0 + std::chrono::seconds(140)));

    std::cout << "  [✓] Verified format_mining_ticker and MiningTickerTracker telemetry" << std::endl;
}

void test_network_target_clamp_and_difficulty_sync() {
    std::cout << "[TEST] Running test_network_target_clamp_and_difficulty_sync..." << std::endl;

    // 1. Network target at diff 1.0 (previously fell in [1.0, 1.001] gap) must clamp harder targets
    auto diff1_net = stratum_local::target_from_difficulty(1.0);
    auto clamped = stratum_local::target_from_difficulty(500.0, diff1_net);
    assert(clamped == diff1_net);

    // 2. initSession syncs state.current_difficulty when clamped to network target
    stratum_local::VardiffEngine engine;
    auto sess = engine.initSession(1, 500000000000ULL, diff1_net); // 500 GH/s -> diff ~1164 > net_diff 1.0
    assert(sess.current_target == diff1_net);
    assert(std::abs(sess.current_difficulty - stratum_local::difficulty_from_target(diff1_net)) < 1e-6);

    // 3. recordShare clamps new_diff to network target and syncs current_difficulty
    auto net_10 = stratum_local::target_from_difficulty(10.0);
    auto s2 = engine.initSession(2, 2000000000ULL, net_10); // ~4.66 -> flood pushes past 10.0, clamped to net_10
    auto t0 = std::chrono::steady_clock::now();
    s2.window_start = t0;
    std::optional<std::array<uint8_t, 32>> retarget;
    for (int i = 1; i <= 4; ++i) {
        retarget = engine.recordShare(s2, net_10, t0 + std::chrono::milliseconds(i * 100));
    }
    assert(retarget.has_value());
    assert(s2.current_target == net_10);
    assert(std::abs(s2.current_difficulty - stratum_local::difficulty_from_target(net_10)) < 1e-4);

    std::cout << "  [✓] Verified diff>=1.0 network-target clamp and current_difficulty sync" << std::endl;
}

void test_consecutive_step_ups_retain_earlier_targets() {
    std::cout << "[TEST] Running test_consecutive_step_ups_retain_earlier_targets..." << std::endl;

    stratum_local::VardiffConfig cfg;
    cfg.target_share_interval_s = 10.0;
    cfg.retarget_interval_s = 30.0;
    cfg.min_difficulty = 1.0;
    cfg.initial_difficulty = 1024.0;
    cfg.max_difficulty = 1e9;
    stratum_local::VardiffEngine engine(cfg);

    auto net_target = stratum_local::target_from_difficulty(1e9);
    auto t0 = std::chrono::steady_clock::now();
    auto sess = engine.initSession(1, 0, net_target);
    sess.window_start = t0;
    const auto initial_target = sess.current_target; // diff 1024

    // First flood step-up at t0 + 1s (1024 -> 4096, targetId 0 -> 1)
    std::optional<std::array<uint8_t, 32>> r1;
    for (int i = 1; i <= 4; ++i) {
        if (auto r = engine.recordShare(sess, net_target, t0 + std::chrono::milliseconds(i * 250))) {
            r1 = r;
        }
    }
    assert(r1.has_value());
    assert(sess.current_difficulty > 1024.0);
    assert(sess.current_target_id == 1);
    assert(sess.active_targets.size() == 2);

    // Second flood step-up at t0 + 4.1s..4.6s (targetId 1 -> 2)
    const double diff_after_first = sess.current_difficulty;
    std::optional<std::array<uint8_t, 32>> r2;
    for (int i = 1; i <= 6; ++i) {
        if (auto r = engine.recordShare(sess, net_target, t0 + std::chrono::seconds(4) + std::chrono::milliseconds(i * 100))) {
            r2 = r;
        }
    }
    assert(r2.has_value());
    assert(sess.current_difficulty > diff_after_first);
    assert(sess.current_target_id == 2);
    assert(sess.active_targets.size() == 3);

    // An in-flight share referencing targetId=0 meeting initial_target (diff 1024) must STILL be accepted
    assert(stratum_local::VardiffEngine::resolveShareTarget(sess, 0, initial_target, net_target).status ==
           stratum_local::ShareTargetStatus::ACCEPTED);

    std::cout << "  [✓] Consecutive flood step-ups retain earlier unpurged targetIds" << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << " Running Stratum Local Vardiff Unit Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    test_format_difficulty();
    test_format_hashrate();
    test_difficulty_conversions();
    test_initial_session_target();
    test_vardiff_retarget_step_up();
    test_vardiff_retarget_step_down();
    test_vardiff_dampening_and_cooldown();
    test_vardiff_deadband_stability();
    test_share_accounting_metrics();
    test_adaptive_ewma_statistics();
    test_target_id_resolution_and_purge();
    test_micro_miner_pool_vardiff();
    test_high_hashrate_pool_vardiff();
    test_vardiff_drought_decay_lifeline();
    test_flood_ceiling_for_declared_hashrate();
    test_drought_recovers_to_declared_hashrate();
    test_vardiff_rapid_flood_damping_and_hashrate_stability();
    test_mining_telemetry_ticker();
    test_network_target_clamp_and_difficulty_sync();
    test_consecutive_step_ups_retain_earlier_targets();

    std::cout << "========================================" << std::endl;
    std::cout << " 🎉 ALL VARDIFF UNIT TESTS PASSED!" << std::endl;
    std::cout << "========================================" << std::endl;
    return 0;
}
