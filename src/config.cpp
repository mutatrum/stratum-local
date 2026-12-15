#include "stratum-local/config.h"
#include "stratum-local/tag/stratum_tag.h"
#include "stratum-local/config_parser.h"
#include "stratum-local/common.h"
#include "stratum-local/job.h"
#include "stratum-local/compat/script_builder.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <cstdlib>
#include <thread>
#include <limits>
#include <vector>
#include <string>

namespace stratum_local {

// ==============================================================================
// 1. Bitcoin Address & Payout Math Helpers
// ==============================================================================

bool decode_bitcoin_address(const std::string& addr, std::vector<uint8_t>& script_pubkey, std::string& err_msg) {
    size_t start = addr.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        err_msg = "empty address";
        return false;
    }
    size_t end = addr.find_last_not_of(" \t\r\n");
    std::string clean = addr.substr(start, end - start + 1);

    uint8_t script_buf[MAX_SCRIPTPUBKEY_LEN];
    size_t script_len = 0;
    if (address_to_scriptpubkey(clean.c_str(), script_buf, &script_len) == 0 && script_len > 0) {
        script_pubkey.assign(script_buf, script_buf + script_len);
        return true;
    }

    err_msg = "unrecognized address format or bad checksum: " + clean;
    return false;
}

bool parse_payout_rule(const std::string& spec_str, PayoutRule& rule, std::string& err_msg) {
    size_t start = spec_str.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        err_msg = "empty payout rule";
        return false;
    }
    size_t end = spec_str.find_last_not_of(" \t\r\n");
    std::string trimmed = spec_str.substr(start, end - start + 1);

    size_t colon_pos = trimmed.find(':');
    std::string addr_part;
    std::string spec_part;

    if (colon_pos == std::string::npos) {
        addr_part = trimmed;
        spec_part = ""; // default 100%
    } else {
        addr_part = trimmed.substr(0, colon_pos);
        spec_part = trimmed.substr(colon_pos + 1);
        size_t as = addr_part.find_first_not_of(" \t\r\n");
        size_t ae = addr_part.find_last_not_of(" \t\r\n");
        addr_part = (as == std::string::npos) ? "" : addr_part.substr(as, ae - as + 1);

        size_t ss = spec_part.find_first_not_of(" \t\r\n");
        size_t se = spec_part.find_last_not_of(" \t\r\n");
        spec_part = (ss == std::string::npos) ? "" : spec_part.substr(ss, se - ss + 1);
    }

    rule.address = addr_part;
    if (!decode_bitcoin_address(addr_part, rule.script_pubkey, err_msg)) {
        return false;
    }

    if (spec_part.empty() || spec_part == "100%" || spec_part == "10000bps" || spec_part == "1000000ppm") {
        rule.type = PayoutType::BASIS_POINTS;
        rule.value = 10000; // 100%
        return true;
    }

    std::string lower_spec = spec_part;
    for (char& c : lower_spec) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    if (lower_spec.ends_with("bps")) {
        std::string num = lower_spec.substr(0, lower_spec.size() - 3);
        rule.type = PayoutType::BASIS_POINTS;
        rule.value = std::stoull(num);
        if (rule.value > 10000) {
            err_msg = "basis points cannot exceed 10000 (100%): " + spec_part;
            return false;
        }
        return true;
    }

    if (lower_spec.ends_with("ppm")) {
        std::string num = lower_spec.substr(0, lower_spec.size() - 3);
        rule.type = PayoutType::PPM;
        rule.value = std::stoull(num);
        if (rule.value > 1000000) {
            err_msg = "ppm cannot exceed 1000000 (100%): " + spec_part;
            return false;
        }
        return true;
    }

    if (lower_spec.ends_with("%")) {
        std::string num = lower_spec.substr(0, lower_spec.size() - 1);
        double pct = std::stod(num);
        if (pct < 0.0 || pct > 100.0) {
            err_msg = "percentage out of range [0, 100]: " + spec_part;
            return false;
        }
        rule.type = PayoutType::PPM;
        rule.value = static_cast<uint64_t>(std::round(pct * 10000.0));
        return true;
    }

    if (lower_spec.ends_with("sat") || lower_spec.ends_with("sats")) {
        size_t sat_pos = lower_spec.find("sat");
        std::string num = lower_spec.substr(0, sat_pos);
        rule.type = PayoutType::FIXED_SATS;
        rule.value = std::stoull(num);
        return true;
    }

    try {
        uint64_t val = std::stoull(lower_spec);
        if (val <= 10000) {
            rule.type = PayoutType::BASIS_POINTS;
            rule.value = val;
        } else {
            rule.type = PayoutType::FIXED_SATS;
            rule.value = val;
        }
        return true;
    } catch (...) {
        err_msg = "unrecognized payout spec: " + spec_part;
        return false;
    }
}

bool calculate_server_payouts(
    uint64_t total_block_reward,
    const std::vector<PayoutRule>& rules,
    ServerPayoutPlan& plan,
    std::string& err_msg
) {
    plan.server_txouts.clear();
    plan.total_server_sats = 0;
    plan.miner_remaining_sats = total_block_reward;

    if (rules.empty()) {
        return true;
    }

    // 1. First pass: fixed satoshis
    uint64_t fixed_sats_total = 0;
    for (const auto& r : rules) {
        if (r.type == PayoutType::FIXED_SATS) {
            fixed_sats_total += r.value;
        }
    }

    if (fixed_sats_total > total_block_reward) {
        err_msg = "fixed server payouts (" + std::to_string(fixed_sats_total) + " sats) exceed total block reward (" + std::to_string(total_block_reward) + " sats)";
        return false;
    }

    uint64_t remaining_for_pct = total_block_reward - fixed_sats_total;

    // 2. Sum up percentage rules normalized to PPM (100 bps = 10,000 ppm)
    uint64_t total_ppm = 0;
    int pct_rule_count = 0;
    int last_pct_idx = -1;

    for (size_t i = 0; i < rules.size(); ++i) {
        if (rules[i].type == PayoutType::BASIS_POINTS) {
            total_ppm += rules[i].value * 100;
            pct_rule_count++;
            last_pct_idx = static_cast<int>(i);
        } else if (rules[i].type == PayoutType::PPM) {
            total_ppm += rules[i].value;
            pct_rule_count++;
            last_pct_idx = static_cast<int>(i);
        }
    }

    if (total_ppm > 1000000) {
        err_msg = "total percentage payouts (" + std::to_string(total_ppm) + " ppm) exceed 100%";
        return false;
    }

    bool is_full_solo_payout = (total_ppm == 1000000);
    uint64_t allocated_pct_sats = 0;

    // 3. Compute satoshis for each output and construct standard TxOuts
    for (size_t i = 0; i < rules.size(); ++i) {
        const auto& r = rules[i];
        uint64_t sats = 0;

        if (r.type == PayoutType::FIXED_SATS) {
            sats = r.value;
        } else {
            uint64_t rule_ppm = (r.type == PayoutType::BASIS_POINTS) ? (r.value * 100) : r.value;
            if (is_full_solo_payout && static_cast<int>(i) == last_pct_idx) {
                // Last percentage rule absorbs any integer truncation remainder
                sats = remaining_for_pct - allocated_pct_sats;
            } else {
                // Use 128-bit integer to prevent overflow
                __extension__ typedef unsigned __int128 uint128_t;
                uint128_t product = static_cast<uint128_t>(remaining_for_pct) * rule_ppm;
                sats = static_cast<uint64_t>(product / 1000000);
                allocated_pct_sats += sats;
            }
        }

        // Dust threshold check matching is_standard_payout_script (330 for P2WPKH/P2WSH/P2TR, 546 for P2PKH/P2SH)
        const bool is_witness_v0_or_v1 =
            (r.script_pubkey.size() == 22 && r.script_pubkey[0] == 0x00 && r.script_pubkey[1] == 0x14) ||
            (r.script_pubkey.size() == 34 && (r.script_pubkey[0] == 0x00 || r.script_pubkey[0] == 0x51) && r.script_pubkey[1] == 0x20);
        uint64_t dust_limit = is_witness_v0_or_v1 ? 330 : 546;
        if (sats < dust_limit) {
            err_msg = "payout for address " + r.address + " (" + std::to_string(sats) + " sats) is below dust limit (" + std::to_string(dust_limit) + " sats)";
            return false;
        }

        // Serialize Bitcoin TxOut: [8 bytes amount LE] || [CompactSize spk_len] || [spk]
        std::vector<uint8_t> txout;
        txout.reserve(8 + 9 + r.script_pubkey.size());
        for (int b = 0; b < 8; ++b) {
            txout.push_back(static_cast<uint8_t>((sats >> (8 * b)) & 0xff));
        }
        write_compact_size(r.script_pubkey.size(), txout);
        txout.insert(txout.end(), r.script_pubkey.begin(), r.script_pubkey.end());

        plan.server_txouts.push_back(std::move(txout));
        plan.total_server_sats += sats;
    }

    if (plan.total_server_sats > total_block_reward) {
        err_msg = "total server payouts exceed block reward";
        return false;
    }

    plan.miner_remaining_sats = total_block_reward - plan.total_server_sats;
    return true;
}

void apply_server_policy(const ServerConfig& config, MiningJobData& job) {
    job.version_rolling_mask = config.version_rolling_mask;

    append_open_mode_graffiti(job, config.graffiti);
    if (!config.payouts.empty()) {
        ServerPayoutPlan plan;
        std::string err;
        uint64_t total_sats = (job.total_sats > 0) ? job.total_sats : job.unallocated_sats;
        if (calculate_server_payouts(total_sats, config.payouts, plan, err)) {
            if (static_cast<uint64_t>(job.template_vout_count) + plan.server_txouts.size() > UINT16_MAX) {
                SL_LOG_ERROR("[PAYOUT] server payout count (" << plan.server_txouts.size()
                             << ") overflows UInt16 templateVoutCount");
            } else {
                std::vector<uint8_t> combined_vouts;
                for (const auto& txout : plan.server_txouts) {
                    combined_vouts.insert(combined_vouts.end(), txout.begin(), txout.end());
                }
                combined_vouts.insert(combined_vouts.end(), job.template_vouts.begin(), job.template_vouts.end());
                job.template_vouts = std::move(combined_vouts);
                job.template_vout_count += static_cast<uint16_t>(plan.server_txouts.size());
                job.unallocated_sats = plan.miner_remaining_sats;
            }
        } else {
            SL_LOG_ERROR("[PAYOUT] " << err);
        }
    }

    // Graffiti budget is a global bound for the broadcast-identical job. Reserve
    // the worst-case minerExtranonce width rather than the prefix of one session.
    if (job.script_sig_len > 0) {
        job.graffiti_budget = 0;
    } else {
        size_t fixed_sig_len = job.script_sig_head.size()
                             + MAX_MINER_EXTRANONCE_LEN
                             + job.template_graffiti.size()
                             + job.script_sig_tail.size();
        size_t max_headroom = (fixed_sig_len < MAX_SCRIPTSIG_LEN) ? (MAX_SCRIPTSIG_LEN - fixed_sig_len) : 0;
        if (max_headroom < job.graffiti_budget) {
            job.graffiti_budget = static_cast<uint8_t>(max_headroom);
        }
    }

    if (!config.graffiti.empty() || !config.payouts.empty()) {
        auto base_cb = assemble_legacy_coinbase(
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
        const std::span<const uint8_t> witness_reserved = job.root_context.has_value()
            ? std::span<const uint8_t>(job.root_context->witness_reserved)
            : std::span<const uint8_t>{};
        size_t base_weight = compute_coinbase_weight(base_cb.size(), witness_reserved);
        uint32_t ceiling = (job.root_context.has_value() && job.root_context->max_coinbase_weight > 0)
            ? job.root_context->max_coinbase_weight
            : DEFAULT_BLOCK_RESERVED_WEIGHT - kCoinbaseEnvelopeWeightWu;
        job.coinbase_weight_budget = (ceiling > base_weight) ? static_cast<uint32_t>(ceiling - base_weight) : 0;
    }
}

namespace {

bool parse_router_upstream_spec(const std::string& spec, RouterUpstreamConfig& upstream,
                                bool& weight_specified, std::string& err_msg) {
    upstream = RouterUpstreamConfig{};
    weight_specified = false;

    std::istringstream stream(spec);
    std::vector<std::string> tokens;
    for (std::string token; stream >> token;) {
        tokens.push_back(std::move(token));
    }
    if (tokens.empty()) {
        err_msg = "empty upstream spec";
        return false;
    }

    // Catch the retired `<prefix>=<endpoint>` route syntax with a useful message.
    // An '=' after '://' belongs to the URI (for example ?ca=/path/to/ca.crt).
    const auto& endpoint_token = tokens.front();
    auto eq_pos = endpoint_token.find('=');
    auto scheme_pos = endpoint_token.find("://");
    if (eq_pos != std::string::npos &&
        (scheme_pos == std::string::npos || eq_pos < scheme_pos)) {
        err_msg = "route prefix syntax was removed; use `upstream=<endpoint> weight=<n>`: " + spec;
        return false;
    }
    if (endpoint_token.rfind("tag:", 0) == 0) {
        err_msg = "tag routing was removed; use `upstream=<endpoint> weight=<n>`: " + spec;
        return false;
    }
    upstream.endpoint = Endpoint::parse(endpoint_token);

    for (size_t i = 1; i < tokens.size(); ++i) {
        const auto& token = tokens[i];
        if (token.rfind("weight=", 0) == 0) {
            if (weight_specified) {
                err_msg = "duplicate weight in upstream spec: " + spec;
                return false;
            }
            std::string weight_text = token.substr(7);
            size_t consumed = 0;
            try {
                upstream.weight = std::stod(weight_text, &consumed);
            } catch (...) {
                err_msg = "invalid weight in upstream spec: " + spec;
                return false;
            }
            if (consumed != weight_text.size() || !std::isfinite(upstream.weight) || upstream.weight <= 0.0) {
                err_msg = "invalid weight in upstream spec: " + spec + " (must be > 0)";
                return false;
            }
            weight_specified = true;
        } else {
            err_msg = "unknown upstream attribute: " + token + " (expected weight=<n>)";
            return false;
        }
    }
    return true;
}

struct RouterParseState {
    bool cli_routes_set{false};
    bool select_reward{false};
    bool has_weight{false};
    bool last_upstream_from_cli{false};
};

// ==============================================================================
// 3. Parameter Handling Engine (Domain Semantics)
// ==============================================================================

static bool apply_log_level_alias(const std::string& key, const std::string& val, LogLevel& log_level) {
    if (key == "debug" || key == "v" || key == "verbose") {
        bool b = false;
        if (parse_bool_val(val, b)) {
            if (b) log_level = LogLevel::DEBUG;
        } else {
            log_level = LogLevel::DEBUG;
        }
        return true;
    }
    if (key == "q" || key == "quiet") {
        log_level = LogLevel::WARN;
        return true;
    }
    if (key == "trace") {
        log_level = LogLevel::TRACE;
        return true;
    }
    return false;
}

enum class CommonParamResult {
    UNHANDLED,
    OK,
    ERROR,
};

CommonParamResult handle_common_param(
    VardiffConfig& vardiff,
    uint32_t& timeout_sec,
    std::string& user_agent,
    uint32_t& magic,
    LogLevel& log_level,
    const ConfigEntry& entry,
    std::string& err_msg,
    std::string* identity = nullptr,
    std::string* server_agent = nullptr,
    std::string* graffiti = nullptr,
    uint32_t* upstream_timeout = nullptr,
    std::string* stats_file = nullptr) {

    const auto& key = entry.key;
    const auto& val = entry.val;

    if (key == "magic") {
        parse_magic(val, magic);
        return CommonParamResult::OK;
    } else if (key == "serveridentity" || key == "identity") {
        if (identity) {
            *identity = val;
            return CommonParamResult::OK;
        }
    } else if (key == "serveragent") {
        if (server_agent) {
            *server_agent = val;
            return CommonParamResult::OK;
        }
    } else if (key == "graffiti") {
        if (graffiti) {
            if (val.size() > MAX_GRAFFITI_LEN) {
                err_msg = "graffiti (" + std::to_string(val.size())
                    + " bytes) exceeds maximum " + std::to_string(MAX_GRAFFITI_LEN)
                    + "-byte coinbase scriptSig capacity";
                if (entry.lineno > 0) {
                    err_msg = "config file line " + std::to_string(entry.lineno) + ": " + err_msg;
                }
                return CommonParamResult::ERROR;
            }
            *graffiti = val;
            return CommonParamResult::OK;
        }
    } else if (key == "statsfile") {
        if (stats_file) {
            *stats_file = val;
            return CommonParamResult::OK;
        }
    } else if (key == "targetinterval") {
        try { vardiff.target_share_interval_s = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "retargetinterval") {
        try { vardiff.retarget_interval_s = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "vardifftrigger") {
        try { vardiff.vardiff_trigger_interval_s = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "mindiff") {
        try { vardiff.min_difficulty = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "maxdiff") {
        try { vardiff.max_difficulty = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "initialdiff") {
        try { vardiff.initial_difficulty = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "dampening") {
        try { vardiff.dampening_factor = std::stod(val); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "timeout") {
        try { timeout_sec = static_cast<uint32_t>(std::stoul(val)); } catch (...) {}
        return CommonParamResult::OK;
    } else if (key == "upstreamtimeout") {
        if (upstream_timeout) {
            auto parsed = parse_uint32(val, true);
            if (!parsed) {
                err_msg = "invalid upstream-timeout: " + val;
                if (entry.lineno > 0) {
                    err_msg = "config file line " + std::to_string(entry.lineno) + ": " + err_msg;
                }
                return CommonParamResult::ERROR;
            }
            *upstream_timeout = *parsed;
            return CommonParamResult::OK;
        }
    } else if (key == "useragent") {
        user_agent = val;
        return CommonParamResult::OK;
    } else if (key == "loglevel") {
        log_level = parse_log_level(val);
        return CommonParamResult::OK;
    } else if (apply_log_level_alias(key, val, log_level)) {
        return CommonParamResult::OK;
    }
    return CommonParamResult::UNHANDLED;
}

bool parse_version_mask(const std::string& val, uint32_t& out_mask, std::string& err_msg) {
    if (trim(val).empty()) {
        err_msg = "empty version mask";
        return false;
    }

    auto parsed = parse_uint32(val, true);
    if (!parsed) {
        err_msg = "invalid version mask: " + val;
        return false;
    }

    uint32_t mask = *parsed;
    if (mask == 0) {
        err_msg = "version mask must be non-zero (BIP 323 default: 0x1fffffe0)";
        return false;
    }
    if ((mask & 0xE0000000u) != 0) {
        err_msg = "version mask must not include BIP 9 top bits 29-31 (0xE0000000)";
        return false;
    }
    out_mask = mask;
    return true;
}

bool handle_server_param(
    ServerConfig& config,
    const ConfigEntry& entry,
    std::string& err_msg) {

    const auto& sec = entry.section;
    const auto& key = entry.key;
    const auto& val = entry.val;
    const int lineno = entry.lineno;

    // Filter non-server sections in multi-section configs
    if (!sec.empty() && sec != "server" && sec != "common" &&
        sec != "http" && sec != "multicast" && sec != "ipc" &&
        sec != "payouts" && sec != "mining") {
        return true;
    }

    auto common_res = handle_common_param(
        config.vardiff, config.inactivity_timeout_seconds,
        config.user_agent, config.magic,
        config.log_level, entry, err_msg, &config.identity,
        &config.server_agent, &config.graffiti, nullptr, &config.stats_file);
    if (common_res != CommonParamResult::UNHANDLED) {
        return common_res == CommonParamResult::OK;
    }

    if (key == "listen" || key == "l") {
        const bool from_cli = entry.lineno == 0;
        if (!config.listen_configured || (from_cli && !config.listen_cli_configured)) {
            config.listen_endpoints.clear();
            config.listen_configured = true;
            config.listen_cli_configured = from_cli;
        }
        if (!val.empty()) {
            config.listen_endpoints.push_back(Endpoint::parse(val, 3332, "0.0.0.0"));
        }
    } else if (key == "port") {
        if (sec == "multicast" || sec == "mcast") {
            config.mcast_port = static_cast<uint16_t>(std::stoi(val));
        } else if (sec == "http") {
            config.http_port = static_cast<uint16_t>(std::stoi(val));
        }
    } else if (key == "ipcsocket") {
        config.socket_path = val;
    } else if (key == "payout") {
        if (lineno == 0 && !config.payout_cli_configured) {
            config.payouts.clear();
            config.payout_cli_configured = true;
        }
        PayoutRule rule;
        if (!parse_payout_rule(val, rule, err_msg)) {
            if (lineno > 0) err_msg = "config file line " + std::to_string(lineno) + ": " + err_msg;
            return false;
        }
        config.payouts.push_back(std::move(rule));
    } else if (key == "valcachesize") {
        config.val_cache_size = static_cast<size_t>(std::stoul(val));
    } else if (key == "templateinterval") {
        try {
            double ti = std::stod(val);
            if (ti >= 5.0 && ti <= 60.0) {
                config.template_interval_s = ti;
            } else {
                err_msg = "template-interval must be between 5.0 and 60.0 seconds: " + val;
                return false;
            }
        } catch (...) {
            err_msg = "invalid template-interval: " + val;
            return false;
        }
    } else if (key == "feethreshold") {
        try {
            int64_t ft = std::stoll(val);
            config.fee_threshold = (ft <= 0) ? std::numeric_limits<int64_t>::max() : ft;
        } catch (...) {
            err_msg = "invalid fee-threshold: " + val;
            return false;
        }
    } else if (key == "workers") {
        std::string v = trim(val);
        if (v == "auto" || v == "0") {
            config.workers = std::max(1u, std::thread::hardware_concurrency());
        } else {
            uint32_t w = static_cast<uint32_t>(std::stoul(v));
            if (w >= 1 && w <= 256) config.workers = w;
        }
    } else if (key == "blockreservedweightmax") {
        try {
            uint64_t rw = std::stoull(val);
            if (rw < MIN_BLOCK_RESERVED_WEIGHT || rw > MAX_BLOCK_RESERVED_WEIGHT) {
                if (lineno > 0) {
                    err_msg = "config file line " + std::to_string(lineno) + ": block-reserved-weight-max (" + std::to_string(rw) + ") must be between 2000 and 4000000 weight units";
                } else {
                    err_msg = "block-reserved-weight-max (" + std::to_string(rw) + ") must be between 2000 and 4000000 weight units";
                }
                return false;
            }
            config.block_reserved_weight_max = static_cast<uint32_t>(rw);
        } catch (...) {
            if (lineno > 0) {
                err_msg = "config file line " + std::to_string(lineno) + ": invalid block-reserved-weight-max: " + val;
            } else {
                err_msg = "invalid block-reserved-weight-max: " + val;
            }
            return false;
        }
    } else if (key == "versionmask" || key == "versionrollingmask") {
        uint32_t mask = 0;
        if (!parse_version_mask(val, mask, err_msg)) {
            if (lineno > 0) err_msg = "config file line " + std::to_string(lineno) + ": " + err_msg;
            return false;
        }
        config.version_rolling_mask = mask;
    } else if (key == "allowunallocated") {
        parse_bool_val(val, config.allow_unallocated);
    } else if (key == "allownonstandardpayouts" || key == "allownonstandard" || key == "allowcustompayouts") {
        parse_bool_val(val, config.allow_non_standard_payouts);
    } else if (key == "maxhashrate") {
        uint64_t rate = 0;
        std::string parse_err;
        if (parse_hashrate(val, rate, parse_err)) {
            config.max_hashrate = rate;
        } else {
            try { config.max_hashrate = std::stoull(val); } catch (...) {}
        }
    } else if (key == "mcast" || (sec == "multicast" && key == "enable")) {
        parse_bool_val(val, config.enable_multicast);
    } else if (key == "mcastgroup" || (sec == "multicast" && key == "group")) {
        auto c = val.rfind(':');
        if (c != std::string::npos) {
            config.mcast_group = val.substr(0, c);
            config.mcast_port = static_cast<uint16_t>(std::stoi(val.substr(c + 1)));
        } else {
            config.mcast_group = val;
        }
        config.enable_multicast = true;
    } else if (key == "mcastport") {
        config.mcast_port = static_cast<uint16_t>(std::stoi(val));
    } else if (key == "mcastttl" || (sec == "multicast" && key == "ttl")) {
        config.mcast_ttl = static_cast<uint8_t>(std::stoi(val));
    } else if (key == "httpport") {
        config.http_port = static_cast<uint16_t>(std::stoi(val));
    } else if (key == "acceptshares") {
        parse_bool_val(val, config.accept_shares);
    } else if (key == "allowedorigins") {
        std::stringstream ss(val);
        std::string item;
        while (std::getline(ss, item, ',')) {
            std::string it = trim(item);
            if (!it.empty()) config.allowed_origins.push_back(it);
        }
    }
    return true;
}

bool handle_router_param(
    RouterConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    RouterParseState& state,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"router"}, is_dedicated)) return true;

    auto common_res = handle_common_param(
        config.vardiff, config.inactivity_timeout_seconds, config.user_agent,
        config.magic, config.log_level, entry, err_msg, &config.identity,
        &config.server_agent, &config.graffiti, &config.upstream_timeout_seconds,
        &config.stats_file);
    if (common_res != CommonParamResult::UNHANDLED) {
        return common_res == CommonParamResult::OK;
    }

    const auto& key = entry.key;
    const auto& val = entry.val;

    if (key == "upstream" || key == "u") {
        if (!state.cli_routes_set && entry.lineno == 0) {
            config.upstreams.clear();
            state.has_weight = false;
            state.cli_routes_set = true;
        }
        RouterUpstreamConfig upstream;
        bool weight_specified = false;
        if (!parse_router_upstream_spec(val, upstream, weight_specified, err_msg)) {
            return false;
        }
        if (weight_specified) {
            state.has_weight = true;
        }
        config.upstreams.push_back(std::move(upstream));
        state.last_upstream_from_cli = (entry.lineno == 0);
    } else if (key == "weight" || key == "w") {
        if (entry.lineno != 0) {
            err_msg = "weight must be inline on the upstream line: upstream=<endpoint> weight=<n>";
            return false;
        }
        if (config.upstreams.empty() || !state.last_upstream_from_cli) {
            err_msg = "--weight must follow a CLI --upstream";
            return false;
        }
        size_t consumed = 0;
        double weight = 0.0;
        try {
            weight = std::stod(val, &consumed);
        } catch (...) {
            err_msg = "invalid weight: " + val;
            return false;
        }
        if (consumed != val.size() || !std::isfinite(weight) || weight <= 0.0) {
            err_msg = "invalid weight: " + val + " (must be > 0)";
            return false;
        }
        config.upstreams.back().weight = weight;
        state.has_weight = true;
    } else if (key == "select" || key == "s") {
        std::string selection = normalize_key(val);
        if (selection == "priority") {
            state.select_reward = false;
        } else if (selection == "reward" || selection == "highestreward") {
            state.select_reward = true;
        } else {
            err_msg = "unknown selection: " + val + " (expected: priority, reward)";
            return false;
        }
    } else if (key == "listen" || key == "l") {
        const bool from_cli = entry.lineno == 0;
        if (!config.listen_set || (from_cli && !config.listen_cli_set)) {
            config.listen_endpoints.clear();
            config.listen_set = true;
            config.listen_cli_set = from_cli;
        }
        if (!val.empty()) {
            config.listen_endpoints.push_back(Endpoint::parse(val, 3332, "0.0.0.0"));
        }
    } else if (key == "policy" || key == "p") {
        err_msg = "policy was removed; use select=priority|reward and weight= on upstreams";
        return false;
    } else if (key == "route" || key == "r") {
        err_msg = "route was removed; use upstream=<endpoint> weight=<n>";
        return false;
    } else if (key == "fallback") {
        err_msg = "fallback was removed with tag routing";
        return false;
    } else if (key == "tag") {
        err_msg = "tag routing was removed";
        return false;
    } else if (key == "allownonstandardpayouts" || key == "allownonstandard" || key == "allowcustompayouts") {
        parse_bool_val(val, config.allow_non_standard_payouts);
    } else if (key == "reuseport") {
        parse_bool_val(val, config.reuse_port);
    } else if (key == "chainguard") {
        if (!parse_bool_val(val, config.chain_guard)) {
            err_msg = "invalid chain-guard value: " + val + " (expected boolean)";
            return false;
        }
    } else if (key == "minnetworkdiff" || key == "minnetworkdifficulty") {
        size_t consumed = 0;
        double diff = 0.0;
        try {
            diff = std::stod(val, &consumed);
        } catch (...) {
            err_msg = "invalid min-network-diff: " + val;
            return false;
        }
        if (consumed != val.size() || !std::isfinite(diff) || diff < 0.0) {
            err_msg = "invalid min-network-diff: " + val + " (must be >= 0)";
            return false;
        }
        config.min_network_difficulty = diff;
    }
    return true;
}

bool handle_pool_param(
    PoolConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"pool"}, is_dedicated)) return true;

    auto common_res = handle_common_param(
        config.vardiff, config.inactivity_timeout_seconds, config.user_agent,
        config.magic, config.log_level, entry, err_msg, &config.identity,
        &config.server_agent, &config.graffiti, &config.upstream_timeout_seconds,
        &config.stats_file);
    if (common_res != CommonParamResult::UNHANDLED) {
        if (common_res == CommonParamResult::OK) {
            config.vardiff_min_diff = config.vardiff.min_difficulty;
            return true;
        }
        return false;
    }

    const auto& key = entry.key;
    const auto& val = entry.val;

    if (key == "upstream" || key == "u") {
        config.upstream_endpoint = Endpoint::parse(val);
        config.upstream_set = true;
    } else if (key == "listen" || key == "l") {
        config.listen_endpoint = Endpoint::parse(val, 3333, "0.0.0.0");
        config.listen_set = true;
    } else if (key == "accounting" || key == "mode" || key == "pplnsmode") {
        auto parsed = parse_accounting_mode(normalize_key(val));
        if (!parsed) {
            err_msg = "unknown accounting mode: " + val + " (expected: ema, fifo, prop)";
            return false;
        }
        config.pplns.mode = *parsed;
    } else if (key == "windowmultiplier" || key == "multiplier") {
        try {
            config.pplns.window_multiplier = std::stod(val);
        } catch (...) {
            err_msg = "invalid window-multiplier: " + val;
            return false;
        }
    } else if (key == "windowdiff") {
        try { config.pplns.window_total_difficulty = std::stod(val); } catch (...) {
            err_msg = "invalid window-diff: " + val;
            return false;
        }
    } else if (key == "statefile" || key == "state" || key == "statefilepath") {
        config.state_file_path = val;
        config.pplns.state_file_path = val;
    } else if (key == "resetstate") {
        // Command-line only: a persisted true would reset on every start.
        if (entry.lineno == 0) {
            config.reset_state = true;
        }
    } else if (key == "fee") {
        try { config.pplns.pool_fee_percent = std::stod(val); } catch (...) {}
    } else if (key == "feeaddress") {
        config.pplns.pool_fee_address = val;
    } else if (key == "fallbackaddress") {
        config.pplns.fallback_address = val;
    } else if (key == "allownonstandardpayouts" || key == "allownonstandard" || key == "allowcustompayouts") {
        parse_bool_val(val, config.allow_non_standard_payouts);
    } else if (key == "allowmultioutputshares" || key == "allowmultioutputs") {
        parse_bool_val(val, config.allow_multi_output_shares);
    }
    return true;
}

bool handle_tag_param(
    TagConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"tag"}, is_dedicated)) return true;

    auto common_res = handle_common_param(
        config.vardiff, config.inactivity_timeout_seconds, config.user_agent,
        config.magic, config.log_level, entry, err_msg, &config.identity,
        &config.server_agent, &config.graffiti, &config.upstream_timeout_seconds,
        &config.stats_file);
    if (common_res != CommonParamResult::UNHANDLED) {
        return common_res == CommonParamResult::OK;
    }

    const auto& key = entry.key;
    const auto& val = entry.val;
    const int lineno = entry.lineno;

    auto maybe_clear_ini_payloads = [&]() {
        if (lineno == 0 && !config.payloads_cli_set) {
            config.payloads.clear();
            config.payloads_cli_set = true;
        }
    };

    if (key == "upstream" || key == "u") {
        config.upstream_endpoint = Endpoint::parse(val, 3332, "127.0.0.1");
        config.upstream_set = true;
    } else if (key == "listen" || key == "l") {
        config.listen_endpoint = Endpoint::parse(val, 3334, "0.0.0.0");
        config.listen_set = true;
    } else if (key == "text" || key == "t") {
        maybe_clear_ini_payloads();
        config.payloads.emplace_back(val.begin(), val.end());
    } else if (key == "hex" || key == "x") {
        maybe_clear_ini_payloads();
        std::string h = trim(val);
        if (h.size() >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) {
            h.erase(0, 2);
        }
        if ((h.size() % 2) != 0) {
            err_msg = "hex payload must have an even number of hex digits: " + val;
            if (lineno > 0) err_msg = "config file line " + std::to_string(lineno) + ": " + err_msg;
            return false;
        }
        for (char c : h) {
            if (!std::isxdigit(static_cast<unsigned char>(c))) {
                err_msg = "invalid hex payload: " + val;
                if (lineno > 0) err_msg = "config file line " + std::to_string(lineno) + ": " + err_msg;
                return false;
            }
        }
        config.payloads.push_back(h.empty() ? std::vector<uint8_t>{} : from_hex(h));
    } else if (key == "file" || key == "f" || key == "payloadfile") {
        config.payload_file = val;
    } else if (key == "pollinterval" || key == "pollintervalms" || key == "pollms") {
        try {
            uint64_t ms = std::stoull(val);
            if (ms < 50 || ms > 3600000) {
                err_msg = "poll-interval-ms must be between 50 and 3600000: " + val;
                return false;
            }
            config.poll_interval_ms = static_cast<uint32_t>(ms);
        } catch (...) {
            err_msg = "invalid poll-interval-ms: " + val;
            return false;
        }
    } else if (key == "allownonstandardpayouts" || key == "allownonstandard" || key == "allowcustompayouts") {
        parse_bool_val(val, config.allow_non_standard_payouts);
    } else if (key == "reuseport") {
        parse_bool_val(val, config.reuse_port);
    }
    return true;
}

bool handle_sv1_listener_param(
    Sv1DownstreamConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"sv1listener", "sv1-listener"}, is_dedicated)) return true;

    auto common_res = handle_common_param(
        config.vardiff, config.inactivity_timeout_seconds, config.user_agent,
        config.magic, config.log_level, entry, err_msg, &config.identity,
        nullptr, &config.graffiti, &config.upstream_timeout_seconds);
    if (common_res != CommonParamResult::UNHANDLED) {
        if (common_res == CommonParamResult::OK) {
            config.initial_difficulty = config.vardiff.initial_difficulty;
            return true;
        }
        return false;
    }

    const auto& key = entry.key;
    const auto& val = entry.val;

    if (key == "upstream" || key == "u") {
        config.upstream = val;
        config.upstream_endpoint = Endpoint::parse(val, 3332, "127.0.0.1");
        config.upstream_set = true;
    } else if (key == "listen" || key == "l") {
        config.listen_endpoint = Endpoint::parse(val, 3333, "0.0.0.0");
    } else if (key == "extranonce2size" || key == "extranonce2-size") {
        config.extranonce2_size = static_cast<uint8_t>(std::stoi(val));
    } else if (key == "payout" || key == "payout-address" || key == "payoutaddress") {
        uint8_t script_buf[MAX_SCRIPTPUBKEY_LEN];
        size_t script_len = 0;
        if (address_to_scriptpubkey(val.c_str(), script_buf, &script_len) != 0 || script_len == 0) {
            err_msg = "invalid payout address: " + val;
            return false;
        }
        config.payout = val;
    } else if (key == "versionmask" || key == "versionrollingmask") {
        uint32_t mask = 0;
        if (!parse_version_mask(val, mask, err_msg)) {
            if (entry.lineno > 0) err_msg = "config file line " + std::to_string(entry.lineno) + ": " + err_msg;
            return false;
        }
        config.version_rolling_mask = mask;
    } else if (key == "reuseport") {
        parse_bool_val(val, config.reuse_port);
    }
    return true;
}

bool handle_sv1_upstream_param(
    Sv1UpstreamConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"sv1upstream", "sv1-upstream"}, is_dedicated)) return true;

    uint32_t dummy_inactivity = 0;
    uint32_t dummy_magic = 0;
    auto common_res = handle_common_param(
        config.vardiff, dummy_inactivity, config.user, dummy_magic,
        config.log_level, entry, err_msg, &config.identity, &config.server_agent,
        nullptr, &config.upstream_timeout_seconds);
    if (common_res != CommonParamResult::UNHANDLED) {
        return common_res == CommonParamResult::OK;
    }

    const auto& key = entry.key;
    const auto& val = entry.val;

    if (key == "pool" || key == "upstream" || key == "u") {
        config.upstream = val;
        config.upstream_endpoint = Endpoint::parse(val, 3333, "127.0.0.1");
    } else if (key == "listen" || key == "l") {
        config.listen_endpoint = Endpoint::parse(val, 3332, "0.0.0.0");
        config.listen_set = true;
    } else if (key == "user") {
        config.user = val;
    } else if (key == "pass") {
        config.pass = val;
    } else if (key == "versionmask" || key == "versionrollingmask") {
        uint32_t mask = 0;
        if (!parse_version_mask(val, mask, err_msg)) {
            if (entry.lineno > 0) err_msg = "config file line " + std::to_string(entry.lineno) + ": " + err_msg;
            return false;
        }
        config.version_rolling_mask = mask;
    }
    return true;
}

bool handle_observer_param(
    ObserverConfig& config,
    const ConfigEntry& entry,
    bool is_dedicated,
    std::string& err_msg) {

    if (!section_matches(entry.section, {"observer"}, is_dedicated)) return true;

    const auto& key = entry.key;
    const auto& val = entry.val;

    VardiffConfig dummy_vardiff;
    uint32_t dummy_timeout = 0;
    std::string dummy_user_agent;
    std::string dummy_server_agent;
    auto common_res = handle_common_param(
        dummy_vardiff, dummy_timeout, dummy_user_agent,
        config.magic, config.log_level, entry, err_msg, &config.identity,
        &dummy_server_agent, nullptr, &config.upstream_timeout_seconds);
    if (common_res != CommonParamResult::UNHANDLED) {
        return common_res == CommonParamResult::OK;
    }

    if (key == "upstream" || key == "u") {
        config.upstream_endpoint = Endpoint::parse(val, 3332, "127.0.0.1");
        config.upstream_host = config.upstream_endpoint.host_or_path;
        config.upstream_port = config.upstream_endpoint.port;
        config.upstream_set = true;
    } else if (key == "listen" || key == "l") {
        config.listen_endpoint = Endpoint::parse(val, 8080, "0.0.0.0");
    } else if (key == "acceptshares") {
        parse_bool_val(val, config.accept_shares);
    } else if (key == "allowedorigins") {
        std::stringstream ss(val);
        std::string item;
        while (std::getline(ss, item, ',')) {
            std::string it = trim(item);
            if (!it.empty()) config.allowed_origins.push_back(it);
        }
    } else if (key == "reuseport") {
        parse_bool_val(val, config.reuse_port);
    }
    return true;
}

} // anonymous namespace

// ==============================================================================
// 4. Public Configuration Loaders
// ==============================================================================

template <typename ParamHandler>
static bool load_component_config_impl(
    int argc,
    char* argv[],
    const char* default_conf_filename,
    const char* help_message,
    std::string& out_config_file_path,
    std::string& err_msg,
    ParamHandler&& param_handler) {

    std::vector<ConfigEntry> cli_entries;
    std::string conf_path;
    bool conf_explicit = false;
    bool help_requested = false;

    parse_cli_args(argc, argv, cli_entries, conf_path, conf_explicit, help_requested);

    if (help_requested) {
        std::cout << help_message;
        err_msg = "help";
        return false;
    }

    bool is_explicit = conf_explicit;
    std::string final_conf = find_config_path(default_conf_filename, conf_path, is_explicit);
    bool is_dedicated = !is_shared_file(final_conf);

    if (!final_conf.empty()) {
        std::vector<ConfigEntry> ini_entries;
        if (!parse_ini_file(final_conf, ini_entries, err_msg)) {
            if (is_explicit) return false;
        } else {
            out_config_file_path = final_conf;
            for (const auto& entry : ini_entries) {
                if (entry.section == "common") {
                    if (!param_handler(entry, is_dedicated, err_msg)) return false;
                }
            }
            for (const auto& entry : ini_entries) {
                if (entry.section != "common") {
                    if (!param_handler(entry, is_dedicated, err_msg)) return false;
                }
            }
        }
    }

    for (const auto& entry : cli_entries) {
        if (!param_handler(entry, is_dedicated, err_msg)) {
            return false;
        }
    }
    return true;
}

static constexpr const char* SERVER_HELP_TEXT =
    "Usage: sl-server [options]\n"
    "\n"
    "Stratum Local Mining Server & Multiprocess Bitcoin Core Companion\n"
    "\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl.conf,\n"
    "                                ~/.sl/sl.conf,\n"
    "                                /etc/sl/sl.conf,\n"
    "                                /etc/sl.conf)\n"
    "\n"
    "Network Selection:\n"
    "  --magic <hex|dec>            4-byte Bitcoin P2P network magic (default: 0xD9B4BEF9 mainnet)\n"
    "\n"
    "Server Options:\n"
    "  -l, --listen <endpoint>      Listener endpoint, repeatable (default: tcp://0.0.0.0:3332;\n"
    "                               use tcp:// or unix://)\n"
    "  --ipcsocket <path>           Path to bitcoind mining:ipc socket (default: /run/bitcoind/mining.sock)\n"
    "  --payout <address[:spec]>    Server payout rule (repeatable, e.g. bc1q...:100bps, bc1q...:50000sat)\n"
    "  --allow-unallocated          Allow shares leaving unallocated block rewards (default: false)\n"
    "  --allow-non-standard-payouts Allow non-standard miner payout scripts (default: false, standard scripts only)\n"
    "  --identity, --server-identity <name> Server/node logical identity for registration and logging\n"
    "  --server-agent <string>      Server software banner string (default: sl-server/" STRATUM_LOCAL_VERSION ")\n"
    "  --val-cache-size <count>     Maximum number of validated payout scripts to cache (default: 1000)\n"
    "  --graffiti <text>            Server graffiti text appended to scriptSig prefix\n"
    "  --workers <count>            Number of reactor worker threads (default: 1, 0 for auto)\n"
    "  --block-reserved-weight-max <wu> Coinbase weight reservation ceiling in WU (default: 8000, min: 2000)\n"
    "  --version-mask <mask>        Allowed nVersion rolling bits, hex or dec (default: 0x1fffffe0)\n"
    "  --template-interval <sec>    Cadence in seconds to refresh templates and reset miner watchdogs (default: 25.0s, range: 5.0..60.0s, expiry: max(120s, 3x))\n"
    "  --fee-threshold <sats>       Mempool fee increase in sats to trigger template update (default: 50000, 0 to disable)\n"
    "\n"
    "Mining Difficulty & Policy:\n"
    "  --target-interval <sec>      Target share submission cadence for vardiff (default: 10.0s)\n"
    "  --retarget-interval <sec>    Minimum interval (cooldown) between retargets (default: 30.0s)\n"
    "  --vardiff-trigger <sec>      Silence interval before triggering vardiff step-down (default: 60.0s)\n"
    "  --min-diff <d>               Minimum allowed difficulty & valid PoW cutoff (default: 1.0)\n"
    "  --initial-diff <d>           Initial difficulty for miners without declared nominal hashrate (default: 1.0)\n"
    "  --max-hashrate <rate>        Maximum allowed worker hashrate cap (e.g. 5TH, 500GH, default: 0=unlimited)\n"
    "  --max-diff <d>               Maximum allowed difficulty ceiling in vardiff (default: 1e15)\n"
    "  --timeout <sec>              Worker inactivity timeout in seconds (default: 180s)\n"
    "\n"
    "UDP Multicast (BIP Section A.2):\n"
    "  --mcast                      Enable UDP multicast job distribution (default: disabled)\n"
    "  --no-mcast                   Disable UDP multicast job distribution\n"
    "  --mcast-group <ip[:port]>    Multicast group IP and optional port (default: 239.255.33.32:3332)\n"
    "  --mcast-ttl <ttl>            Multicast TTL (default: 1)\n"
    "\n"
    "Logging & Diagnostics:\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error, off (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_server_config(int argc, char* argv[], ServerConfig& config, std::string& err_msg) {
    return load_component_config_impl(
        argc, argv, "sl.conf", SERVER_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool, std::string& err) {
            return handle_server_param(config, entry, err);
        });
}

const char* router_mode_name(RouterMode mode) {
    switch (mode) {
        case RouterMode::PRIORITY: return "priority";
        case RouterMode::HIGHEST_REWARD: return "highest-reward";
        case RouterMode::WEIGHTED: return "weighted";
    }
    return "priority";
}

static constexpr const char* ROUTER_HELP_TEXT =
    "Usage: sl-router [options]\n\n"
    "Stratum Local Multi-Upstream Router (priority, reward, and weighted modes)\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-router.conf,\n"
    "                                ~/.sl/sl-router.conf,\n"
    "                                /etc/sl/sl-router.conf,\n"
    "                                /etc/sl-router.conf)\n\n"
    "Options:\n"
    "  -l, --listen <endpoint>      Downstream listener endpoint, repeatable (required)\n"
    "  --reuseport                  Enable SO_REUSEPORT on TCP listeners for multi-instance scaling (default: false)\n"
    "  -u, --upstream <spec>        Upstream endpoint (required), optionally followed by weight=<n>\n"
    "                               (repeatable; priority order; weights select weighted mode)\n"
    "  --weight <n>                 Weight for the preceding CLI --upstream (must be > 0)\n"
    "  --select <mode>              Selection: priority (default) or reward (highest reward)\n"
    "  --magic <hex|dec>            4-byte Bitcoin network magic (default: 0xD9B4BEF9)\n"
    "  --min-network-diff <d>       Minimum job network difficulty floor; lower-difficulty off-chain jobs are skipped (default: 0=disabled)\n"
    "  --no-chain-guard             Disable automatic >4x network difficulty drop guard for mixed-chain pools (default: enabled)\n"
    "  --identity, --server-identity <name> Router logical identity for registration and logging\n"
    "  --server-agent <string>      Server software banner string (default: sl-router/" STRATUM_LOCAL_VERSION ")\n"
    "  --user-agent <string>        Upstream client user agent\n"
    "  --timeout <sec>              Client inactivity timeout in seconds (default: 180s)\n"
    "  --upstream-timeout <sec>     Upstream read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --allow-non-standard-payouts Allow non-standard miner payout scripts (default: false, standard scripts only)\n"
    "  --graffiti <text>            Coinbase graffiti tag for open block templates\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_router_config(int argc, char* argv[], RouterConfig& config, std::string& err_msg) {
    RouterParseState state;
    bool loaded = load_component_config_impl(
        argc, argv, "sl-router.conf", ROUTER_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_router_param(config, entry, is_dedicated, state, err);
        });
    if (!loaded) {
        return false;
    }
    if (!config.listen_set) {
        err_msg = "router requires a --listen endpoint";
        return false;
    }
    if (config.upstreams.empty()) {
        err_msg = "router requires at least one --upstream endpoint";
        return false;
    }
    if (state.has_weight && state.select_reward) {
        err_msg = "select=reward cannot be combined with upstream weights";
        return false;
    }
    if (state.has_weight) {
        config.mode = RouterMode::WEIGHTED;
    } else if (state.select_reward) {
        config.mode = RouterMode::HIGHEST_REWARD;
    } else {
        config.mode = RouterMode::PRIORITY;
    }
    return true;
}

static constexpr const char* POOL_HELP_TEXT =
    "Usage: sl-pool [options]\n\n"
    "Stratum Local Micro-Pool PPLNS Reward Coordinator\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-pool.conf,\n"
    "                                ~/.sl/sl-pool.conf,\n"
    "                                /etc/sl/sl-pool.conf,\n"
    "                                /etc/sl-pool.conf)\n\n"
    "Options:\n"
    "  --listen <endpoint>          Downstream miner listener endpoint (required)\n"
    "  --upstream <endpoint>        Upstream template provider endpoint (required)\n"
    "  --accounting <mode>          Reward accounting mode: ema, fifo, prop (default: ema)\n"
    "  --window-multiplier <m>      Auto-scaling EMA window depth in share intervals (default: 720.0)\n"
    "  --window-diff <d>            PPLNS FIFO cumulative difficulty capacity (default: 10000.0)\n"
    "  --state-file <path>          On-disk JSON state persistence file path (saved on block/shutdown)\n"
    "  --reset-state                Start with an empty ledger when the state file is\n"
    "                               unreadable or was written by another accounting mode;\n"
    "                               the old file is renamed, not deleted\n"
    "  --fee <pct>                  Pool fee percentage (default: 0.0)\n"
    "  --fee-address <addr>         Bitcoin address for pool fee rewards\n"
    "  --fallback-address <addr>    Fallback address for 100% coinbase when window empty\n"
    "  --magic <hex|dec>            4-byte Bitcoin network magic (default: 0xD9B4BEF9)\n"
    "  --identity, --server-identity <name> Pool coordinator logical identity for registration and logging\n"
    "  --server-agent <string>      Server software banner string (default: sl-pool/" STRATUM_LOCAL_VERSION ")\n"
    "  --user-agent <string>        Upstream client user agent (default: sl-pool/" STRATUM_LOCAL_VERSION ")\n"
    "  --upstream-timeout <sec>     Upstream read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --allow-non-standard-payouts Allow non-standard miner payout scripts (default: false, standard scripts only)\n"
    "  --allow-multi-output-shares  Allow multiple/OP_RETURN miner outputs, unallocated sats, and\n"
    "                               unclamped coinbaseWeightNeed (default: false, single full-allocation output)\n"
    "  --graffiti <text>            Coinbase graffiti tag for open block templates\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_pool_config(int argc, char* argv[], PoolConfig& config, std::string& err_msg) {
    const bool loaded = load_component_config_impl(
        argc, argv, "sl-pool.conf", POOL_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_pool_param(config, entry, is_dedicated, err);
        });
    if (!loaded) return false;
    if (!config.listen_set) {
        err_msg = "pool requires a --listen endpoint";
        return false;
    }
    if (!config.upstream_set) {
        err_msg = "pool requires an --upstream endpoint";
        return false;
    }
    return true;
}

static constexpr const char* TAG_HELP_TEXT =
    "Usage: sl-tag [options]\n\n"
    "Stratum Local Coinbase OP_RETURN Injector\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-tag.conf,\n"
    "                                ~/.sl/sl-tag.conf,\n"
    "                                /etc/sl/sl-tag.conf,\n"
    "                                /etc/sl-tag.conf)\n\n"
    "Options:\n"
    "  -l, --listen <endpoint>      Downstream listener endpoint (required; e.g. tcp://0.0.0.0:3334)\n"
    "  --reuseport                  Enable SO_REUSEPORT on TCP listeners for multi-instance scaling (default: false)\n"
    "  -u, --upstream <endpoint>    Upstream template provider endpoint (required)\n"
    "  -t, --text <utf8>            UTF-8 OP_RETURN payload to inject (repeatable)\n"
    "  -x, --hex <hex>              Raw hex OP_RETURN payload to inject (repeatable)\n"
    "  -f, --file <path>            Watched file with dynamic payloads (one per line; prefix hex: for binary)\n"
    "  --poll-interval-ms <ms>      Poll interval for --file in milliseconds (default: 1000)\n"
    "  --allow-non-standard-payouts Permit OP_RETURN scripts larger than 83 bytes (default: false)\n"
    "  --magic <hex|dec>            4-byte Bitcoin network magic (default: 0xD9B4BEF9)\n"
    "  --identity, --server-identity <name> Logical identity for registration and logging (default: sl-tag)\n"
    "  --server-agent <string>      Server software banner string (default: sl-tag/" STRATUM_LOCAL_VERSION ")\n"
    "  --user-agent <string>        Upstream client user agent (default: sl-tag/" STRATUM_LOCAL_VERSION ")\n"
    "  --upstream-timeout <sec>     Upstream read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --graffiti <text>            Optional coinbase scriptSig graffiti tag for open templates\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_tag_config(int argc, char* argv[], TagConfig& config, std::string& err_msg) {
    const bool loaded = load_component_config_impl(
        argc, argv, "sl-tag.conf", TAG_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_tag_param(config, entry, is_dedicated, err);
        });
    if (!loaded) return false;
    if (!config.listen_set) {
        err_msg = "tag requires a --listen endpoint";
        return false;
    }
    if (!config.upstream_set) {
        err_msg = "tag requires an --upstream endpoint";
        return false;
    }
    for (const auto& payload : config.payloads) {
        std::vector<uint8_t> script;
        if (!build_op_return_script(payload, config.allow_non_standard_payouts, script, err_msg)) {
            return false;
        }
    }
    return true;
}

static constexpr const char* SV1_LISTENER_HELP_TEXT =
    "Usage: sl-sv1-listener [options]\n\n"
    "SV1 Listener (Legacy Miners -> Stratum Local)\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-sv1-listener.conf,\n"
    "                                ~/.sl/sl-sv1-listener.conf,\n"
    "                                /etc/sl/sl-sv1-listener.conf,\n"
    "                                /etc/sl-sv1-listener.conf)\n\n"
    "Options:\n"
    "  --upstream <endpoint>        sl-server upstream endpoint (required)\n"
    "  --listen <endpoint>          SV1 miner listener endpoint (default: tcp://0.0.0.0:3333)\n"
    "  --reuseport                  Enable SO_REUSEPORT on TCP listeners for multi-instance scaling (default: false)\n"
    "  --identity, --server-identity <name> SV1 listener logical identity for registration and logging\n"
    "  --payout <address>           Lock all SV1 payouts to this address (closed mode; default: open/derived from worker)\n"
    "  --extranonce2-size <bytes>   Extranonce2 byte size allocated to SV1 miners: 2 or 4 (default: 2)\n"
    "  --version-mask <mask>        Fallback nVersion rolling mask before the first job (default: 0x1fffffe0)\n"
    "  --initial-diff <d>           Initial difficulty for downstream miners (default: 1024.0)\n"
    "  --magic <hex|dec>            4-byte Bitcoin network magic (default: 0xD9B4BEF9)\n"
    "  --graffiti <text>            Coinbase graffiti tag for open block templates\n"
    "  --upstream-timeout <sec>     Upstream read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_sv1_listener_config(int argc, char* argv[], Sv1DownstreamConfig& config, std::string& err_msg) {
    const bool loaded = load_component_config_impl(
        argc, argv, "sl-sv1-listener.conf", SV1_LISTENER_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_sv1_listener_param(config, entry, is_dedicated, err);
        });
    if (!loaded) return false;
    if (!config.upstream_set) {
        err_msg = "sv1-listener requires an --upstream endpoint";
        return false;
    }
    return true;
}

static constexpr const char* SV1_UPSTREAM_HELP_TEXT =
    "Usage: sl-sv1-upstream [options]\n\n"
    "SV1 Upstream (Stratum Local Miners -> Legacy SV1 Pool)\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-sv1-upstream.conf,\n"
    "                                ~/.sl/sl-sv1-upstream.conf,\n"
    "                                /etc/sl/sl-sv1-upstream.conf,\n"
    "                                /etc/sl-sv1-upstream.conf)\n\n"
    "Options:\n"
    "  --upstream <endpoint>        Remote legacy SV1 pool host:port (default: 127.0.0.1:3333)\n"
    "  --listen <endpoint>           Stratum Local listener endpoint (required)\n"
    "  --identity, --server-identity <name> SV1 upstream logical identity for registration and logging\n"
    "  --user <username>             Upstream pool worker username (default: proxy_worker)\n"
    "  --pass <password>             Upstream pool worker password (default: x)\n"
    "  --version-mask <mask>         Requested nVersion rolling mask; the pool may narrow it (default: 0x1fffffe0)\n"
    "  --upstream-timeout <sec>      Upstream SV1 pool read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --loglevel <level>            Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                 Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                   Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                    Display this help message\n";

bool load_sv1_upstream_config(int argc, char* argv[], Sv1UpstreamConfig& config, std::string& err_msg) {
    const bool loaded = load_component_config_impl(
        argc, argv, "sl-sv1-upstream.conf", SV1_UPSTREAM_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_sv1_upstream_param(config, entry, is_dedicated, err);
        });
    if (!loaded) return false;
    if (!config.listen_set) {
        err_msg = "sv1-upstream requires a --listen endpoint";
        return false;
    }
    return true;
}

static constexpr const char* OBSERVER_HELP_TEXT =
    "Usage: sl-observer [options]\n\n"
    "Stratum Local Observability & Telemetry Gateway\n\n"
    "Configuration File (Bitcoin Core INI style):\n"
    "  -c, -conf, --config <path>   Path to configuration file\n"
    "                               (default search: ./sl-observer.conf,\n"
    "                                ~/.sl/sl-observer.conf,\n"
    "                                /etc/sl/sl-observer.conf,\n"
    "                                /etc/sl-observer.conf)\n\n"
    "Options:\n"
    "  --upstream <endpoint>        sl-server endpoint (required)\n"
    "  --listen <endpoint>          HTTP/WebSocket listener endpoint (default: tcp://0.0.0.0:8080)\n"
    "  --reuseport                  Enable SO_REUSEPORT on TCP listeners for multi-instance scaling (default: false)\n"
    "  --identity, --server-identity <name> Observer gateway logical identity for logging\n"
    "  --accept-shares              Accept share submissions via WebSocket (default: false)\n"
    "  --no-accept-shares           Disable share submissions via WebSocket\n"
    "  --allowed-origins <origins>  Allowed WebSocket/HTTP origins for CSWSH protection (comma-separated)\n"
    "  --magic <hex|dec>            4-byte Bitcoin network magic (default: 0xD9B4BEF9)\n"
    "  --upstream-timeout <sec>     Upstream read-silence watchdog timeout in seconds (default: 90s, 0 to disable)\n"
    "  --loglevel <level>           Log level: trace, debug, info, warn, error (default: info)\n"
    "  -v, --verbose                Verbose logging (alias for --loglevel debug)\n"
    "  -q, --quiet                  Quiet logging (alias for --loglevel warn)\n"
    "  -h, --help                   Display this help message\n";

bool load_observer_config(int argc, char* argv[], ObserverConfig& config, std::string& err_msg) {
    const bool loaded = load_component_config_impl(
        argc, argv, "sl-observer.conf", OBSERVER_HELP_TEXT,
        config.config_file_path, err_msg,
        [&](const ConfigEntry& entry, bool is_dedicated, std::string& err) {
            return handle_observer_param(config, entry, is_dedicated, err);
        });
    if (!loaded) return false;
    if (!config.upstream_set) {
        err_msg = "observer requires an --upstream endpoint";
        return false;
    }
    return true;
}

bool apply_server_config_entries(const std::vector<ConfigEntry>& entries, ServerConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_server_param(config, entry, err_msg)) {
            return false;
        }
    }
    return true;
}

bool apply_router_config_entries(const std::vector<ConfigEntry>& entries, RouterConfig& config, std::string& err_msg) {
    RouterParseState state;
    for (const auto& entry : entries) {
        if (!handle_router_param(config, entry, /*is_dedicated=*/true, state, err_msg)) {
            return false;
        }
    }
    if (state.has_weight && state.select_reward) {
        err_msg = "select=reward cannot be combined with upstream weights";
        return false;
    }
    if (state.has_weight) {
        config.mode = RouterMode::WEIGHTED;
    } else if (state.select_reward) {
        config.mode = RouterMode::HIGHEST_REWARD;
    } else {
        config.mode = RouterMode::PRIORITY;
    }
    return true;
}

bool apply_pool_config_entries(const std::vector<ConfigEntry>& entries, PoolConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_pool_param(config, entry, /*is_dedicated=*/true, err_msg)) {
            return false;
        }
    }
    return true;
}

bool apply_tag_config_entries(const std::vector<ConfigEntry>& entries, TagConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_tag_param(config, entry, /*is_dedicated=*/true, err_msg)) {
            return false;
        }
    }
    for (const auto& payload : config.payloads) {
        std::vector<uint8_t> script;
        if (!build_op_return_script(payload, config.allow_non_standard_payouts, script, err_msg)) {
            return false;
        }
    }
    return true;
}

bool apply_sv1_listener_config_entries(const std::vector<ConfigEntry>& entries, Sv1DownstreamConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_sv1_listener_param(config, entry, /*is_dedicated=*/true, err_msg)) {
            return false;
        }
    }
    return true;
}

bool apply_sv1_upstream_config_entries(const std::vector<ConfigEntry>& entries, Sv1UpstreamConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_sv1_upstream_param(config, entry, /*is_dedicated=*/true, err_msg)) {
            return false;
        }
    }
    return true;
}

bool apply_observer_config_entries(const std::vector<ConfigEntry>& entries, ObserverConfig& config, std::string& err_msg) {
    for (const auto& entry : entries) {
        if (!handle_observer_param(config, entry, /*is_dedicated=*/true, err_msg)) {
            return false;
        }
    }
    return true;
}

} // namespace stratum_local
