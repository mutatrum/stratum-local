#pragma once

#include "stratum-local/common.h"
#include "stratum-local/config_parser.h"
#include "stratum-local/logging.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/vardiff.h"
#include "stratum-local/pool/pplns_ledger.h"
#include "stratum-local/sv1/sv1_downstream.h"
#include "stratum-local/sv1/sv1_upstream.h"

#include <string>
#include <vector>
#include <cstdint>
#include <optional>
#include <memory>
#include <cmath>

namespace stratum_local {

// ==============================================================================
// 1. Core Daemon (sl-server) Configuration & Payout Models
// ==============================================================================

enum class PayoutType {
    FIXED_SATS,   // Fixed amount in satoshis
    BASIS_POINTS, // 100 bps = 1.00% = 10,000 ppm
    PPM,          // Parts per million (1,000,000 ppm = 100%)
};

struct PayoutRule {
    std::string address;
    PayoutType type = PayoutType::BASIS_POINTS;
    uint64_t value = 0; // satoshis, bps (0-10000), or ppm (0-1000000)
    std::vector<uint8_t> script_pubkey;
};

struct ServerPayoutPlan {
    std::vector<std::vector<uint8_t>> server_txouts; // Serialized standard TxOuts
    uint64_t total_server_sats = 0;
    uint64_t miner_remaining_sats = 0;
};

struct ServerConfig {
    uint32_t magic = 0xD9B4BEF9; // 4-byte network magic (defaults to Bitcoin Mainnet: 0xD9B4BEF9)
    std::string socket_path = "/run/bitcoind/mining.sock";
    std::vector<Endpoint> listen_endpoints{Endpoint::parse("tcp://0.0.0.0:3332")};
    bool listen_configured{false};
    bool listen_cli_configured{false};
    bool payout_cli_configured{false};
    size_t val_cache_size = 1000;
    bool allow_unallocated = false;
    bool allow_non_standard_payouts = false;
    std::string graffiti;
    std::string identity{"sl-server"};
    std::string server_agent{"sl-server/" STRATUM_LOCAL_VERSION};
    std::string user_agent{"sl-server/" STRATUM_LOCAL_VERSION};
    std::vector<PayoutRule> payouts;
    std::string config_file_path;
    LogLevel log_level = LogLevel::INFO;
    double template_interval_s = 25.0; // Cadence in seconds to refresh block templates and reset miner watchdogs (default: 25.0s)
    uint32_t template_expiry_seconds() const {
        // BIP §4.5 recommends retaining same-tip jobs for at least 120 seconds.
        return std::max<uint32_t>(120u, static_cast<uint32_t>(std::ceil(template_interval_s * 3.0)));
    }
    int64_t fee_threshold = 50000; // Minimum mempool fee increase in sats to trigger new block template
    uint32_t workers = 1; // Number of SO_REUSEPORT worker reactor threads
    uint32_t block_reserved_weight_max = DEFAULT_BLOCK_RESERVED_WEIGHT; // Ceiling for the reported-need coinbase weight reservation (WU)
    uint32_t version_rolling_mask = 0x1fffffe0; // Allowed nVersion rolling bits (BIP 323 reserved range)

    // Mining Difficulty & Hashrate Policy
    VardiffConfig vardiff = [] {
        VardiffConfig v;
        v.min_difficulty = 1.0;
        return v;
    }();
    uint64_t max_hashrate = 0; // 0 = unlimited
    uint32_t inactivity_timeout_seconds = 180;

    // Multicast job distribution (BIP Section A.2)
    bool enable_multicast = false;
    std::string mcast_group = "239.255.33.32";
    uint16_t mcast_port = 3332;
    uint8_t mcast_ttl = 1;

    // Companion HTTP REST & JSON Observability Stream (BIP Appendix C)
    uint16_t http_port = 8080; // 0 to disable
    bool accept_shares = false;
    std::vector<std::string> allowed_origins;
    std::string stats_file; // Optional JSON stats snapshot path
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};

// ==============================================================================
// 2. Companion Service Configurations
// ==============================================================================

enum class RouterMode {
    PRIORITY,        // All upstreams connected; route to the highest-priority connected upstream
    HIGHEST_REWARD,  // All upstreams connected; follow the newest tip, then the highest reward
    WEIGHTED,        // All clients share one active job stream, rotated between upstreams by weight
};

struct RouterUpstreamConfig {
    Endpoint endpoint;
    double weight{1.0};   // relative weight; any non-default weight selects weighted mode
};

struct RouterConfig {
    std::vector<RouterUpstreamConfig> upstreams;
    std::vector<Endpoint> listen_endpoints{Endpoint::parse("tcp://0.0.0.0:3332")};
    bool listen_set{false};
    bool listen_cli_set{false};
    bool reuse_port{false};
    RouterMode mode{RouterMode::PRIORITY};
    std::string identity{"sl-router"};
    std::string server_agent{"sl-router/" STRATUM_LOCAL_VERSION};
    std::string user_agent{"sl-router/" STRATUM_LOCAL_VERSION};
    VardiffConfig vardiff;
    uint32_t inactivity_timeout_seconds{180};
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstreams (0 = disabled)
    uint32_t magic = 0xD9B4BEF9; // defaults to Bitcoin Mainnet
    bool chain_guard{true};      // Reject off-chain jobs (e.g. mixed-chain FPPS pools)
    double min_network_difficulty{0.0}; // Explicit minimum job network difficulty floor (0 = disabled)
    bool allow_non_standard_payouts{false};
    std::string graffiti;
    std::string stats_file;
    std::string config_file_path;
    LogLevel log_level{LogLevel::INFO};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};

struct PoolConfig {
    Endpoint upstream_endpoint;
    Endpoint listen_endpoint;
    std::vector<Endpoint> extra_listen_endpoints;
    bool listen_set{false};
    bool upstream_set{false};
    PplnsConfig pplns;
    VardiffConfig vardiff;
    uint32_t inactivity_timeout_seconds{180};
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstream (0 = disabled)
    std::string identity{"sl-pool"};
    std::string server_agent{"sl-pool/" STRATUM_LOCAL_VERSION};
    std::string user_agent{"sl-pool/" STRATUM_LOCAL_VERSION};
    double vardiff_min_diff{1.0};
    uint32_t magic = 0xD9B4BEF9; // defaults to Bitcoin Mainnet
    bool allow_non_standard_payouts{false};
    bool allow_multi_output_shares{false}; // false = single full-allocation spendable output per share & clamp coinbaseWeightNeed to actual share weight
    std::string graffiti;
    std::string state_file_path;
    bool reset_state{false}; // CLI-only: rename an unreadable or other-mode state file
    std::string stats_file;
    std::string config_file_path;
    LogLevel log_level{LogLevel::INFO};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};


struct TagConfig {
    Endpoint upstream_endpoint{Endpoint::parse("tcp://127.0.0.1:3332")};
    Endpoint listen_endpoint{Endpoint::parse("tcp://0.0.0.0:3334")};
    std::vector<Endpoint> extra_listen_endpoints;
    bool listen_set{false};
    bool upstream_set{false};
    bool reuse_port{false};
    bool payloads_cli_set{false};
    std::vector<std::vector<uint8_t>> payloads; // Static OP_RETURN data payloads (--text / --hex)
    std::string payload_file;                   // Optional watched file with dynamic payloads
    uint32_t poll_interval_ms{1000};            // Watch interval for payload_file (ms)
    VardiffConfig vardiff;
    uint32_t inactivity_timeout_seconds{180};
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstream (0 = disabled)
    std::string identity{"sl-tag"};
    std::string server_agent{"sl-tag/" STRATUM_LOCAL_VERSION};
    std::string user_agent{"sl-tag/" STRATUM_LOCAL_VERSION};
    uint32_t magic = 0xD9B4BEF9; // defaults to Bitcoin Mainnet
    bool allow_non_standard_payouts{false};
    std::string graffiti;
    std::string stats_file;
    std::string config_file_path;
    LogLevel log_level{LogLevel::INFO};
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};

struct ObserverConfig {
    std::string upstream_host = "127.0.0.1";
    uint16_t upstream_port = 3332;
    Endpoint upstream_endpoint;
    Endpoint listen_endpoint{Endpoint::parse("tcp://0.0.0.0:8080")};
    bool upstream_set{false};
    bool reuse_port{false};
    bool accept_shares = false;
    uint32_t upstream_timeout_seconds{90}; // Read-silence watchdog for upstream (0 = disabled)
    std::vector<std::string> allowed_origins;
    uint32_t magic = 0xD9B4BEF9; // defaults to Bitcoin Mainnet
    std::string identity{"sl-observer"};
    bool allow_non_standard_payouts{false};
    std::string config_file_path;
    LogLevel log_level = LogLevel::INFO;
    size_t max_connections{0}; // Internal: 0 = default_connection_cap()
};

// ==============================================================================
// 3. Bitcoin Address & Payout Rule Helpers
// ==============================================================================

bool decode_bitcoin_address(const std::string& addr, std::vector<uint8_t>& script_pubkey, std::string& err_msg);
bool parse_payout_rule(const std::string& spec, PayoutRule& rule, std::string& err_msg);
bool calculate_server_payouts(
    uint64_t total_block_reward,
    const std::vector<PayoutRule>& rules,
    ServerPayoutPlan& plan,
    std::string& err_msg
);

struct MiningJobData;
void apply_server_policy(const ServerConfig& config, MiningJobData& job);

// ==============================================================================
// 4. Configuration Loaders (Unified INI & CLI)
// ==============================================================================

const char* router_mode_name(RouterMode mode);
bool load_server_config(int argc, char* argv[], ServerConfig& config, std::string& err_msg);
bool load_router_config(int argc, char* argv[], RouterConfig& config, std::string& err_msg);
bool load_pool_config(int argc, char* argv[], PoolConfig& config, std::string& err_msg);
bool load_tag_config(int argc, char* argv[], TagConfig& config, std::string& err_msg);
bool load_sv1_listener_config(int argc, char* argv[], Sv1DownstreamConfig& config, std::string& err_msg);
bool load_sv1_upstream_config(int argc, char* argv[], Sv1UpstreamConfig& config, std::string& err_msg);
bool load_observer_config(int argc, char* argv[], ObserverConfig& config, std::string& err_msg);

// Per-component INI entry loaders (used by sld topology configuration)
bool apply_server_config_entries(const std::vector<ConfigEntry>& entries, ServerConfig& config, std::string& err_msg);
bool apply_router_config_entries(const std::vector<ConfigEntry>& entries, RouterConfig& config, std::string& err_msg);
bool apply_pool_config_entries(const std::vector<ConfigEntry>& entries, PoolConfig& config, std::string& err_msg);
bool apply_tag_config_entries(const std::vector<ConfigEntry>& entries, TagConfig& config, std::string& err_msg);
bool apply_sv1_listener_config_entries(const std::vector<ConfigEntry>& entries, Sv1DownstreamConfig& config, std::string& err_msg);
bool apply_sv1_upstream_config_entries(const std::vector<ConfigEntry>& entries, Sv1UpstreamConfig& config, std::string& err_msg);
bool apply_observer_config_entries(const std::vector<ConfigEntry>& entries, ObserverConfig& config, std::string& err_msg);

} // namespace stratum_local
