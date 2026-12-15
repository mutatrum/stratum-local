#include "test_helpers.h"
#include "stratum-local/config.h"
#include "stratum-local/config_parser.h"
#include "stratum-local/common.h"
#include "stratum-local/compat/script_builder.h"
#include "stratum-local/job.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <thread>

namespace {
std::string encode_test_address(const std::vector<uint8_t>& spk, const char* hrp, bool is_testnet) {
    char out[MAX_ADDRESS_STRING_LEN] = {0};
    scriptpubkey_to_address(spk.data(), spk.size(), out, sizeof(out), hrp, is_testnet);
    return std::string(out);
}
} // namespace

void test_address_decoding() {
    std::cout << "[TEST] Running test_address_decoding..." << std::endl;

    std::vector<uint8_t> spk;
    std::string err;

    // 1. Bech32 P2WPKH (Mainnet)
    assert(stratum_local::decode_bitcoin_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", spk, err));
    assert(spk.size() == 22);
    assert(spk[0] == 0x00 && spk[1] == 0x14); // OP_0 PUSH(20)
    assert(encode_test_address(spk, "bc", false) == "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");

    // 2. Bech32m P2TR Taproot (Mainnet)
    assert(stratum_local::decode_bitcoin_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", spk, err));
    assert(spk.size() == 34);
    assert(spk[0] == 0x51 && spk[1] == 0x20); // OP_1 PUSH(32)
    assert(encode_test_address(spk, "bc", false) == "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");

    // 3. Base58Check P2PKH (Mainnet)
    assert(stratum_local::decode_bitcoin_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", spk, err));
    assert(spk.size() == 25);
    assert(spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac);
    assert(encode_test_address(spk, "bc", false) == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");

    // 4. Base58Check P2SH (Mainnet)
    assert(stratum_local::decode_bitcoin_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", spk, err));
    assert(spk.size() == 23);
    assert(spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87);
    assert(encode_test_address(spk, "bc", false) == "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy");

    // 5. Regtest Bech32 P2WPKH
    assert(stratum_local::decode_bitcoin_address("bcrt1qcqlva59wdfrywdr7t6n636uvt7cyxcl6sr9k4n", spk, err));
    assert(spk.size() == 22);
    assert(spk[0] == 0x00 && spk[1] == 0x14);
    assert(encode_test_address(spk, "bcrt", true) == "bcrt1qcqlva59wdfrywdr7t6n636uvt7cyxcl6sr9k4n");

    // 6. Invalid addresses
    assert(!stratum_local::decode_bitcoin_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5md9", spk, err)); // bad checksum
    assert(!stratum_local::decode_bitcoin_address("not_an_address", spk, err));
    assert(!stratum_local::decode_bitcoin_address("", spk, err));

    std::cout << "  [✓] Address decoding & roundtrip encoding (Bech32, Bech32m, Base58Check) verified" << std::endl;
}

void test_payout_rule_parsing() {
    std::cout << "[TEST] Running test_payout_rule_parsing..." << std::endl;

    stratum_local::PayoutRule rule;
    std::string err;

    // 1. Default (no spec) -> 10,000 bps (100%)
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", rule, err));
    assert(rule.type == stratum_local::PayoutType::BASIS_POINTS && rule.value == 10000);

    // 2. Basis points: 100bps (1.0%)
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:100bps", rule, err));
    assert(rule.type == stratum_local::PayoutType::BASIS_POINTS && rule.value == 100);

    // 3. Parts per million: 10000ppm (1.0%)
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:10000ppm", rule, err));
    assert(rule.type == stratum_local::PayoutType::PPM && rule.value == 10000);

    // 4. Percentage: 1.5% -> 15,000 ppm
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:1.5%", rule, err));
    assert(rule.type == stratum_local::PayoutType::PPM && rule.value == 15000);

    // 5. Fixed satoshis: 50000sat
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:50000sat", rule, err));
    assert(rule.type == stratum_local::PayoutType::FIXED_SATS && rule.value == 50000);

    // 6. Error cases
    assert(!stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:10500bps", rule, err)); // > 10,000 bps
    assert(!stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:105%", rule, err)); // > 100%
    assert(!stratum_local::parse_payout_rule("bad_address:100bps", rule, err)); // bad address

    std::cout << "  [✓] Payout rule parsing (bps, ppm, %, sat) verified" << std::endl;
}

void test_payout_calculations() {
    std::cout << "[TEST] Running test_payout_calculations..." << std::endl;

    std::string err;
    uint64_t block_reward = 325000000; // 3.25 BTC (subsidy + fees)

    // 1. Solo Cold Storage Split: 60% (6000 bps) + 40% (4000 bps)
    std::vector<stratum_local::PayoutRule> solo_rules;
    stratum_local::PayoutRule r1, r2;
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:6000bps", r1, err));
    assert(stratum_local::parse_payout_rule("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0:4000bps", r2, err));
    solo_rules.push_back(r1);
    solo_rules.push_back(r2);

    stratum_local::ServerPayoutPlan solo_plan;
    assert(stratum_local::calculate_server_payouts(block_reward, solo_rules, solo_plan, err));
    assert(solo_plan.server_txouts.size() == 2);
    assert(solo_plan.total_server_sats == block_reward); // 100% allocated
    assert(solo_plan.miner_remaining_sats == 0);          // Delegated mode for miners

    // Extract amounts from TxOuts (first 8 bytes LE)
    auto get_amount = [](const std::vector<uint8_t>& txout) -> uint64_t {
        uint64_t a = 0;
        for (size_t i = 0; i < 8; ++i) a |= static_cast<uint64_t>(txout[i]) << (8 * i);
        return a;
    };
    uint64_t a1 = get_amount(solo_plan.server_txouts[0]);
    uint64_t a2 = get_amount(solo_plan.server_txouts[1]);
    assert(a1 == 195000000); // 60% of 325,000,000
    assert(a2 == 130000000); // 40% of 325,000,000
    assert(a1 + a2 == block_reward);

    // 2. Pool Fee Cut: 1.0% (100 bps) + 20,000 sat fixed
    std::vector<stratum_local::PayoutRule> fee_rules;
    stratum_local::PayoutRule r_fee, r_fixed;
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:100bps", r_fee, err));
    assert(stratum_local::parse_payout_rule("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa:20000sat", r_fixed, err));
    fee_rules.push_back(r_fee);
    fee_rules.push_back(r_fixed);

    stratum_local::ServerPayoutPlan fee_plan;
    assert(stratum_local::calculate_server_payouts(block_reward, fee_rules, fee_plan, err));
    assert(fee_plan.server_txouts.size() == 2);
    // 20,000 sat fixed + 1% of remaining (324,980,000) = 3,249,800
    assert(fee_plan.total_server_sats == 20000 + 3249800);
    assert(fee_plan.miner_remaining_sats == block_reward - fee_plan.total_server_sats);

    // 3. Dust rejection
    std::vector<stratum_local::PayoutRule> dust_rules;
    stratum_local::PayoutRule r_dust;
    assert(stratum_local::parse_payout_rule("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:100sat", r_dust, err)); // 100 sat < 546 dust limit
    dust_rules.push_back(r_dust);
    stratum_local::ServerPayoutPlan dust_plan;
    assert(!stratum_local::calculate_server_payouts(block_reward, dust_rules, dust_plan, err));

    std::cout << "  [✓] Payout calculations (split, fees, dust protection) verified" << std::endl;
}

void test_config_file_loader() {
    std::cout << "[TEST] Running test_config_file_loader..." << std::endl;

    std::string test_conf = "test_stratum.conf";
    {
        std::ofstream f(test_conf);
        f << "# Stratum Local test configuration\n"
          << "[server]\n"
          << "listen = tcp://127.0.0.1:8338\n"
          << "graffiti = /TestFarm/\n"
          << "ipcsocket = /tmp/test_mining.sock\n"
          << "val_cache_size = 2500\n"
          << "allowunallocated = true\n"
          << "payout = bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:5000bps\n"
          << "payout = bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0:5000bps\n";
    }

    stratum_local::ServerConfig config;
    std::string err;
    const char* argv[] = {"sl-server", "--conf", test_conf.c_str()};
    assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));

    assert(config.listen_endpoints.size() == 1);
    assert(config.listen_endpoints[0].to_string() == "tcp://127.0.0.1:8338");
    assert(config.graffiti == "/TestFarm/");
    assert(config.socket_path == "/tmp/test_mining.sock");
    assert(config.val_cache_size == 2500);
    assert(config.allow_unallocated == true);
    assert(config.payouts.size() == 2);
    assert(config.payouts[0].value == 5000);
    assert(config.payouts[1].value == 5000);

    // Test CLI overrides precedence
    const char* argv_override[] = {
        "sl-server",
        "--conf", test_conf.c_str(),
        "--listen=tcp://127.0.0.1:9999",
        "--graffiti=/OverrideFarm/",
        "--payout=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa:100bps"
    };
    stratum_local::ServerConfig config2;
    assert(stratum_local::load_server_config(6, const_cast<char**>(argv_override), config2, err));
    assert(config2.listen_endpoints.size() == 1);
    assert(config2.listen_endpoints[0].to_string() == "tcp://127.0.0.1:9999");
    assert(config2.graffiti == "/OverrideFarm/");
    assert(config2.payouts.size() == 1);
    assert(config2.payouts[0].address == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    assert(config2.payouts[0].value == 100);

    std::filesystem::remove(test_conf);
    std::cout << "  [✓] Config file loading & CLI override precedence verified" << std::endl;
}

void test_sectioned_config_file_loader() {
    std::cout << "[TEST] Running test_sectioned_config_file_loader..." << std::endl;

    std::string test_conf = "test_sectioned.conf";
    {
        std::ofstream f(test_conf);
        f << "# Stratum Local production sectioned config\n"
          << "[server]\n"
          << "listen = tcp://192.168.1.50:3332\n"
          << "graffiti = /ServerFarm/\n"
          << "[http]\n"
          << "port = 18338\n"
          << "acceptshares = true\n"
          << "allowed_origins = umbrel.lan, start9.local\n"
          << "[multicast]\n"
          << "port = 18339\n"
          << "group = 239.255.33.32\n"
          << "ttl = 2\n"
          << "enable = true\n"
          << "[payouts]\n"
          << "payout = bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:10000bps\n";
    }

    stratum_local::ServerConfig config;
    std::string err;
    const char* argv[] = {"sl-server", "-c", test_conf.c_str()};
    assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));

    assert(config.listen_endpoints.size() == 1);
    assert(config.listen_endpoints[0].to_string() == "tcp://192.168.1.50:3332");
    assert(config.graffiti == "/ServerFarm/");
    assert(config.http_port == 18338);
    assert(config.accept_shares == true);
    assert(config.allowed_origins.size() == 2);
    assert(config.allowed_origins[0] == "umbrel.lan");
    assert(config.allowed_origins[1] == "start9.local");
    assert(config.mcast_port == 18339);
    assert(config.mcast_group == "239.255.33.32");
    assert(config.mcast_ttl == 2);
    assert(config.enable_multicast == true);
    assert(config.payouts.size() == 1);

    // Test --config= and --listen= CLI overrides
    std::string config_arg = "--config=" + test_conf;
    const char* argv_override[] = {
        "sl-server",
        config_arg.c_str(),
        "--listen=tcp://127.0.0.1:4444",
        "--http-port=28338"
    };
    stratum_local::ServerConfig config2;
    assert(stratum_local::load_server_config(4, const_cast<char**>(argv_override), config2, err));
    assert(config2.listen_endpoints.size() == 1);
    assert(config2.listen_endpoints[0].to_string() == "tcp://127.0.0.1:4444");
    assert(config2.http_port == 28338);

    std::filesystem::remove(test_conf);
    std::cout << "  [✓] Sectioned config loading with -c and --config= verified" << std::endl;
}

void test_bitcoin_core_style_config() {
    std::cout << "[TEST] Running test_bitcoin_core_style_config..." << std::endl;

    std::string test_conf = "test_server_magic.conf";
    {
        std::ofstream f(test_conf);
        f << "# Stratum Local unified configuration\n"
          << "[server]\n"
          << "listen=tcp://127.0.0.1:3332\n"
          << "ipcsocket=/var/run/default/mining.sock\n"
          << "magic=0xDAB5BFFA\n"
          << "httpport=8080\n"
          << "allowunallocated=1\n"
          << "valcachesize=2500\n"
          << "payout=bcrt1qcqlva59wdfrywdr7t6n636uvt7cyxcl6sr9k4n:100%\n";
    }

    // 1. Default load with magic=0xDAB5BFFA in [server]
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.magic == 0xDAB5BFFA);
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].to_string() == "tcp://127.0.0.1:3332");
        assert(config.socket_path == "/var/run/default/mining.sock");
        assert(config.http_port == 8080);
        assert(config.allow_unallocated == true);
        assert(config.val_cache_size == 2500);
        assert(config.payouts.size() == 1);
        assert(config.payouts[0].address == "bcrt1qcqlva59wdfrywdr7t6n636uvt7cyxcl6sr9k4n");
    }

    // 2. Load with --magic CLI flag override (hex and named preset)
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str(), "--magic=0x283F161C"};
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv), config, err));
        assert(config.magic == 0x283F161C);
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str(), "--magic=testnet5"};
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv), config, err));
        assert(config.magic == 0x45564946);
    }

    // 3. Test bare boolean flags and negation (nomcast, allowunallocated)
    std::string test_flags_conf = "test_flags.conf";
    {
        std::ofstream f(test_flags_conf);
        f << "nomcast\n"
          << "allowunallocated=0\n";
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_flags_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.enable_multicast == false);
        assert(config.allow_unallocated == false);
    }

    std::filesystem::remove(test_conf);
    std::filesystem::remove(test_flags_conf);
    std::cout << "  [✓] test_bitcoin_core_style_config verified" << std::endl;
}

void test_workers_config() {
    std::cout << "[TEST] Running test_workers_config..." << std::endl;

    std::string test_conf = "test_workers.conf";
    {
        std::ofstream f(test_conf);
        f << "workers=4\n";
    }

    // 1. From config file
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.workers == 4);
    }

    // 2. CLI override --workers=8
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str(), "--workers=8"};
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv), config, err));
        assert(config.workers == 8);
    }

    // 3. CLI override -workers 2
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-workers", "2"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.workers == 2);
    }

    // 4. CLI --workers=auto
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--workers=auto"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        unsigned int expected = std::thread::hardware_concurrency();
        if (expected == 0) expected = 1;
        assert(config.workers == expected);
    }

    std::filesystem::remove(test_conf);
    std::cout << "  [✓] Workers configuration (file, --workers=N, -workers N, auto) verified" << std::endl;
}

void test_hashrate_and_difficulty_config() {
    std::cout << "[TEST] Running test_hashrate_and_difficulty_config..." << std::endl;

    // 1. Test parse_hashrate function
    uint64_t rate = 0;
    std::string err;

    assert(stratum_local::parse_hashrate("5TH", rate, err));
    assert(rate == 5000000000000ULL);

    assert(stratum_local::parse_hashrate("500GH/s", rate, err));
    assert(rate == 500000000000ULL);

    assert(stratum_local::parse_hashrate("100MH", rate, err));
    assert(rate == 100000000ULL);

    assert(stratum_local::parse_hashrate("50KH", rate, err));
    assert(rate == 50000ULL);

    assert(stratum_local::parse_hashrate("1.5TH", rate, err));
    assert(rate == 1500000000000ULL);

    assert(stratum_local::parse_hashrate("0", rate, err));
    assert(rate == 0);

    // Scientific notation is rejected
    assert(!stratum_local::parse_hashrate("5e12", rate, err));
    assert(!stratum_local::parse_hashrate("1.5E+09", rate, err));

    assert(!stratum_local::parse_hashrate("invalid", rate, err));
    assert(!stratum_local::parse_hashrate("", rate, err));

    // 2. Test INI config loading
    std::string test_conf = "/tmp/test_diff_pool.conf";
    {
        std::ofstream f(test_conf);
        f << "mindiff = 0.001\n";
        f << "initialdiff = 0.01\n";
        f << "maxhashrate = 5TH\n";
        f << "maxdiff = 50000\n";
        f << "timeout = 120\n";
    }

    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "-conf", test_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(std::abs(config.vardiff.min_difficulty - 0.001) < 1e-6);
        assert(std::abs(config.vardiff.initial_difficulty - 0.01) < 1e-6);
        assert(config.max_hashrate == 5000000000000ULL);
        assert(std::abs(config.vardiff.max_difficulty - 50000.0) < 1e-3);
        assert(config.inactivity_timeout_seconds == 120);
    }

    // 3. Test CLI overrides (e.g. high hashrate pool)
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {
            "sl-server",
            "--min-diff=5000",
            "--max-hashrate=100TH",
            "--timeout=300"
        };
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv), config, err));
        assert(std::abs(config.vardiff.min_difficulty - 5000.0) < 1e-3);
        assert(config.max_hashrate == 100000000000000ULL);
        assert(config.inactivity_timeout_seconds == 300);
    }

    std::filesystem::remove(test_conf);
    std::cout << "  [✓] Micro-miner and high hashrate pool config & CLI overrides verified" << std::endl;
}

void test_block_reserved_weight_max_config() {
    std::cout << "[TEST] Running test_block_reserved_weight_max_config..." << std::endl;

    std::string err;

    // 1. Default value
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server"};
        assert(stratum_local::load_server_config(1, const_cast<char**>(argv), config, err));
        assert(config.block_reserved_weight_max == 8000);
    }

    // 2. CLI --block-reserved-weight-max=24000
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--block-reserved-weight-max=24000"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.block_reserved_weight_max == 24000);
    }

    // 3. CLI -blockreservedweightmax=32000 (bitcoind muscle memory)
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "-blockreservedweightmax=32000"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.block_reserved_weight_max == 32000);
    }

    // 4. INI file block-reserved-weight-max = 16000 and block_reserved_weight_max = 20000
    std::string test_conf = "./test_block_weight.conf";
    {
        std::ofstream ofs(test_conf);
        ofs << "block-reserved-weight-max = 16000\n";
    }
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "-conf=./test_block_weight.conf"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.block_reserved_weight_max == 16000);
    }
    {
        std::ofstream ofs(test_conf);
        ofs << "block_reserved_weight_max = 20000\n";
    }
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "-conf=./test_block_weight.conf"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.block_reserved_weight_max == 20000);
    }
    std::filesystem::remove(test_conf);

    // 5. Validation bounds: < 2000 rejected
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--block-reserved-weight-max=1999"};
        assert(!stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(err.find("between 2000 and 4000000") != std::string::npos);
    }

    // 6. Validation bounds: > 4000000 rejected
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--block-reserved-weight-max=4000001"};
        assert(!stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(err.find("between 2000 and 4000000") != std::string::npos);
    }

    std::cout << "  [✓] Block reserved weight configuration & bounds validation verified" << std::endl;
}

void test_default_ports_config() {
    std::cout << "[TEST] Running test_default_ports_config..." << std::endl;

    // 1. Defaults without arguments or config file
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server"};
        assert(stratum_local::load_server_config(1, const_cast<char**>(argv), config, err));
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].to_string() == "tcp://0.0.0.0:3332");
        assert(config.http_port == 8080);
        assert(config.mcast_port == 3332);
        assert(config.mcast_group == "239.255.33.32");
    }

    // 2. CLI override replaces the default listener set
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--listen=tcp://127.0.0.1:5555"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].to_string() == "tcp://127.0.0.1:5555");
    }

    std::cout << "  [✓] Default ports (TCP 3332, Multicast 3332) and overrides verified" << std::endl;
}

void test_service_config_loaders() {
    std::cout << "[TEST] Running test_service_config_loaders..." << std::endl;

    std::string err;

    // 1. ObserverConfig: Dedicated file & CLI overrides
    {
        std::string conf_file = "test_observer.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = 192.168.1.100:3332\n"
              << "listen = tcp://127.0.0.1:8888\n"
              << "acceptshares = 1\n"
              << "allowedorigins = dashboard.local, mynode.lan\n"
              << "loglevel = debug\n";
        }
        stratum_local::ObserverConfig config;
        const char* argv[] = {"sl-observer", "-c", conf_file.c_str(), "--listen=tcp://127.0.0.1:9999"};
        assert(stratum_local::load_observer_config(4, const_cast<char**>(argv), config, err));
        assert(config.upstream_host == "192.168.1.100");
        assert(config.upstream_port == 3332);
        assert(config.listen_endpoint.to_string() == "tcp://127.0.0.1:9999"); // CLI override
        assert(config.accept_shares == true);
        assert(config.allowed_origins.size() == 2);
        assert(config.allowed_origins[0] == "dashboard.local");
        assert(config.allowed_origins[1] == "mynode.lan");
        assert(config.log_level == stratum_local::LogLevel::DEBUG);
        std::filesystem::remove(conf_file);
    }

    // 2. Sv1DownstreamConfig & Sv1UpstreamConfig: Dedicated file & CLI overrides
    {
        std::string conf_file = "test_sv1_listener.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = 127.0.0.1:3332\n"
              << "listen = 0.0.0.0:3333\n"
              << "extranonce2size = 4\n"
              << "initial_diff = 2.5\n"
              << "graffiti = /GatewayFarm/\n"
              << "versionmask = 0x1fffe000\n"
              << "loglevel = warn\n";
        }
        stratum_local::Sv1DownstreamConfig config;
        const char* argv[] = {"sl-sv1-listener", "-c", conf_file.c_str(), "--initial-diff=5.0"};
        assert(stratum_local::load_sv1_listener_config(4, const_cast<char**>(argv), config, err));
        assert(config.upstream == "127.0.0.1:3332");
        assert(config.listen_endpoint.to_string() == "tcp://0.0.0.0:3333");
        assert(config.extranonce2_size == 4);
        assert(config.initial_difficulty == 5.0); // CLI override
        assert(config.graffiti == "/GatewayFarm/");
        assert(config.version_rolling_mask == 0x1fffe000);
        assert(config.log_level == stratum_local::LogLevel::WARN);

        const char* argv2[] = {"sl-sv1-listener", "-c", conf_file.c_str(), "--graffiti=/CliGateway/"};
        assert(stratum_local::load_sv1_listener_config(4, const_cast<char**>(argv2), config, err));
        assert(config.graffiti == "/CliGateway/");
        std::filesystem::remove(conf_file);

        // Verify default initial_difficulty for Sv1DownstreamConfig is 1024.0
        stratum_local::Sv1DownstreamConfig def_gw_cfg;
        assert(def_gw_cfg.initial_difficulty == 1024.0);
        assert(def_gw_cfg.vardiff.initial_difficulty == 1024.0);
    }
    {
        std::string conf_file = "test_sv1_upstream.conf";
        {
            std::ofstream f(conf_file);
            f << "pool = stratum+tcp://pool.example.com:3333\n"
              << "listen = 0.0.0.0:3332\n"
              << "user = miner01\n"
              << "pass = secret\n"
              << "versionmask = 0x1fffe000\n"
              << "loglevel = warn\n";
        }
        stratum_local::Sv1UpstreamConfig config;
        const char* argv[] = {"sl-sv1-upstream", "-c", conf_file.c_str()};
        assert(stratum_local::load_sv1_upstream_config(3, const_cast<char**>(argv), config, err));
        assert(config.upstream == "stratum+tcp://pool.example.com:3333");
        assert(config.listen_endpoint.to_string() == "tcp://0.0.0.0:3332");
        assert(config.user == "miner01");
        assert(config.pass == "secret");
        assert(config.version_rolling_mask == 0x1fffe000);
        assert(config.log_level == stratum_local::LogLevel::WARN);
        std::filesystem::remove(conf_file);
    }

    // 3. RouterConfig: priority is the default selection
    {
        std::string conf_file = "test_router.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://10.0.0.1:3332\n"
              << "upstream = tcp://10.0.0.2:3332\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "loglevel = error\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));
        assert(config.upstreams.size() == 2);
        assert(config.upstreams[0].endpoint.host_or_path == "10.0.0.1");
        assert(config.upstreams[1].endpoint.host_or_path == "10.0.0.2");
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].port == 3332);
        assert(config.mode == stratum_local::RouterMode::PRIORITY);
        assert(config.log_level == stratum_local::LogLevel::ERROR);
        std::filesystem::remove(conf_file);
    }

    // 3b. RouterConfig: listen is repeatable and CLI replaces file listeners
    {
        std::string conf_file = "test_router_listen.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://10.0.0.1:3332\n"
              << "listen = unix:///tmp/router.sock\n"
              << "listen = tcp://0.0.0.0:3332\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));
        assert(config.listen_endpoints.size() == 2);
        assert(config.listen_endpoints[0].to_string() == "unix:///tmp/router.sock");
        assert(config.listen_endpoints[1].to_string() == "tcp://0.0.0.0:3332");

        const char* argv2[] = {"sl-router", "-c", conf_file.c_str(), "--listen", "tcp://127.0.0.1:4444"};
        assert(stratum_local::load_router_config(5, const_cast<char**>(argv2), config, err));
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].to_string() == "tcp://127.0.0.1:4444");
        std::filesystem::remove(conf_file);
    }

    // 4. RouterConfig: select=reward chooses highest-reward
    {
        std::string conf_file = "test_router_reward.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://10.0.0.1:3332\n"
              << "upstream = tcp://10.0.0.2:3332\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "select = reward\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));
        assert(config.upstreams.size() == 2);
        assert(config.mode == stratum_local::RouterMode::HIGHEST_REWARD);
        std::filesystem::remove(conf_file);
    }

    // 5. RouterConfig: inline weights select weighted mode
    {
        std::string conf_file = "test_router_weighted.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://127.0.0.1:3332 weight=70\n"
              << "upstream = tcp://backup.pool:3332 weight=30\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "loglevel = info\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));
        assert(config.upstreams.size() == 2);
        assert(config.upstreams[0].endpoint.host_or_path == "127.0.0.1");
        assert(config.upstreams[0].weight == 70.0);
        assert(config.upstreams[1].endpoint.host_or_path == "backup.pool");
        assert(config.upstreams[1].weight == 30.0);
        assert(config.listen_endpoints.size() == 1);
        assert(config.listen_endpoints[0].port == 3332);
        assert(config.mode == stratum_local::RouterMode::WEIGHTED);
        std::filesystem::remove(conf_file);
    }

    // 6. CLI routes replace file routes; --weight selects weighted mode
    {
        std::string conf_file = "test_router_cli_override.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://node-a:3332 weight=70\n"
              << "listen = tcp://0.0.0.0:3332\n";
        }
        {
            stratum_local::RouterConfig config;
            const char* argv[] = {"sl-router", "-c", conf_file.c_str(), "-u", "tcp://backup.pool:3332"};
            assert(stratum_local::load_router_config(5, const_cast<char**>(argv), config, err));
            assert(config.upstreams.size() == 1);
            assert(config.upstreams[0].endpoint.host_or_path == "backup.pool");
            assert(config.mode == stratum_local::RouterMode::PRIORITY);
        }
        {
            stratum_local::RouterConfig config;
            const char* argv[] = {
                "sl-router", "-c", conf_file.c_str(),
                "-u", "tcp://backup.pool:3332", "--weight", "25"
            };
            assert(stratum_local::load_router_config(7, const_cast<char**>(argv), config, err));
            assert(config.upstreams.size() == 1);
            assert(config.upstreams[0].weight == 25.0);
            assert(config.mode == stratum_local::RouterMode::WEIGHTED);
        }
        std::filesystem::remove(conf_file);
    }

    // 7. RouterConfig: URI query values contain '=' and stay part of the endpoint
    {
        std::string conf_file = "test_router_query.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = stratum-local+tls://127.0.0.1:3332/?ca=/etc/stratum/ca.crt\n"
              << "listen = tcp://0.0.0.0:3332\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));
        assert(config.upstreams.size() == 1);
        assert(config.upstreams[0].endpoint.port == 3332);
        assert(config.upstreams[0].endpoint.ca_file == "/etc/stratum/ca.crt");
        std::filesystem::remove(conf_file);
    }

    // 8. Invalid router configs are rejected
    {
        std::string conf_file = "test_router_invalid.conf";
        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://127.0.0.1:3332 weight=0\n"
              << "listen = tcp://0.0.0.0:3332\n";
        }
        stratum_local::RouterConfig config;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(!stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));

        {
            std::ofstream f(conf_file);
            f << "upstream = tcp://127.0.0.1:3332 weight=10\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "select = reward\n";
        }
        config = stratum_local::RouterConfig{};
        assert(!stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));

        {
            std::ofstream f(conf_file);
            f << "route = tag:solo=tcp://127.0.0.1:3332\n"
              << "listen = tcp://0.0.0.0:3332\n";
        }
        config = stratum_local::RouterConfig{};
        assert(!stratum_local::load_router_config(3, const_cast<char**>(argv), config, err));

        std::filesystem::remove(conf_file);
    }

    // 9. Unified sl.conf with sections ([observer], [sv1-listener], [sv1-upstream], [router])
    {
        std::string unified_conf = "test_unified_proxies.conf";
        {
            std::ofstream f(unified_conf);
            f << "# Shared configuration for all stratum-local daemons\n"
              << "[server]\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "[observer]\n"
              << "listen = tcp://0.0.0.0:8088\n"
              << "upstream = 127.0.0.1:3332\n"
              << "acceptshares = 1\n"
              << "[sv1-listener]\n"
              << "upstream = 127.0.0.1:3332\n"
              << "initial_diff = 4.0\n"
              << "[sv1-upstream]\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "pool = stratum+tcp://pool.example.com:3333\n"
              << "user = pooluser\n"
              << "[router]\n"
              << "listen = tcp://0.0.0.0:3333\n"
              << "upstream = tcp://primary.pool:3332\n"
              << "select = reward\n"
              << "upstream = tcp://ocean.pool:3332\n";
        }

        stratum_local::ObserverConfig obs_cfg;
        const char* obs_argv[] = {"sl-observer", "-c", unified_conf.c_str()};
        assert(stratum_local::load_observer_config(3, const_cast<char**>(obs_argv), obs_cfg, err));
        assert(obs_cfg.listen_endpoint.to_string() == "tcp://0.0.0.0:8088");
        assert(obs_cfg.accept_shares == true);

        stratum_local::Sv1DownstreamConfig gw_cfg;
        const char* gw_argv[] = {"sl-sv1-listener", "-c", unified_conf.c_str()};
        assert(stratum_local::load_sv1_listener_config(3, const_cast<char**>(gw_argv), gw_cfg, err));
        assert(gw_cfg.upstream == "127.0.0.1:3332");
        assert(gw_cfg.initial_difficulty == 4.0);

        stratum_local::Sv1UpstreamConfig br_cfg;
        const char* br_argv[] = {"sl-sv1-upstream", "-c", unified_conf.c_str()};
        assert(stratum_local::load_sv1_upstream_config(3, const_cast<char**>(br_argv), br_cfg, err));
        assert(br_cfg.upstream == "stratum+tcp://pool.example.com:3333");
        assert(br_cfg.user == "pooluser");

        stratum_local::RouterConfig router_cfg;
        const char* router_argv[] = {"sl-router", "-c", unified_conf.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(router_argv), router_cfg, err));
        assert(router_cfg.upstreams.size() == 2);
        assert(router_cfg.upstreams[0].endpoint.host_or_path == "primary.pool");
        assert(router_cfg.upstreams[1].endpoint.host_or_path == "ocean.pool");
        assert(router_cfg.mode == stratum_local::RouterMode::HIGHEST_REWARD);

        std::filesystem::remove(unified_conf);
    }

    std::cout << "  [✓] Service configuration loaders (dedicated & unified sectioned conf) verified" << std::endl;
}

void test_common_service_config() {
    std::cout << "[TEST] Running test_common_service_config..." << std::endl;

    std::string err;
    std::string common_conf = "test_common_vardiff.conf";
    {
        std::ofstream f(common_conf);
        f << "# Shared common settings\n"
          << "[common]\n"
          << "targetinterval = 8.5\n"
          << "retargetinterval = 25.0\n"
          << "vardifftrigger = 45.0\n"
          << "mindiff = 0.5\n"
          << "maxdiff = 500000.0\n"
          << "initialdiff = 2.0\n"
          << "timeout = 120\n"
          << "useragent = custom-agent/1.0\n"
          << "graffiti = /CommonFarm/\n"
          << "[router]\n"
          << "listen = tcp://0.0.0.0:3332\n"
          << "upstream = tcp://127.0.0.1:3332\n"
          << "upstream = tcp://backup.pool:3332 weight=2\n"
          << "[sv1-listener]\n"
          << "upstream = tcp://127.0.0.1:3332\n"
          << "[pool]\n"
          << "listen = tcp://0.0.0.0:3333\n"
          << "upstream = tcp://127.0.0.1:3332\n";
    }

    // 1. RouterConfig inherits [common]
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {"sl-router", "-c", common_conf.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 8.5);
        assert(cfg.vardiff.retarget_interval_s == 25.0);
        assert(cfg.vardiff.vardiff_trigger_interval_s == 45.0);
        assert(cfg.vardiff.min_difficulty == 0.5);
        assert(cfg.vardiff.max_difficulty == 500000.0);
        assert(cfg.vardiff.initial_difficulty == 2.0);
        assert(cfg.inactivity_timeout_seconds == 120);
        assert(cfg.user_agent == "custom-agent/1.0");
        assert(cfg.graffiti == "/CommonFarm/");
        assert(cfg.upstreams.size() == 2);
        assert(cfg.upstreams[1].weight == 2.0);
        assert(cfg.mode == stratum_local::RouterMode::WEIGHTED);

        // CLI overrides
        const char* cli_argv[] = {
            "sl-router", "-c", common_conf.c_str(),
            "--target-interval", "15.0",
            "--retarget-interval", "40.0",
            "--vardiff-trigger", "90.0",
            "--min-diff", "4.0",
            "--max-diff", "100000.0",
            "--initial-diff", "8.0",
            "--timeout", "300",
            "--user-agent", "cli-agent/2.0"
        };
        assert(stratum_local::load_router_config(19, const_cast<char**>(cli_argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 15.0);
        assert(cfg.vardiff.retarget_interval_s == 40.0);
        assert(cfg.vardiff.vardiff_trigger_interval_s == 90.0);
        assert(cfg.vardiff.min_difficulty == 4.0);
        assert(cfg.vardiff.max_difficulty == 100000.0);
        assert(cfg.vardiff.initial_difficulty == 8.0);
        assert(cfg.inactivity_timeout_seconds == 300);
        assert(cfg.user_agent == "cli-agent/2.0");
    }

    // 2. RouterConfig CLI routes replace config-file routes
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {
            "sl-router", "-c", common_conf.c_str(),
            "--target-interval", "20.0",
            "--initial-diff", "16.0",
            "-u", "tcp://backup.pool:3332"
        };
        assert(stratum_local::load_router_config(9, const_cast<char**>(argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 20.0);
        assert(cfg.vardiff.initial_difficulty == 16.0);
        assert(cfg.upstreams.size() == 1);
        assert(cfg.upstreams[0].endpoint.host_or_path == "backup.pool");
        assert(cfg.mode == stratum_local::RouterMode::PRIORITY);
    }

    // 3. Sv1DownstreamConfig inherits [common]
    {
        stratum_local::Sv1DownstreamConfig cfg;
        const char* argv[] = {"sl-sv1-listener", "-c", common_conf.c_str()};
        assert(stratum_local::load_sv1_listener_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 8.5);
        assert(cfg.vardiff.min_difficulty == 0.5);
        assert(cfg.vardiff.max_difficulty == 500000.0);
        assert(cfg.vardiff.initial_difficulty == 2.0);
        assert(cfg.initial_difficulty == 2.0);
        assert(cfg.inactivity_timeout_seconds == 120);
        assert(cfg.user_agent == "custom-agent/1.0");
        assert(cfg.graffiti == "/CommonFarm/");

        // CLI overrides with --initial-diff
        const char* cli_argv[] = {
            "sl-sv1-listener", "-c", common_conf.c_str(),
            "--target-interval", "12.0",
            "--initial-diff", "32.0"
        };
        assert(stratum_local::load_sv1_listener_config(7, const_cast<char**>(cli_argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 12.0);
        assert(cfg.vardiff.initial_difficulty == 32.0);
        assert(cfg.initial_difficulty == 32.0);
    }

    // 4. PoolConfig inherits [common]
    {
        stratum_local::PoolConfig cfg;
        const char* argv[] = {"sl-pool", "-c", common_conf.c_str()};
        assert(stratum_local::load_pool_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 8.5);
        assert(cfg.vardiff.min_difficulty == 0.5);
        assert(cfg.vardiff_min_diff == 0.5);
        assert(cfg.vardiff.max_difficulty == 500000.0);
        assert(cfg.vardiff.initial_difficulty == 2.0);
        assert(cfg.inactivity_timeout_seconds == 120);
        assert(cfg.user_agent == "custom-agent/1.0");
        assert(cfg.graffiti == "/CommonFarm/");

        // CLI overrides
        const char* cli_argv[] = {
            "sl-pool", "-c", common_conf.c_str(),
            "--min-diff", "2.5",
            "--initial-diff", "10.0"
        };
        assert(stratum_local::load_pool_config(7, const_cast<char**>(cli_argv), cfg, err));
        assert(cfg.vardiff.min_difficulty == 2.5);
        assert(cfg.vardiff_min_diff == 2.5);
        assert(cfg.vardiff.initial_difficulty == 10.0);
    }

    // 5. ServerConfig inherits [common]
    {
        stratum_local::ServerConfig cfg;
        const char* argv[] = {"sl-server", "-c", common_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.vardiff.target_share_interval_s == 8.5);
        assert(cfg.vardiff.retarget_interval_s == 25.0);
        assert(cfg.vardiff.vardiff_trigger_interval_s == 45.0);
        assert(cfg.vardiff.min_difficulty == 0.5);
        assert(cfg.vardiff.max_difficulty == 500000.0);
        assert(cfg.vardiff.initial_difficulty == 2.0);
        assert(cfg.graffiti == "/CommonFarm/");
        assert(cfg.inactivity_timeout_seconds == 120);

        // CLI override with -initial-diff, -target-interval, -retarget-interval, and -vardiff-trigger
        const char* cli_argv[] = {
            "sl-server", "-c", common_conf.c_str(),
            "-initial-diff", "4.0",
            "-target-interval", "12.5",
            "-retarget-interval", "35.0",
            "-vardiff-trigger", "75.0"
        };
        assert(stratum_local::load_server_config(11, const_cast<char**>(cli_argv), cfg, err));
        assert(cfg.vardiff.initial_difficulty == 4.0);
        assert(cfg.vardiff.target_share_interval_s == 12.5);
        assert(cfg.vardiff.retarget_interval_s == 35.0);
        assert(cfg.vardiff.vardiff_trigger_interval_s == 75.0);
    }

    std::filesystem::remove(common_conf);
    std::cout << "  [✓] Standardized [common] and CLI flags across all stratum services verified" << std::endl;
}

void test_apply_server_policy_on_job() {
    std::cout << "[TEST] Running test_apply_server_policy_on_job..." << std::endl;

    std::string err;

    // Construct a mock SegWit OP_RETURN commitment output (0 sats, 38-byte scriptPubKey)
    std::vector<uint8_t> op_return_txout(8, 0x00); // 0 sats
    op_return_txout.push_back(38);                 // CompactSize 38
    op_return_txout.push_back(0x6a);               // OP_RETURN
    op_return_txout.push_back(0x24);               // PUSH 36
    op_return_txout.push_back(0xaa);
    op_return_txout.push_back(0x21);
    op_return_txout.push_back(0xa9);
    op_return_txout.push_back(0xed);
    op_return_txout.insert(op_return_txout.end(), 32, 0x55);

    auto make_base_job = [&]() {
        stratum_local::MiningJobData job;
        job.job_id = 42;
        job.height = 840000;
        job.script_sig_head = stratum_local::encode_bip34_height(840000);
        auto& root = job.root_context.emplace();
        root.witness_reserved.assign(32, 0x00);
        root.max_coinbase_weight = 8000;
        job.total_sats = 313203057ULL;
        job.unallocated_sats = 313203057ULL;
        job.template_vouts = op_return_txout;
        job.template_vout_count = 1;
        job.graffiti_budget = 32;
        job.coinbase_weight_budget = 7580;
        return job;
    };

    // Case 1: 100% Server Payout (server-allocated) + Server Graffiti
    {
        stratum_local::ServerConfig cfg;
        cfg.graffiti = "/mutatrum.com/";
        cfg.version_rolling_mask = 0x1fffe000;
        stratum_local::PayoutRule r_solo;
        assert(stratum_local::parse_payout_rule("bc1qur3tyhrzyf707hlhfg90s90ng4c953sslunyrg:100%", r_solo, err));
        cfg.payouts.push_back(r_solo);

        auto job = make_base_job();
        uint32_t initial_weight_budget = job.coinbase_weight_budget;
        stratum_local::apply_server_policy(cfg, job);
        assert(job.version_rolling_mask == 0x1fffe000);
        assert(job.script_sig_head == stratum_local::encode_bip34_height(840000));
        assert(std::string(job.template_graffiti.begin(), job.template_graffiti.end()) == cfg.graffiti);

        // 1a. unallocated_sats MUST be 0 so miners don't double-claim
        assert(job.unallocated_sats == 0);

        // 1b. Template vout count is 2: Output 0 is server payout, Output 1 (last) is OP_RETURN
        assert(job.template_vout_count == 2);
        assert(job.template_vouts.size() > op_return_txout.size());
        size_t payout_len = job.template_vouts.size() - op_return_txout.size();
        // Verify first output has 313203057 sats
        uint64_t out0_sats = 0;
        for (size_t b = 0; b < 8; ++b) out0_sats |= static_cast<uint64_t>(job.template_vouts[b]) << (8 * b);
        assert(out0_sats == 313203057ULL);
        // Verify OP_RETURN is placed last
        assert(std::memcmp(job.template_vouts.data() + payout_len, op_return_txout.data(), op_return_txout.size()) == 0);

        // 1c. Graffiti budget & coinbase weight budget deducted
        // head (4 bytes) + 16B worst-case extranonce + graffiti (14 bytes) = 34 bytes; 100 - 34 = 66 >= 32, so budget stays 32
        assert(job.graffiti_budget == 32);
        assert(job.coinbase_weight_budget < initial_weight_budget);
    }

    // Case 2: Partial Server Payout (1% Pool Fee -> 99% Unallocated for Miner)
    {
        stratum_local::ServerConfig cfg;
        stratum_local::PayoutRule r_fee;
        assert(stratum_local::parse_payout_rule("bc1qur3tyhrzyf707hlhfg90s90ng4c953sslunyrg:100bps", r_fee, err));
        cfg.payouts.push_back(r_fee);

        auto job = make_base_job();
        stratum_local::apply_server_policy(cfg, job);

        uint64_t expected_fee = (313203057ULL * 10000ULL) / 1000000ULL;
        uint64_t expected_remaining = 313203057ULL - expected_fee;
        assert(job.unallocated_sats == expected_remaining);
        assert(job.template_vout_count == 2);
        // OP_RETURN is still last in template_vouts
        size_t payout_len = job.template_vouts.size() - op_return_txout.size();
        assert(std::memcmp(job.template_vouts.data() + payout_len, op_return_txout.data(), op_return_txout.size()) == 0);
    }

    std::cout << "  [✓] apply_server_policy (unallocated_sats=0 on 100% payout, OP_RETURN last, weight & graffiti budgets) verified" << std::endl;
}

void test_append_open_mode_graffiti() {
    std::cout << "[TEST] Running test_append_open_mode_graffiti..." << std::endl;

    auto make_job = []() {
        stratum_local::MiningJobData job;
        job.script_sig_head = stratum_local::encode_bip34_height(840000);
        job.graffiti_budget = 32;
        job.coinbase_weight_budget = 1000;
        return job;
    };

    // 1. Intermediary (`appended != nullptr`): appends the tag, reports it, and
    //    deducts from both upstream `graffiti_budget` and `coinbase_weight_budget`.
    {
        auto job = make_job();
        std::vector<uint8_t> appended;
        size_t n = stratum_local::append_open_mode_graffiti(job, "/router/", &appended);
        assert(n == 8);
        assert(appended.size() == 8);
        assert(std::string(job.template_graffiti.begin(), job.template_graffiti.end()) == "/router/");
        assert(job.graffiti_budget == 24);
        assert(job.coinbase_weight_budget == 968);

        // Chaining a second intermediary deducts again from the remaining budget.
        std::vector<uint8_t> appended_pool;
        size_t n2 = stratum_local::append_open_mode_graffiti(job, "/pool/", &appended_pool);
        assert(n2 == 6);
        assert(appended_pool.size() == 6);
        assert(std::string(job.template_graffiti.begin(), job.template_graffiti.end()) == "/router//pool/");
        assert(job.graffiti_budget == 18);
        assert(job.coinbase_weight_budget == 944);
    }

    // 2. Intermediary clamps to physical scriptSig headroom when tighter than `graffiti_budget - len`.
    {
        auto job = make_job();
        job.script_sig_head.assign(68, 0x01); // available = 100 - 68 - 16 = 16
        std::vector<uint8_t> appended;
        size_t n = stratum_local::append_open_mode_graffiti(job, "/router/", &appended);
        assert(n == 8);
        assert(job.graffiti_budget == 8); // min(32 - 8, 16 - 8) == 8
    }

    // 3. Intermediary skips an over-budget tag (BIP §6.2) so downstream miners
    //    keep hashing valid jobs rather than losing shares over graffiti.
    {
        auto job = make_job();
        job.graffiti_budget = 4;
        std::vector<uint8_t> appended = {0xaa};
        assert(stratum_local::append_open_mode_graffiti(job, "/router/", &appended) == 0);
        assert(appended.empty());
        assert(job.template_graffiti.empty());
        assert(job.graffiti_budget == 4);
        assert(job.coinbase_weight_budget == 1000);
    }

    // 3b. Both root server and intermediary skip tags that would exceed the 100-byte scriptSig ceiling.
    {
        auto job = make_job();
        job.script_sig_head.assign(90, 0x01); // only 9 bytes left before 99-byte static ceiling
        assert(stratum_local::append_open_mode_graffiti(job, "0123456789") == 0);
        assert(job.template_graffiti.empty());
    }

    // 4. Root server (`appended == nullptr`): keeps a tag exceeding 16-byte extranonce
    //    headroom whole and clamps `graffiti_budget` to zero.
    {
        auto job = make_job();
        std::string long_tag(85, 'x'); // > 80B headroom (100 - 4B head - 16B extranonce), <= MAX_GRAFFITI_LEN
        size_t n = stratum_local::append_open_mode_graffiti(job, long_tag);
        assert(n == long_tag.size());
        assert(job.template_graffiti.size() == long_tag.size());
        assert(job.graffiti_budget == 0);
        assert(job.coinbase_weight_budget == 660);
    }

    // 5. Closed templates are no-ops; on a root server (`appended == nullptr`), a zero
    //    miner graffiti budget still accepts the server's own template graffiti.
    {
        auto job = make_job();
        job.script_sig_len = 40;
        std::vector<uint8_t> appended = {0xbb};
        assert(stratum_local::append_open_mode_graffiti(job, "/router/", &appended) == 0);
        assert(appended.empty());
        assert(job.template_graffiti.empty());
    }
    {
        auto job = make_job();
        job.graffiti_budget = 0;
        assert(stratum_local::append_open_mode_graffiti(job, "/home/") == 6);
        assert(job.template_graffiti.size() == 6);
        assert(job.graffiti_budget == 0);
    }

    std::cout << "  [✓] append_open_mode_graffiti (intermediary deduction, headroom clamp, closed mode) verified" << std::endl;
}

void test_graffiti_length_config() {
    std::cout << "[TEST] Running test_graffiti_length_config..." << std::endl;
    std::string err;

    const std::string max_ok(stratum_local::MAX_GRAFFITI_LEN, 'g');
    const std::string too_long(stratum_local::MAX_GRAFFITI_LEN + 1, 'g');

    // 1. Exact boundary (MAX_GRAFFITI_LEN == 98) is accepted across all graffiti-capable services
    {
        stratum_local::ServerConfig scfg;
        std::string flag = "--graffiti=" + max_ok;
        const char* argv[] = {"sl-server", flag.c_str()};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), scfg, err));
        assert(scfg.graffiti == max_ok);
    }
    {
        stratum_local::RouterConfig rcfg;
        std::string flag = "--graffiti=" + max_ok;
        const char* argv[] = {"sl-router", "-l", "tcp://0.0.0.0:3332", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(stratum_local::load_router_config(6, const_cast<char**>(argv), rcfg, err));
        assert(rcfg.graffiti == max_ok);
    }
    {
        stratum_local::PoolConfig pcfg;
        std::string flag = "--graffiti=" + max_ok;
        const char* argv[] = {"sl-pool", "-l", "tcp://0.0.0.0:3333", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(stratum_local::load_pool_config(6, const_cast<char**>(argv), pcfg, err));
        assert(pcfg.graffiti == max_ok);
    }
    {
        stratum_local::Sv1DownstreamConfig lcfg;
        std::string flag = "--graffiti=" + max_ok;
        const char* argv[] = {"sl-sv1-listener", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(stratum_local::load_sv1_listener_config(4, const_cast<char**>(argv), lcfg, err));
        assert(lcfg.graffiti == max_ok);
    }

    // 2. MAX_GRAFFITI_LEN + 1 (99 bytes) is rejected at startup on CLI
    {
        stratum_local::ServerConfig scfg;
        std::string flag = "--graffiti=" + too_long;
        const char* argv[] = {"sl-server", flag.c_str()};
        assert(!stratum_local::load_server_config(2, const_cast<char**>(argv), scfg, err));
        assert(err.find("99 bytes") != std::string::npos);
        assert(err.find("98-byte") != std::string::npos);
    }
    {
        stratum_local::RouterConfig rcfg;
        std::string flag = "--graffiti=" + too_long;
        const char* argv[] = {"sl-router", "-l", "tcp://0.0.0.0:3332", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(!stratum_local::load_router_config(6, const_cast<char**>(argv), rcfg, err));
        assert(err.find("99 bytes") != std::string::npos);
    }
    {
        stratum_local::PoolConfig pcfg;
        std::string flag = "--graffiti=" + too_long;
        const char* argv[] = {"sl-pool", "-l", "tcp://0.0.0.0:3333", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(!stratum_local::load_pool_config(6, const_cast<char**>(argv), pcfg, err));
        assert(err.find("99 bytes") != std::string::npos);
    }
    {
        stratum_local::Sv1DownstreamConfig lcfg;
        std::string flag = "--graffiti=" + too_long;
        const char* argv[] = {"sl-sv1-listener", "-u", "tcp://127.0.0.1:3332", flag.c_str()};
        assert(!stratum_local::load_sv1_listener_config(4, const_cast<char**>(argv), lcfg, err));
        assert(err.find("99 bytes") != std::string::npos);
    }

    // 3. INI file failure includes line number
    {
        std::string conf_file = "/tmp/test_graffiti_bounds_sl.conf";
        {
            std::ofstream out(conf_file);
            out << "[common]\n"
                << "graffiti = " << too_long << "\n";
        }
        stratum_local::ServerConfig scfg;
        const char* argv[] = {"sl-server", "-c", conf_file.c_str()};
        assert(!stratum_local::load_server_config(3, const_cast<char**>(argv), scfg, err));
        assert(err.find("config file line 2:") != std::string::npos);
        assert(err.find("99 bytes") != std::string::npos);
        std::filesystem::remove(conf_file);
    }

    std::cout << "  [✓] Startup graffiti length bounds (<= 98B accepted, >= 99B rejected) verified" << std::endl;
}

void test_network_magic_config() {
    std::cout << "[TEST] Running test_network_magic_config..." << std::endl;

    // 1. parse_magic hex and decimal
    uint32_t magic = 0;
    assert(stratum_local::parse_magic("0xD9B4BEF9", magic) && magic == 0xD9B4BEF9);
    assert(stratum_local::parse_magic("0xdab5bffa", magic) && magic == 0xDAB5BFFA);
    assert(stratum_local::parse_magic("0x11223344", magic) && magic == 0x11223344);
    assert(stratum_local::parse_magic("d9b4bef9", magic) && magic == 0xD9B4BEF9);
    assert(stratum_local::parse_magic("3652501241", magic) && magic == 0xD9B4BEF9);

    // 2. INI config loading with magic under [server]
    std::string test_magic_conf = "test_magic.conf";
    {
        std::ofstream f(test_magic_conf);
        f << "[server]\n"
          << "magic = 0xDAB5BFFA\n";
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_magic_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.magic == 0xDAB5BFFA);
    }

    // 3. CLI override with --magic=0x11223344
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-conf", test_magic_conf.c_str(), "--magic=0x11223344"};
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv), config, err));
        assert(config.magic == 0x11223344);
    }

    // 4. Service config loaders support magic via file and CLI
    {
        std::ofstream f(test_magic_conf);
        f << "[common]\n"
          << "magic = 0x283F161C\n"
          << "[router]\n"
          << "listen = tcp://127.0.0.1:3332\n"
          << "upstream = tcp://127.0.0.1:3332\n"
          << "[pool]\n"
          << "listen = tcp://127.0.0.1:3333\n"
          << "upstream = tcp://127.0.0.1:3332\n"
          << "[sv1-listener]\n"
          << "upstream = tcp://127.0.0.1:3332\n"
          << "[observer]\n"
          << "listen = tcp://127.0.0.1:8080\n"
          << "upstream = tcp://127.0.0.1:3332\n";
    }
    {
        stratum_local::RouterConfig rt;
        std::string err;
        const char* argv[] = {"sl-router", "-conf", test_magic_conf.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), rt, err));
        assert(rt.magic == 0x283F161C);

        const char* argv_cli[] = {"sl-router", "-conf", test_magic_conf.c_str(), "--magic=0xDAB5BFFA"};
        assert(stratum_local::load_router_config(4, const_cast<char**>(argv_cli), rt, err));
        assert(rt.magic == 0xDAB5BFFA);

        stratum_local::PoolConfig pl;
        const char* argv_pl[] = {"sl-pool", "-conf", test_magic_conf.c_str()};
        assert(stratum_local::load_pool_config(3, const_cast<char**>(argv_pl), pl, err));
        assert(pl.magic == 0x283F161C);

        stratum_local::Sv1DownstreamConfig sv;
        const char* argv_sv[] = {"sl-sv1-listener", "-conf", test_magic_conf.c_str(), "--magic=0x11223344"};
        assert(stratum_local::load_sv1_listener_config(4, const_cast<char**>(argv_sv), sv, err));
        assert(sv.magic == 0x11223344);

        stratum_local::ObserverConfig ob;
        const char* argv_ob[] = {"sl-observer", "-conf", test_magic_conf.c_str(), "--magic=0x99887766"};
        assert(stratum_local::load_observer_config(4, const_cast<char**>(argv_ob), ob, err));
        assert(ob.magic == 0x99887766);
    }

    std::filesystem::remove(test_magic_conf);
    std::cout << "  [✓] test_network_magic_config verified" << std::endl;
}

void test_boolean_parsing() {
    std::cout << "[TEST] Running test_boolean_parsing..." << std::endl;

    // 1. Direct parse_bool_val tests
    bool b = false;
    assert(stratum_local::parse_bool_val("1", b) && b == true);
    assert(stratum_local::parse_bool_val("0", b) && b == false);
    assert(stratum_local::parse_bool_val("true", b) && b == true);
    assert(stratum_local::parse_bool_val("false", b) && b == false);
    assert(stratum_local::parse_bool_val("TRUE", b) && b == true);
    assert(stratum_local::parse_bool_val("FALSE", b) && b == false);
    assert(stratum_local::parse_bool_val("True", b) && b == true);
    assert(stratum_local::parse_bool_val("False", b) && b == false);
    assert(stratum_local::parse_bool_val("y", b) && b == true);
    assert(stratum_local::parse_bool_val("n", b) && b == false);
    assert(stratum_local::parse_bool_val("Y", b) && b == true);
    assert(stratum_local::parse_bool_val("N", b) && b == false);
    assert(stratum_local::parse_bool_val("yes", b) && b == true);
    assert(stratum_local::parse_bool_val("no", b) && b == false);
    assert(stratum_local::parse_bool_val("YES", b) && b == true);
    assert(stratum_local::parse_bool_val("NO", b) && b == false);
    assert(stratum_local::parse_bool_val("t", b) && b == true);
    assert(stratum_local::parse_bool_val("f", b) && b == false);
    assert(stratum_local::parse_bool_val("on", b) && b == true);
    assert(stratum_local::parse_bool_val("off", b) && b == false);
    assert(!stratum_local::parse_bool_val("maybe", b));
    assert(!stratum_local::parse_bool_val("invalid", b));
    assert(!stratum_local::parse_bool_val("2", b));

    // 2. INI configuration file tests with true/false and y/n
    std::string test_bool_conf = "test_bool.conf";
    {
        std::ofstream f(test_bool_conf);
        f << "[server]\n"
          << "allowunallocated = true\n"
          << "mcast = y\n"
          << "acceptshares = on\n";
    }
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "-c", test_bool_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_unallocated == true);
        assert(cfg.enable_multicast == true);
        assert(cfg.accept_shares == true);
    }
    {
        std::ofstream f(test_bool_conf);
        f << "[server]\n"
          << "allowunallocated = false\n"
          << "mcast = n\n"
          << "acceptshares = off\n";
    }
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "-c", test_bool_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_unallocated == false);
        assert(cfg.enable_multicast == false);
        assert(cfg.accept_shares == false);
    }
    std::filesystem::remove(test_bool_conf);

    // 3. CLI argument tests: --allow-unallocated=true, -allow-unallocated false, etc.
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "--allow-unallocated=true", "--accept-shares=yes"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_unallocated == true);
        assert(cfg.accept_shares == true);
    }
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "--allow-unallocated=false", "--accept-shares=no"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_unallocated == false);
        assert(cfg.accept_shares == false);
    }
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "-allow-unallocated", "y", "-accept-shares", "n"};
        assert(stratum_local::load_server_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_unallocated == true);
        assert(cfg.accept_shares == false);
    }

    std::cout << "  [✓] test_boolean_parsing verified" << std::endl;
}

void test_required_endpoints_config() {
    std::cout << "[TEST] Running test_required_endpoints_config..." << std::endl;
    {
        stratum_local::RouterConfig cfg;
        std::string err;
        const char* argv[] = {"sl-router", "--listen", "tcp://127.0.0.1:3332"};
        assert(!stratum_local::load_router_config(3, const_cast<char**>(argv), cfg, err));
        assert(err.find("upstream") != std::string::npos);

        cfg = stratum_local::RouterConfig{};
        const char* argv2[] = {"sl-router", "--upstream", "tcp://127.0.0.1:3332"};
        assert(!stratum_local::load_router_config(3, const_cast<char**>(argv2), cfg, err));
        assert(err.find("listen") != std::string::npos);
    }
    {
        stratum_local::PoolConfig cfg;
        std::string err;
        const char* argv[] = {"sl-pool", "--listen", "tcp://127.0.0.1:3333"};
        assert(!stratum_local::load_pool_config(3, const_cast<char**>(argv), cfg, err));
        assert(err.find("upstream") != std::string::npos);

        cfg = stratum_local::PoolConfig{};
        const char* argv2[] = {"sl-pool", "--upstream", "tcp://127.0.0.1:3332"};
        assert(!stratum_local::load_pool_config(3, const_cast<char**>(argv2), cfg, err));
        assert(err.find("listen") != std::string::npos);
    }
    {
        stratum_local::ObserverConfig cfg;
        std::string err;
        const char* argv[] = {"sl-observer", "--listen", "tcp://127.0.0.1:8080"};
        assert(!stratum_local::load_observer_config(3, const_cast<char**>(argv), cfg, err));
        assert(err.find("upstream") != std::string::npos);
    }
    {
        stratum_local::Sv1DownstreamConfig cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-listener"};
        assert(!stratum_local::load_sv1_listener_config(1, const_cast<char**>(argv), cfg, err));
    }
    {
        stratum_local::Sv1UpstreamConfig cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-upstream"};
        assert(!stratum_local::load_sv1_upstream_config(1, const_cast<char**>(argv), cfg, err));
    }
    std::cout << "  [✓] test_required_endpoints_config verified" << std::endl;
}

void test_unix_socket_config() {
    std::cout << "[TEST] Running test_unix_socket_config..." << std::endl;

    // 1. ServerConfig defaults and CLI overrides
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server"};
        assert(stratum_local::load_server_config(1, const_cast<char**>(argv), cfg, err));
        assert(cfg.listen_endpoints.size() == 1);
        assert(cfg.listen_endpoints[0].to_string() == "tcp://0.0.0.0:3332");
    }
    {
        stratum_local::ServerConfig cfg;
        std::string err;
        const char* argv[] = {"sl-server", "--listen", "unix:///tmp/custom.sock"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.listen_endpoints.size() == 1);
        assert(cfg.listen_endpoints[0].to_string() == "unix:///tmp/custom.sock");
    }
    {
        stratum_local::ObserverConfig cfg;
        std::string err;
        const char* argv[] = {"sl-observer", "--upstream", "127.0.0.1:3332"};
        assert(stratum_local::load_observer_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.listen_endpoint.to_string() == "tcp://0.0.0.0:8080");
    }

    // 2. ObserverConfig upstream UNIX socket
    {
        stratum_local::ObserverConfig cfg;
        std::string err;
        const char* argv[] = {"sl-observer", "--upstream", "unix:///run/sl/sl.sock",
                              "--listen", "tcp://127.0.0.1:8080"};
        assert(stratum_local::load_observer_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.upstream_endpoint.host_or_path == "/run/sl/sl.sock");
    }
    {
        stratum_local::ObserverConfig cfg;
        std::string err;
        const char* argv[] = {"sl-observer", "--upstream", "/run/sl/sl.sock",
                              "--listen", "tcp://127.0.0.1:8080"};
        assert(stratum_local::load_observer_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.upstream_endpoint.host_or_path == "/run/sl/sl.sock");
    }

    // 3. Sv1DownstreamConfig and Sv1UpstreamConfig upstream and listen UNIX sockets
    {
        stratum_local::Sv1DownstreamConfig cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-listener", "--upstream", "unix:///run/sl/sl.sock",
                              "--listen", "unix:///run/sl/sv1-listener.sock"};
        assert(stratum_local::load_sv1_listener_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.upstream_endpoint.host_or_path == "/run/sl/sl.sock");
        assert(cfg.listen_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.listen_endpoint.host_or_path == "/run/sl/sv1-listener.sock");
    }
    {
        stratum_local::Sv1UpstreamConfig cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-upstream", "--pool", "unix:///run/sl/pool.sock",
                              "--listen", "unix:///run/sl/bridge.sock"};
        assert(stratum_local::load_sv1_upstream_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.upstream_endpoint.host_or_path == "/run/sl/pool.sock");
        assert(cfg.listen_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(cfg.listen_endpoint.host_or_path == "/run/sl/bridge.sock");
    }

    // 4. INI configuration file parsing for UNIX sockets
    std::string test_sock_conf = "/tmp/test_sock.conf";
    {
        std::ofstream ofs(test_sock_conf);
        ofs << "[server]\n"
            << "listen = unix:///tmp/server.sock\n"
            << "[observer]\n"
            << "listen = unix:///tmp/observer.sock\n"
            << "upstream = unix:///tmp/server.sock\n"
            << "[sv1-listener]\n"
            << "upstream = unix:///tmp/server.sock\n"
            << "listen = unix:///tmp/sv1.sock\n"
            << "[sv1-upstream]\n"
            << "pool = unix:///tmp/pool.sock\n"
            << "listen = unix:///tmp/bridge.sock\n"
            << "[pool]\n"
            << "listen = unix:///tmp/pool-local.sock\n"
            << "upstream = unix:///tmp/server.sock\n";
    }
    {
        stratum_local::ServerConfig s_cfg;
        std::string err;
        const char* argv[] = {"sl-server", "-c", test_sock_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), s_cfg, err));
        assert(s_cfg.listen_endpoints.size() == 1);
        assert(s_cfg.listen_endpoints[0].to_string() == "unix:///tmp/server.sock");
    }
    {
        stratum_local::ObserverConfig o_cfg;
        std::string err;
        const char* argv[] = {"sl-observer", "-c", test_sock_conf.c_str()};
        assert(stratum_local::load_observer_config(3, const_cast<char**>(argv), o_cfg, err));
        assert(o_cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(o_cfg.upstream_endpoint.host_or_path == "/tmp/server.sock");
    }
    {
        stratum_local::Sv1DownstreamConfig gw_cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-listener", "-c", test_sock_conf.c_str()};
        assert(stratum_local::load_sv1_listener_config(3, const_cast<char**>(argv), gw_cfg, err));
        assert(gw_cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(gw_cfg.upstream_endpoint.host_or_path == "/tmp/server.sock");
        assert(gw_cfg.listen_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(gw_cfg.listen_endpoint.host_or_path == "/tmp/sv1.sock");
    }
    {
        stratum_local::Sv1UpstreamConfig br_cfg;
        std::string err;
        const char* argv[] = {"sl-sv1-upstream", "-c", test_sock_conf.c_str()};
        assert(stratum_local::load_sv1_upstream_config(3, const_cast<char**>(argv), br_cfg, err));
        assert(br_cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(br_cfg.upstream_endpoint.host_or_path == "/tmp/pool.sock");
        assert(br_cfg.listen_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(br_cfg.listen_endpoint.host_or_path == "/tmp/bridge.sock");
    }
    {
        stratum_local::PoolConfig pool_cfg;
        std::string err;
        const char* argv[] = {"sl-pool", "-c", test_sock_conf.c_str()};
        assert(stratum_local::load_pool_config(3, const_cast<char**>(argv), pool_cfg, err));
        assert(pool_cfg.upstream_endpoint.type == stratum_local::EndpointType::UNIX_SOCKET);
        assert(pool_cfg.upstream_endpoint.host_or_path == "/tmp/server.sock");
    }
    std::filesystem::remove(test_sock_conf);

    std::cout << "  [✓] test_unix_socket_config verified" << std::endl;
}

void test_template_interval_config() {
    std::cout << "[TEST] Running test_template_interval_config..." << std::endl;

    // 1. Default (120s floor per BIP §4.5)
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server"};
        assert(stratum_local::load_server_config(1, const_cast<char**>(argv), config, err));
        assert(config.template_interval_s == 25.0);
        assert(config.template_expiry_seconds() == 120);
    }

    // 2. CLI override: --template-interval below floor stays at 120s, above 40s scales 3x
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--template-interval", "20.0"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.template_interval_s == 20.0);
        assert(config.template_expiry_seconds() == 120);
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--template-interval", "50.0"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.template_interval_s == 50.0);
        assert(config.template_expiry_seconds() == 150);
    }

    // 3. INI file parsing: templateinterval=30
    {
        std::string test_conf = "/tmp/test_template_interval.conf";
        std::ofstream f(test_conf);
        f << "[server]\n"
          << "templateinterval=30.0\n";
        f.close();

        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "-c", test_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.template_interval_s == 30.0);
        assert(config.template_expiry_seconds() == 120);

        std::filesystem::remove(test_conf);
    }

    // 4. Bounds check: 60.0s accepted, >60.0s and <5.0s rejected
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--template-interval", "60.0"};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.template_interval_s == 60.0);
        assert(config.template_expiry_seconds() == 180);
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--template-interval", "61.0"};
        assert(!stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
    }
    {
        stratum_local::ServerConfig config;
        std::string err;
        const char* argv[] = {"sl-server", "--template-interval", "4.9"};
        assert(!stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
    }

    // 5. --upstream-timeout defaults, overrides, 0 (disable), and invalid rejection
    {
        stratum_local::RouterConfig config;
        std::string err;
        const char* argv[] = {"sl-router", "--upstream", "tcp://127.0.0.1:3332", "--listen", "tcp://127.0.0.1:3333"};
        assert(stratum_local::load_router_config(5, const_cast<char**>(argv), config, err));
        assert(config.upstream_timeout_seconds == 90);
    }
    {
        stratum_local::RouterConfig config;
        std::string err;
        const char* argv[] = {"sl-router", "--upstream", "tcp://127.0.0.1:3332", "--listen", "tcp://127.0.0.1:3333", "--upstream-timeout", "45"};
        assert(stratum_local::load_router_config(7, const_cast<char**>(argv), config, err));
        assert(config.upstream_timeout_seconds == 45);
    }
    {
        stratum_local::RouterConfig config;
        std::string err;
        const char* argv[] = {"sl-router", "--upstream", "tcp://127.0.0.1:3332", "--listen", "tcp://127.0.0.1:3333", "--upstream-timeout", "0"};
        assert(stratum_local::load_router_config(7, const_cast<char**>(argv), config, err));
        assert(config.upstream_timeout_seconds == 0);
    }
    {
        stratum_local::RouterConfig config;
        std::string err;
        const char* argv[] = {"sl-router", "--upstream", "tcp://127.0.0.1:3332", "--listen", "tcp://127.0.0.1:3333", "--upstream-timeout", "abc"};
        assert(!stratum_local::load_router_config(7, const_cast<char**>(argv), config, err));
    }

    std::cout << "  [✓] template_interval_s bounds and upstream_timeout_seconds verified" << std::endl;
}

void test_server_identity_and_agent_config() {
    std::cout << "[TEST] Running test_server_identity_and_agent_config..." << std::endl;

    std::string err;

    // 0. Default values verification across all services
    {
        stratum_local::ServerConfig def_srv;
        assert(def_srv.identity == "sl-server");
        assert(def_srv.server_agent == "sl-server/" STRATUM_LOCAL_VERSION);

        stratum_local::RouterConfig def_rt;
        assert(def_rt.identity == "sl-router");
        assert(def_rt.server_agent == "sl-router/" STRATUM_LOCAL_VERSION);
        assert(def_rt.user_agent == "sl-router/" STRATUM_LOCAL_VERSION);

        stratum_local::PoolConfig def_pl;
        assert(def_pl.identity == "sl-pool");
        assert(def_pl.server_agent == "sl-pool/" STRATUM_LOCAL_VERSION);

        stratum_local::Sv1DownstreamConfig def_gw;
        assert(def_gw.identity == "sl-sv1-listener");
        assert(def_gw.user_agent == "sl-sv1-listener/" STRATUM_LOCAL_VERSION);

        stratum_local::Sv1UpstreamConfig def_pp;
        assert(def_pp.identity == "sl-sv1-upstream");
        assert(def_pp.server_agent == "sl-sv1-upstream/" STRATUM_LOCAL_VERSION);

        stratum_local::ObserverConfig def_obs;
        assert(def_obs.identity == "sl-observer");
    }

    // 1. ServerConfig INI parsing and CLI overrides
    {
        std::string test_conf = "test_server_identity.conf";
        {
            std::ofstream f(test_conf);
            f << "[server]\n"
              << "identity = farm-node-01\n"
              << "server_agent = sl-server/0.1.0\n";
        }
        stratum_local::ServerConfig cfg;
        const char* argv[] = {"sl-server", "-c", test_conf.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.identity == "farm-node-01");
        assert(cfg.server_agent == "sl-server/0.1.0");

        // CLI overrides (--identity and --server-identity backward compatibility)
        const char* argv_cli[] = {
            "sl-server", "-c", test_conf.c_str(),
            "--identity=ocean-primary",
            "--server-agent=custom-server/1.2.3"
        };
        stratum_local::ServerConfig cfg2;
        assert(stratum_local::load_server_config(5, const_cast<char**>(argv_cli), cfg2, err));
        assert(cfg2.identity == "ocean-primary");
        assert(cfg2.server_agent == "custom-server/1.2.3");

        const char* argv_cli_compat[] = {
            "sl-server", "-c", test_conf.c_str(),
            "--server-identity=ocean-compat"
        };
        stratum_local::ServerConfig cfg3;
        assert(stratum_local::load_server_config(4, const_cast<char**>(argv_cli_compat), cfg3, err));
        assert(cfg3.identity == "ocean-compat");

        std::filesystem::remove(test_conf);
    }

    // 2. Common section inheritance and per-service overrides
    {
        std::string common_conf = "test_common_identity.conf";
        {
            std::ofstream f(common_conf);
            f << "[common]\n"
              << "identity = cluster-alpha\n"
              << "server_agent = stratum-cluster/2.0\n"
              << "[router]\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "upstream = tcp://127.0.0.1:3332\n"
              << "upstream = tcp://backup.pool:3332 weight=2\n"
              << "[pool]\n"
              << "listen = tcp://0.0.0.0:3333\n"
              << "upstream = tcp://127.0.0.1:3332\n"
              << "[sv1-listener]\n"
              << "upstream = tcp://127.0.0.1:3332\n"
              << "[sv1-upstream]\n"
              << "listen = tcp://0.0.0.0:3332\n"
              << "pool = tcp://127.0.0.1:3333\n"
              << "[observer]\n"
              << "listen = tcp://0.0.0.0:8080\n"
              << "upstream = tcp://127.0.0.1:3332\n";
        }

        // Router
        stratum_local::RouterConfig rt_cfg;
        const char* rt_argv[] = {"sl-router", "-c", common_conf.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(rt_argv), rt_cfg, err));
        assert(rt_cfg.identity == "cluster-alpha");
        assert(rt_cfg.server_agent == "stratum-cluster/2.0");

        const char* rt_cli[] = {"sl-router", "-c", common_conf.c_str(), "--identity", "router-override"};
        assert(stratum_local::load_router_config(5, const_cast<char**>(rt_cli), rt_cfg, err));
        assert(rt_cfg.identity == "router-override");
        assert(rt_cfg.server_agent == "stratum-cluster/2.0");

        // Pool
        stratum_local::PoolConfig pl_cfg;
        const char* pl_argv[] = {"sl-pool", "-c", common_conf.c_str()};
        assert(stratum_local::load_pool_config(3, const_cast<char**>(pl_argv), pl_cfg, err));
        assert(pl_cfg.identity == "cluster-alpha");
        assert(pl_cfg.server_agent == "stratum-cluster/2.0");

        // Sv1-Miner-Gateway (downstream config)
        stratum_local::Sv1DownstreamConfig gw_cfg;
        const char* gw_argv[] = {"sl-sv1-listener", "-c", common_conf.c_str()};
        assert(stratum_local::load_sv1_listener_config(3, const_cast<char**>(gw_argv), gw_cfg, err));
        assert(gw_cfg.identity == "cluster-alpha");

        // Sv1-Pool-Proxy (upstream config)
        stratum_local::Sv1UpstreamConfig pp_cfg;
        const char* pp_argv[] = {"sl-sv1-upstream", "-c", common_conf.c_str()};
        assert(stratum_local::load_sv1_upstream_config(3, const_cast<char**>(pp_argv), pp_cfg, err));
        assert(pp_cfg.identity == "cluster-alpha");
        assert(pp_cfg.server_agent == "stratum-cluster/2.0");

        // Observer
        stratum_local::ObserverConfig obs_cfg;
        const char* obs_argv[] = {"sl-observer", "-c", common_conf.c_str()};
        assert(stratum_local::load_observer_config(3, const_cast<char**>(obs_argv), obs_cfg, err));
        assert(obs_cfg.identity == "cluster-alpha");

        std::filesystem::remove(common_conf);
    }

    std::cout << "  [✓] identity and server_agent parsing across all services verified" << std::endl;
}

void test_version_mask_config() {
    std::cout << "[TEST] Running test_version_mask_config..." << std::endl;
    std::string err;

    // Shared lexical parser: a 0x prefix forces hex, bare values follow the flag.
    assert(stratum_local::parse_uint32("0x1fffffe0", true) == 0x1fffffe0u);
    assert(stratum_local::parse_uint32(" 0X1FFFE000 ", false) == 0x1fffe000u);
    assert(stratum_local::parse_uint32("536870880", true) == 0x1fffffe0u);
    assert(stratum_local::parse_uint32("1fffffe0", false) == 0x1fffffe0u);
    assert(!stratum_local::parse_uint32("1fffffe0", true).has_value());
    assert(!stratum_local::parse_uint32("0x", true).has_value());
    assert(!stratum_local::parse_uint32("0x100000000", true).has_value());
    assert(!stratum_local::parse_uint32("-1", false).has_value());
    assert(!stratum_local::parse_uint32("", true).has_value());

    // Default is the BIP 323 reserved range.
    {
        stratum_local::ServerConfig config;
        assert(config.version_rolling_mask == 0x1fffffe0);
        const char* argv[] = {"sl-server"};
        assert(stratum_local::load_server_config(1, const_cast<char**>(argv), config, err));
        assert(config.version_rolling_mask == 0x1fffffe0);
    }

    // Explicit hex override (BIP 320 range remains a valid policy choice).
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--version-mask=0x1fffe000"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.version_rolling_mask == 0x1fffe000);
    }

    // Decimal and normalized key aliases.
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--versionmask=536870880"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.version_rolling_mask == 0x1fffffe0);
    }
    {
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "--version-rolling-mask=0x1fffffe0"};
        assert(stratum_local::load_server_config(2, const_cast<char**>(argv), config, err));
        assert(config.version_rolling_mask == 0x1fffffe0);
    }

    // Zero, top-tag bits, overflow, and malformed values are rejected.
    for (const char* bad : {"0", "0xE0000000", "0x20000000", "bogus", "0x100000000"}) {
        std::string arg = std::string("--version-mask=") + bad;
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", arg.c_str()};
        std::string load_err;
        assert(!stratum_local::load_server_config(2, const_cast<char**>(argv), config, load_err));
    }

    // INI key parsing in a sectioned file.
    {
        std::string conf_file = "test_version_mask.conf";
        {
            std::ofstream f(conf_file);
            f << "[server]\n"
              << "versionmask = 0x1fffe000\n";
        }
        stratum_local::ServerConfig config;
        const char* argv[] = {"sl-server", "-c", conf_file.c_str()};
        assert(stratum_local::load_server_config(3, const_cast<char**>(argv), config, err));
        assert(config.version_rolling_mask == 0x1fffe000);
        std::filesystem::remove(conf_file);
    }

    std::cout << "  [✓] Version rolling mask defaults, overrides, and bounds verified" << std::endl;
}

void test_router_chain_guard_config() {
    std::cout << "[TEST] Running test_router_chain_guard_config..." << std::endl;

    std::string err;

    // Defaults: chain_guard enabled, min_network_difficulty = 0.0
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {"sl-router", "-l", "tcp://127.0.0.1:3332", "-u", "tcp://127.0.0.1:3333"};
        assert(stratum_local::load_router_config(5, const_cast<char**>(argv), cfg, err));
        assert(cfg.chain_guard == true);
        assert(cfg.min_network_difficulty == 0.0);
    }

    // CLI flags: --min-network-diff and --no-chain-guard
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {
            "sl-router", "-l", "tcp://127.0.0.1:3332", "-u", "tcp://127.0.0.1:3333",
            "--min-network-diff", "1e12", "--no-chain-guard"
        };
        assert(stratum_local::load_router_config(8, const_cast<char**>(argv), cfg, err));
        assert(cfg.chain_guard == false);
        assert(cfg.min_network_difficulty == 1e12);
    }

    // INI keys in [router]
    {
        std::string conf_file = "test_router_chain_guard.conf";
        {
            std::ofstream f(conf_file);
            f << "[router]\n"
              << "listen = tcp://127.0.0.1:3332\n"
              << "upstream = tcp://127.0.0.1:3333\n"
              << "min-network-diff = 500000\n"
              << "chain-guard = false\n";
        }
        stratum_local::RouterConfig cfg;
        const char* argv[] = {"sl-router", "-c", conf_file.c_str()};
        assert(stratum_local::load_router_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.chain_guard == false);
        assert(cfg.min_network_difficulty == 500000.0);
        std::filesystem::remove(conf_file);
    }

    // Invalid values rejected
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {
            "sl-router", "-l", "tcp://127.0.0.1:3332", "-u", "tcp://127.0.0.1:3333",
            "--min-network-diff", "-5"
        };
        assert(!stratum_local::load_router_config(7, const_cast<char**>(argv), cfg, err));
    }
    {
        stratum_local::RouterConfig cfg;
        const char* argv[] = {
            "sl-router", "-l", "tcp://127.0.0.1:3332", "-u", "tcp://127.0.0.1:3333",
            "--min-network-diff", "notanumber"
        };
        assert(!stratum_local::load_router_config(7, const_cast<char**>(argv), cfg, err));
    }

    std::cout << "  [✓] Router chain-guard and min-network-diff config verified" << std::endl;
}

void test_pool_multi_output_shares_config() {
    std::cout << "[TEST] Running test_pool_multi_output_shares_config..." << std::endl;
    std::string err;

    // Default is false (anti-footgun: single full-allocation spendable output, clamped coinbaseWeightNeed)
    {
        stratum_local::PoolConfig cfg;
        assert(!cfg.allow_multi_output_shares);
        const char* argv[] = {"sl-pool", "--listen", "tcp://127.0.0.1:3333", "--upstream", "tcp://127.0.0.1:3332"};
        assert(stratum_local::load_pool_config(5, const_cast<char**>(argv), cfg, err));
        assert(!cfg.allow_multi_output_shares);
    }

    // CLI opt-in flag
    {
        stratum_local::PoolConfig cfg;
        const char* argv[] = {
            "sl-pool", "--listen", "tcp://127.0.0.1:3333", "--upstream", "tcp://127.0.0.1:3332",
            "--allow-multi-output-shares"
        };
        assert(stratum_local::load_pool_config(6, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_multi_output_shares);
    }

    // INI opt-in key
    {
        std::string conf_path = "/tmp/test_pool_multi_out.conf";
        {
            std::ofstream ofs(conf_path);
            ofs << "[pool]\n"
                << "listen=tcp://127.0.0.1:3333\n"
                << "upstream=tcp://127.0.0.1:3332\n"
                << "allow_multi_output_shares=1\n";
        }
        stratum_local::PoolConfig cfg;
        const char* argv[] = {"sl-pool", "-c", conf_path.c_str()};
        assert(stratum_local::load_pool_config(3, const_cast<char**>(argv), cfg, err));
        assert(cfg.allow_multi_output_shares);
        std::filesystem::remove(conf_path);
    }

    std::cout << "  [✓] pool allow_multi_output_shares config verified" << std::endl;
}

int main() {
    // Isolate unit tests from host user's ~/.sl configuration files
    ::setenv("HOME", "/tmp/stratum_local_test_nonexistent_home", 1);

    std::cout << "========================================" << std::endl;
    std::cout << " Running Stratum Local Config Unit Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    test_address_decoding();
    test_payout_rule_parsing();
    test_payout_calculations();
    test_config_file_loader();
    test_sectioned_config_file_loader();
    test_bitcoin_core_style_config();
    test_network_magic_config();
    test_workers_config();
    test_hashrate_and_difficulty_config();
    test_block_reserved_weight_max_config();
    test_version_mask_config();
    test_default_ports_config();
    test_service_config_loaders();
    test_common_service_config();
    test_apply_server_policy_on_job();
    test_append_open_mode_graffiti();
    test_graffiti_length_config();
    test_boolean_parsing();
    test_required_endpoints_config();
    test_unix_socket_config();
    test_template_interval_config();
    test_server_identity_and_agent_config();
    test_router_chain_guard_config();
    test_pool_multi_output_shares_config();

    std::cout << "========================================" << std::endl;
    std::cout << " All Config Unit Tests PASSED!          " << std::endl;
    std::cout << "========================================" << std::endl;
    return 0;
}

