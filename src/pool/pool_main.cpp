#include "stratum-local/pool/stratum_pool.h"
#include "stratum-local/config.h"
#include "stratum-local/logging.h"
#include "stratum-local/daemon_runner.h"

using namespace stratum_local;

int main(int argc, char* argv[]) {
    return run_daemon<StratumPool, PoolConfig>(
        argc, argv, "sl-pool",
        load_pool_config,
        [](PoolConfig& config) -> bool {
            set_log_level(config.log_level);

            if (!gate_state_file(config)) {
                return false;
            }

            SL_LOG_STARTUP("sl-pool: PPLNS Micro-Pool");
            SL_LOG_STARTUP("  log level : " << log_level_to_string(config.log_level));
            SL_LOG_STARTUP("  upstream  : " << config.upstream_endpoint.to_string());
            SL_LOG_STARTUP("  listen    : " << config.listen_endpoint.to_string());
            SL_LOG_STARTUP("  accounting: " << accounting_mode_to_string(config.pplns.mode));
            if (config.pplns.mode == AccountingMode::WORK_DECAY_EMA) {
                SL_LOG_STARTUP("  multiplier: " << config.pplns.window_multiplier
                               << " (N = M * sum(D_clients))");
            } else if (config.pplns.mode == AccountingMode::FIFO_WINDOW) {
                SL_LOG_STARTUP("  window    : " << config.pplns.window_total_difficulty);
            }
            if (!config.state_file_path.empty()) {
                SL_LOG_STARTUP("  state file: " << config.state_file_path);
            }
            SL_LOG_STARTUP("  fee       : " << config.pplns.pool_fee_percent << "%");
            if (!config.pplns.pool_fee_address.empty()) {
                SL_LOG_STARTUP("  fee addr  : " << config.pplns.pool_fee_address);
            }
            if (config.allow_multi_output_shares) {
                SL_LOG_STARTUP("  multi-out : ALLOWED (trusted downstream / sub-pool mode)");
            }
            return true;
        });
}
