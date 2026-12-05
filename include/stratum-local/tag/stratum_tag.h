#pragma once

#include "stratum-local/config.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/job.h"
#include "stratum-local/stratum_intermediary.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/upstream_connection.h"
#include "stratum-local/upstream_share_tracker.h"
#include "proto/stratum.capnp.h"

#include <kj/async-io.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace stratum_local {

/**
 * Encodes a raw data payload into a push-only OP_RETURN scriptPubKey:
 *   - empty payload -> [0x6a]
 *   - 1..75 bytes   -> [0x6a, len, data...]
 *   - 76..255 bytes -> [0x6a, 0x4c, len, data...]
 *   - 256..65535    -> [0x6a, 0x4d, len_lo, len_hi, data...]
 *
 * When allow_non_standard is false, enforces the Bitcoin Core standard
 * OP_RETURN scriptPubKey ceiling of 83 bytes (up to 80 data bytes).
 */
bool build_op_return_script(
    std::span<const uint8_t> payload,
    bool allow_non_standard,
    std::vector<uint8_t>& out_script,
    std::string& err_msg);

/**
 * Serializes a 0-satoshi OP_RETURN Bitcoin TxOut:
 *   [8 bytes nValue=0 (LE)] || CompactSize(script.size()) || script
 */
bool build_op_return_txout(
    std::span<const uint8_t> payload,
    bool allow_non_standard,
    std::vector<uint8_t>& out_txout,
    std::string& err_msg);

/**
 * Parses a newline-delimited payload specification (used by --file / file=).
 * Blank lines and lines starting with '#' are ignored.
 * Lines prefixed with "hex:" (case-insensitive) are decoded as raw hex bytes;
 * all other non-empty lines are treated as UTF-8 text bytes.
 */
bool parse_tag_file_content(
    std::string_view content,
    std::vector<std::vector<uint8_t>>& out_payloads,
    std::string& err_msg);

/**
 * StratumTag: Lightweight Stratum Local intermediary that injects one or more
 * 0-satoshi OP_RETURN outputs into candidate coinbase templates via associative
 * output composition (V_miner || V_tag || T_up) with zero Merkle recalculation.
 */
class StratumTag : public kj::AsyncObject {
public:
    StratumTag(kj::AsyncIoContext& context, TagConfig config);
    ~StratumTag();

    kj::Promise<void> start();
    void stop();

    bool isUpstreamConnected() const { return m_upstream.isConnected(); }

    /**
     * Manually triggers a re-check of the configured payload file (if any).
     * Returns true if the active OP_RETURN output set changed and triggered a
     * re-broadcast of the current upstream template.
     */
    bool reloadPayloadFile();

private:
    struct CachedTagJob {
        uint32_t upstream_job_id{0};
        MiningJobData downstream_job;
        std::vector<uint8_t> tag_vouts;
        uint16_t tag_vout_count{0};
        std::vector<uint8_t> tag_graffiti;
        // Weight (WU) of tag outputs that could not fit in the upstream budget
        // on this job, added to forwarded coinbaseWeightNeed so upstream can raise reserve.
        uint32_t dropped_wu{0};
        std::shared_ptr<std::atomic<uint32_t>> max_miner_need_wu;
    };

    kj::AsyncIoContext& m_context;
    TagConfig m_config;
    std::atomic<bool> m_running{true};

    // Upstream connection & share tracker
    IntermediaryUpstreamPeer m_upstream;
    UpstreamShareTracker m_share_tracker;
    std::string upstream_name() const { return m_upstream.displayName("Upstream"); }

    // Active serialized OP_RETURN outputs (protected by m_template_mutex)
    std::mutex m_template_mutex;
    std::vector<uint8_t> m_active_tag_vouts;
    uint16_t m_active_tag_vout_count{0};
    std::optional<std::string> m_last_file_content;
    bool m_last_file_present{false};

    // Latest upstream template for immediate re-synthesis on file reload
    std::optional<MiningJobData> m_latest_upstream_job;
    JobBuffer m_latest_broadcast_job;

    // Bounded history of synthesized jobs for in-flight share correlation
    BoundedJobCache<std::shared_ptr<const CachedTagJob>> m_jobs;
    DuplicateShareFilter m_duplicate_shares;

    // Downstream server
    std::unique_ptr<StratumTcpServer> m_downstream_server;
    std::vector<kj::Own<kj::ConnectionReceiver>> m_downstream_receivers;

    // File poll loop
    kj::Promise<void> filePollLoop();
    bool rebuildActiveTagOutputsLocked(const std::vector<std::vector<uint8_t>>& file_payloads);
    bool loadPayloadFileLocked(bool log_changes);

    // Upstream lifecycle
    kj::Promise<void> onUpstreamConnect(kj::AsyncIoStream& stream);
    kj::Promise<void> upstreamReadLoop(kj::AsyncIoStream& stream);
    void handleUpstreamMessage(const stratum::capnp::StratumMessage::Reader& msg);
    void onUpstreamDisconnect(bool was_connected);

    // Job synthesis
    void synthesizeAndBroadcastJob(const MiningJobData& upstream_job);

    // Downstream event hooks
    void onClientRegister(std::shared_ptr<ClientSession> session,
                          const stratum::capnp::RegisterRequest::Reader& req);
    JobBuffer onClientGetJob(const ClientSession& session);
    void onClientDisconnect(uint32_t session_id);
    kj::Promise<StratumTcpServer::ShareResult> handleDownstreamShare(
        const stratum::capnp::SubmitShare::Reader& share,
        std::shared_ptr<ClientSession> session);

    // TaskSet declared last so active background tasks (e.g. filePollLoop) cancel before destruction.
    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local
