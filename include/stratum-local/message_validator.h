#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <vector>
#include <string>

#include "stratum-local/common.h"
#include "stratum-local/job.h"
#include "proto/stratum.capnp.h"
#include <capnp/message.h>

namespace stratum_local {

struct ValidatedRegisterRequest {
    std::string user_identity;
    std::string user_agent;
    uint64_t nominal_hash_rate{0};
};

struct ValidatedRegisterResponse {
    stratum::capnp::RegisterStatus status{stratum::capnp::RegisterStatus::REJECTED};
    std::string server_identity;
    std::string server_agent;
    uint32_t network_magic{0};
    std::vector<uint8_t> session_extranonce;
    std::string reject_reason;
};

struct ValidatedSetTarget {
    std::array<uint8_t, 32> target{};
    uint8_t target_id{0};
};

struct ValidatedShareResponse {
    uint8_t share_id{0};
    uint32_t job_id{0};
    stratum::capnp::ShareStatus status{stratum::capnp::ShareStatus::REJECTED};
    bool block_found{false};
    std::string reason;
};

struct ValidatedSubmitShareWire {
    uint8_t share_id{0};
    uint32_t job_id{0};
    uint32_t nonce{0};
    uint32_t ntime{0};
    uint32_t version{0};
    std::vector<uint8_t> miner_extranonce;
    std::vector<uint8_t> miner_graffiti;
    uint16_t miner_vout_count{0};
    std::vector<uint8_t> miner_vouts;
    uint32_t coinbase_weight_need{0};
    uint8_t target_id{0};
};

/**
 * Defensive message and bounds validator enforcing BIP Section 1.1 & 1.2 constraints.
 * Protects downstream miners, proxies, and pools from schema shifts, malformed lengths,
 * and malicious or out-of-bounds payloads across all Stratum Local protocol messages.
 */
class MessageValidator {
public:
    /**
     * Validates and sanitizes a RegisterRequest.
     * Rejects userIdentity exceeding MAX_USER_IDENTITY_LEN (64 bytes) and
     * truncates userAgent to MAX_USER_AGENT_LEN (128 bytes).
     */
    static bool validateRegisterRequest(
        const stratum::capnp::RegisterRequest::Reader& req,
        ValidatedRegisterRequest& out,
        std::string& err);

    /**
     * Validates and sanitizes a RegisterResponse.
     * Enforces MAX_SERVER_IDENTITY_LEN (64), MAX_SERVER_AGENT_LEN (128), and MAX_REJECT_REASON_LEN (128) truncation.
     * Enforces sessionExtranonce bounds (1..8 bytes per BIP §4.2 / Appendix B.1, mandatory when status == ACCEPTED).
     */
    static constexpr size_t MAX_SESSION_EXTRANONCE_LEN = 8;
    static constexpr size_t MAX_MERKLE_PATH_BYTES = 512;

    static bool validateRegisterResponse(
        const stratum::capnp::RegisterResponse::Reader& resp,
        ValidatedRegisterResponse& out,
        std::string& err);

    /**
     * Validates SetTarget message.
     * Enforces target.size() == 32 (BIP Section 1.1).
     */
    static bool validateSetTarget(
        const stratum::capnp::SetTarget::Reader& st,
        ValidatedSetTarget& out,
        std::string& err);

    static bool validateSetTarget(
        const stratum::capnp::SetTarget::Reader& st,
        std::string& err);

    /**
     * Validates MiningJob wire fields.
     * Enforces:
     * - prevHash.size() == 32 (BIP Section 1.1)
     * - templateVouts bytes match templateVoutCount (0 allowed when templateVouts is empty)
     * - merklePath.size() % 32 == 0 (BIP Section 1.1)
     * - txCount >= 1; if txCount == 1 then merklePath must be empty
     * - unallocatedSats <= totalSats
     * - scriptSigHead + templateGraffiti + scriptSigTail total <= 100 bytes
     * - Closed mode scriptSigLen: 2 <= scriptSigLen <= 100 and static parts <= scriptSigLen
     */
    static bool validateMiningJob(
        const stratum::capnp::MiningJob::Reader& job,
        std::string& err);

    /**
     * Validates MiningJob and populates MiningJobData.
     */
    static bool validateMiningJob(
        const stratum::capnp::MiningJob::Reader& job,
        MiningJobData& out_job,
        std::string& err);

    /**
     * Validates and sanitizes ShareResponse.
     * Enforces MAX_REJECT_REASON_LEN (128) truncation.
     */
    static bool validateShareResponse(
        const stratum::capnp::ShareResponse::Reader& sr,
        ValidatedShareResponse& out,
        std::string& err);

    /**
     * Wire bounds pre-check for SubmitShare before full consensus validation.
     * Enforces minerExtranonce bounds (1..16 bytes).
     */
    static bool validateSubmitShareWire(
        const stratum::capnp::SubmitShare::Reader& share,
        ValidatedSubmitShareWire& out,
        std::string& err);

    /**
     * Validates top-level StratumMessage envelope based on its active union tag.
     * Per BIP §1.2, clients (inbound server messages) MUST ignore unknown union tags
     * (allow_unknown_union_tag = true), while servers MUST reject them (default false).
     */
    static bool validateMessage(
        const stratum::capnp::StratumMessage::Reader& msg,
        std::string& err,
        bool allow_unknown_union_tag = false);

    /**
     * Pre-deserialization check for BIP Section 1.1 single-segment invariant:
     * Word 0 must encode num_segments - 1 == 0 and segment0_words + 1 == words.size().
     */
    static bool validateSingleSegmentWords(
        kj::ArrayPtr<const capnp::word> words,
        std::string& err);

    /**
     * Post-deserialization hook: validates a deserialized MessageReader's StratumMessage root.
     * Catches any Cap'n Proto traversal/corrupt pointer exceptions and validates all BIP Section 1.1 bounds.
     * Returns true and populates out_msg on success; returns false and populates err on failure.
     * Pass allow_unknown_union_tag = true on client-side inbound readers (BIP §1.2).
     */
    static bool validateReader(
        capnp::MessageReader& reader,
        stratum::capnp::StratumMessage::Reader& out_msg,
        std::string& err,
        bool allow_unknown_union_tag = false);
};

/**
 * Unpacks all 22 wire fields of a MiningJob::Reader into MiningJobData.
 */
void unpack_mining_job(
    const stratum::capnp::MiningJob::Reader& job,
    MiningJobData& out_job);

/**
 * Populates a Cap'n Proto MiningJob::Builder from a MiningJobData struct.
 */
void populate_mining_job_builder(
    stratum::capnp::MiningJob::Builder& out,
    const MiningJobData& job);

/**
 * Serializes a MiningJobData into a flat StratumMessage(MiningJob) byte buffer.
 */
std::vector<uint8_t> serialize_mining_job(const MiningJobData& job);

} // namespace stratum_local
