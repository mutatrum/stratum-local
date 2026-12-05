#pragma once

#include "stratum-local/common.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/vardiff.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace stratum_local {

// Common protocol-level session state shared across server frontends
// (StratumServer over TCP/TLS/Unix and StratumWsServer over WebSocket).
struct SessionProtocolState {
    uint32_t session_id{0};
    bool registered{false};
    std::string user_identity;
    uint64_t nominal_hash_rate{0};
    std::string user_agent;
    std::vector<uint8_t> session_extranonce;
    std::optional<SubAllocation> prefix_alloc;
    std::array<uint8_t, 32> target{};
    VardiffSessionState vardiff_state;
    std::chrono::steady_clock::time_point registered_at{};
};

struct RegistrationPolicy {
    std::string_view server_identity;
    std::string_view server_agent;
    uint32_t network_magic{0xD9B4BEF9};
    uint64_t max_hashrate{0};
    bool initial_target_for_zero_nominal{false};
    std::array<uint8_t, 32> network_target{};
    std::shared_ptr<VardiffEngine> vardiff;
};

struct RegistrationOutcome {
    enum class Action {
        ACCEPTED,
        REJECTED,
        DUPLICATE
    };
    Action action{Action::REJECTED};
    std::string reject_reason;
    bool send_initial_target{false};
};

// Evaluates a RegisterRequest against shared BIP invariants:
// duplicate guard, field validation, max_hashrate cap, PrefixSlicer allocation,
// VardiffEngine initialization clamped to network_target, and initial SetTarget gating.
RegistrationOutcome evaluate_session_registration(
    SessionProtocolState& session,
    const stratum::capnp::RegisterRequest::Reader& req,
    PrefixSlicer& slicer,
    const RegistrationPolicy& policy);

// Shared Cap'n Proto message builders preserving BIP NULL-pointer omission rules.
void build_register_response_message(
    capnp::MessageBuilder& msg,
    const RegistrationPolicy& policy,
    stratum::capnp::RegisterStatus status,
    std::span<const uint8_t> session_extranonce,
    std::string_view reject_reason = {});

void build_set_target_message(
    capnp::MessageBuilder& msg,
    const std::array<uint8_t, 32>& target,
    uint8_t target_id);

void build_share_response_message(
    capnp::MessageBuilder& msg,
    uint8_t share_id,
    uint32_t job_id,
    stratum::capnp::ShareStatus status,
    bool block_found,
    std::string_view reason = {});

// Updates session vardiff state on a share outcome if not already updated by a callback.
// Returns the new 32-byte target if a retarget occurred (and updates session.target).
std::optional<std::array<uint8_t, 32>> apply_session_vardiff_on_share(
    SessionProtocolState& session,
    const std::shared_ptr<VardiffEngine>& vardiff,
    const std::array<uint8_t, 32>& net_target,
    stratum::capnp::ShareStatus status,
    double validated_diff,
    uint64_t prev_accepted,
    uint64_t prev_rejected,
    bool has_callback_new_target,
    double& out_old_diff,
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

// Updates session target, pushing a new session-scoped targetId onto the
// session's active target history, and returns the newly assigned targetId.
uint8_t update_session_target(
    SessionProtocolState& session,
    double new_diff,
    const std::array<uint8_t, 32>& new_target,
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

// One-way difficulty ceiling clamp (D_down <= max_diff).
// Returns true if the session was clamped and should receive SetTarget(min_target, current_target_id).
bool clamp_session_target_ceiling(
    SessionProtocolState& session,
    double max_diff,
    const std::array<uint8_t, 32>& min_target,
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

} // namespace stratum_local
