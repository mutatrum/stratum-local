#include "stratum-local/server_session_common.h"
#include "stratum-local/message_validator.h"

#include <algorithm>

namespace stratum_local {

RegistrationOutcome evaluate_session_registration(
    SessionProtocolState& session,
    const stratum::capnp::RegisterRequest::Reader& req,
    PrefixSlicer& slicer,
    const RegistrationPolicy& policy) {

    if (session.registered) {
        return {RegistrationOutcome::Action::DUPLICATE, "duplicate-register", false};
    }

    ValidatedRegisterRequest vreq;
    std::string val_err;
    if (!MessageValidator::validateRegisterRequest(req, vreq, val_err)) {
        return {RegistrationOutcome::Action::REJECTED, "invalid-identity", false};
    }
    session.user_identity = std::move(vreq.user_identity);
    session.nominal_hash_rate = vreq.nominal_hash_rate;
    session.user_agent = std::move(vreq.user_agent);

    if (policy.max_hashrate > 0 && session.nominal_hash_rate > policy.max_hashrate) {
        return {RegistrationOutcome::Action::REJECTED, "nominal-hashrate-exceeds-pool-cap", false};
    }

    if (!session.prefix_alloc.has_value()) {
        if (auto alloc = slicer.allocate()) {
            session.prefix_alloc = *alloc;
            session.session_extranonce = alloc->session_extranonce;
        } else {
            session.session_extranonce.clear();
        }
    }

    if (!session.prefix_alloc.has_value() || session.session_extranonce.empty()) {
        return {RegistrationOutcome::Action::REJECTED, "extranonce-exhausted", false};
    }

    session.registered = true;
    session.registered_at = std::chrono::steady_clock::now();

    const bool send_initial_target =
        (session.nominal_hash_rate > 0 || policy.initial_target_for_zero_nominal);

    if (policy.vardiff) {
        session.vardiff_state = policy.vardiff->initSession(
            session.session_id, session.nominal_hash_rate, policy.network_target);
        if (send_initial_target) {
            VardiffEngine::promoteInitialTarget(session.vardiff_state);
        }
        session.target = session.vardiff_state.current_target;
    } else if (send_initial_target) {
        VardiffEngine::promoteInitialTarget(session.vardiff_state);
    }

    return {RegistrationOutcome::Action::ACCEPTED, {}, send_initial_target};
}

void build_register_response_message(
    capnp::MessageBuilder& msg,
    const RegistrationPolicy& policy,
    stratum::capnp::RegisterStatus status,
    std::span<const uint8_t> session_extranonce,
    std::string_view reject_reason) {

    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto resp = root.initRegisterResponse();
    resp.setStatus(status);
    if (!policy.server_identity.empty()) {
        resp.setServerIdentity(capnp::Text::Reader(policy.server_identity.data(), policy.server_identity.size()));
    }
    resp.setServerAgent(capnp::Text::Reader(policy.server_agent.data(), policy.server_agent.size()));
    resp.setNetworkMagic(policy.network_magic);
    if (!session_extranonce.empty()) {
        resp.setSessionExtranonce(capnp::Data::Reader(session_extranonce.data(), session_extranonce.size()));
    }
    if (!reject_reason.empty()) {
        resp.setRejectReason(capnp::Text::Reader(reject_reason.data(), reject_reason.size()));
    }
}

void build_set_target_message(
    capnp::MessageBuilder& msg,
    const std::array<uint8_t, 32>& target,
    uint8_t target_id) {

    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto set_target = root.initSetTarget();
    set_target.setTarget(capnp::Data::Reader(target.data(), target.size()));
    set_target.setTargetId(target_id);
}

void build_share_response_message(
    capnp::MessageBuilder& msg,
    uint8_t share_id,
    uint32_t job_id,
    stratum::capnp::ShareStatus status,
    bool block_found,
    std::string_view reason) {

    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto resp = root.initShareResponse();
    resp.setShareId(share_id);
    resp.setJobId(job_id);
    resp.setStatus(status);
    resp.setBlockFound(block_found);
    if (!reason.empty()) {
        resp.setReason(capnp::Text::Reader(reason.data(), reason.size()));
    }
}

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
    std::chrono::steady_clock::time_point now) {

    out_old_diff = session.vardiff_state.current_difficulty;
    if (!vardiff) {
        return std::nullopt;
    }

    if (status == stratum::capnp::ShareStatus::ACCEPTED) {
        double share_diff = validated_diff > 0.0 ? validated_diff : session.vardiff_state.current_difficulty;
        if (session.vardiff_state.total_shares_accepted == prev_accepted && !has_callback_new_target) {
            auto new_target = vardiff->recordShare(session.vardiff_state, net_target, now, share_diff);
            if (new_target.has_value()) {
                session.target = *new_target;
                return new_target;
            }
        }
    } else {
        if (session.vardiff_state.total_shares_rejected == prev_rejected) {
            vardiff->recordRejectedShare(session.vardiff_state);
        }
    }
    return std::nullopt;
}

uint8_t update_session_target(
    SessionProtocolState& session,
    double new_diff,
    const std::array<uint8_t, 32>& new_target,
    std::chrono::steady_clock::time_point now) {

    auto& state = session.vardiff_state;
    const uint8_t target_id = VardiffEngine::pushTarget(state, new_diff, new_target, now);
    state.window_shares = 0;
    state.window_start = now;
    session.target = new_target;
    return target_id;
}

bool clamp_session_target_ceiling(
    SessionProtocolState& session,
    double max_diff,
    const std::array<uint8_t, 32>& min_target,
    std::chrono::steady_clock::time_point now) {

    if (!session.registered) {
        return false;
    }
    const double threshold = max_diff * (1.0 + 1e-6);
    if (session.vardiff_state.current_difficulty <= threshold) {
        return false;
    }
    VardiffEngine::pushTarget(session.vardiff_state, max_diff, min_target, now);
    session.vardiff_state.window_shares = 0;
    session.vardiff_state.window_start = now;
    session.target = min_target;
    return true;
}

} // namespace stratum_local
