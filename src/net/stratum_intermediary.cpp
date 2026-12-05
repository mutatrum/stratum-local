#include "stratum-local/stratum_intermediary.h"
#include "stratum-local/logging.h"
#include "stratum-local/validator.h"

#include <chrono>
#include <cstring>

namespace stratum_local {

std::unique_ptr<StratumTcpServer> create_intermediary_downstream_server(
    uint16_t port,
    const ServerInitOptions& init_opts,
    IntermediaryDownstreamCallbacks callbacks) {

    auto server = std::make_unique<StratumTcpServer>(port);
    init_stratum_server(*server, init_opts);

    if (callbacks.on_register) {
        server->setRegisterCallback(std::move(callbacks.on_register));
    }
    if (callbacks.on_get_job) {
        server->setCustomJobProvider(std::move(callbacks.on_get_job));
    }
    if (callbacks.on_disconnect) {
        server->setDisconnectCallback(std::move(callbacks.on_disconnect));
    }
    if (callbacks.on_share) {
        server->setAsyncShareCallback(std::move(callbacks.on_share));
    }
    return server;
}

kj::Promise<void> listen_intermediary_downstreams(
    kj::AsyncIoContext& context,
    const std::vector<Endpoint>& listen_endpoints,
    std::vector<kj::Own<kj::ConnectionReceiver>>& receiver_slots,
    StratumTcpServer& server,
    kj::TaskSet* tasks,
    bool reuse_port) {

    kj::Vector<kj::Promise<void>> binds;
    for (const auto& ep : listen_endpoints) {
        binds.add(ep.listen(context, reuse_port)
            .then([ep, &receiver_slots, &server, tasks, reuse_port](kj::Own<kj::ConnectionReceiver> receiver) {
                auto* ptr = receiver.get();
                receiver_slots.push_back(kj::mv(receiver));
                SL_LOG_INFO("[NET] Listening: peer=" << ep.to_string()
                            << " role=downstream"
                            << (reuse_port ? " reuseport=true" : ""));
                return runServerAcceptLoop(*ptr, server, tasks);
            }));
    }
    return kj::joinPromises(binds.releaseAsArray());
}

void IntermediaryUpstreamPeer::applySetTarget(
    const stratum::capnp::SetTarget::Reader& st,
    std::string_view peer_name) {

    auto tgt = st.getTarget();
    if (tgt.size() == 32) {
        std::memcpy(upstream_target.data(), tgt.begin(), 32);
        upstream_target_id = st.getTargetId();
        has_upstream_target = true;
        SL_LOG_INFO("[UPSTREAM] " << peer_name << " set target: id="
                    << static_cast<unsigned int>(upstream_target_id)
                    << " diff " << format_difficulty(difficulty_from_target(upstream_target)));
    }
}

kj::Promise<void> IntermediaryUpstreamPeer::runMessageLoop(
    kj::AsyncIoStream& stream,
    std::string_view peer_name,
    const std::atomic<bool>& running,
    std::function<void(const stratum::capnp::StratumMessage::Reader&)> on_message) const {

    if (!running.load() || !isStreamOpen()) {
        return kj::READY_NOW;
    }

    return runFramedMessageLoop(
        stream,
        std::string(peer_name),
        [this, &running]() { return running.load() && isStreamOpen(); },
        [this, cb = std::move(on_message)](const stratum::capnp::StratumMessage::Reader& msg) {
            if (connection) {
                connection->notifyActivity();
            }
            if (cb) {
                cb(msg);
            }
        });
}

IntermediaryShareEvaluation evaluate_intermediary_share(
    const stratum::capnp::SubmitShare::Reader& share,
    const MiningJobData& downstream_job,
    ClientSession* session,
    const IntermediaryShareEvalOptions& opts) {

    IntermediaryShareEvaluation out;

    std::span<const uint8_t> session_extranonce = (session != nullptr)
        ? std::span<const uint8_t>(session->session_extranonce)
        : std::span<const uint8_t>();

    CoreShareValidationOptions core_opts;
    core_opts.allow_unallocated = opts.allow_unallocated;
    core_opts.allow_non_standard_payouts = opts.allow_non_standard_payouts;
    core_opts.enforce_default_max_cb_weight = false;

    auto core = validate_share_core(share, downstream_job, session_extranonce, session, core_opts);
    if (!core.valid) {
        out.decision = IntermediaryShareDecision::REJECT;
        out.immediate_result.status = stratum::capnp::ShareStatus::REJECTED;
        out.immediate_result.reason = std::move(core.reason);
        out.immediate_result.block_found = false;
        return out;
    }

    // Ensure chaining E_up || minerExtranonce_down stays within the 16-byte wire cap upstream.
    if (opts.upstream_extranonce_len > 0 &&
        core.miner_extranonce.size() + opts.upstream_extranonce_len > MAX_MINER_EXTRANONCE_LEN) {
        out.decision = IntermediaryShareDecision::REJECT;
        out.immediate_result.status = stratum::capnp::ShareStatus::REJECTED;
        out.immediate_result.reason = "invalid-extranonce-prefix";
        out.immediate_result.block_found = false;
        return out;
    }

    out.full_miner_extranonce = std::move(core.miner_extranonce);
    out.resolved_version = core.resolved_version;
    out.resolved_ntime = core.resolved_ntime;
    out.pow = std::move(core.pow);

    bool meets_upstream = out.pow.block_found ||
        check_target(out.pow.header_hash, opts.upstream_target);

    bool meets_worker = false;
    double effective_target_diff = (session != nullptr && session->vardiff_state.current_difficulty > 0.0)
        ? session->vardiff_state.current_difficulty
        : 1.0;

    if (session != nullptr) {
        auto res = VardiffEngine::resolveShareTarget(
            session->vardiff_state, share.getTargetId(), out.pow.header_hash, out.pow.net_target);
        if (res.status == ShareTargetStatus::STALE_TARGET) {
            out.decision = IntermediaryShareDecision::REJECT;
            out.immediate_result.status = stratum::capnp::ShareStatus::STALE;
            out.immediate_result.reason = "stale-target";
            out.immediate_result.block_found = false;
            out.immediate_result.validated_diff = 0.0;
            return out;
        }
        meets_worker = (res.status == ShareTargetStatus::ACCEPTED);
        effective_target_diff = res.target_diff;
    } else {
        meets_worker = meets_upstream;
    }
    out.effective_target_diff = effective_target_diff;

    if (!meets_worker) {
        out.decision = IntermediaryShareDecision::REJECT;
        out.immediate_result.status = stratum::capnp::ShareStatus::REJECTED;
        out.immediate_result.reason = (out.pow.share_diff < 0.1) ? "pow-failure" : "low-difficulty";
        out.immediate_result.block_found = false;
        out.immediate_result.validated_diff = out.pow.share_diff;
        return out;
    }

    if (opts.duplicate_filter != nullptr &&
        !opts.duplicate_filter->checkAndInsert(out.pow.header_hash)) {
        out.decision = IntermediaryShareDecision::REJECT;
        out.immediate_result.status = stratum::capnp::ShareStatus::REJECTED;
        out.immediate_result.reason = "duplicate";
        out.immediate_result.block_found = false;
        out.immediate_result.validated_diff = 0.0;
        return out;
    }

    if (!meets_upstream) {
        out.decision = IntermediaryShareDecision::ABSORB_LOCALLY;
        out.immediate_result.status = stratum::capnp::ShareStatus::ACCEPTED;
        out.immediate_result.reason = "";
        out.immediate_result.block_found = false;
        out.immediate_result.validated_diff = effective_target_diff;
        return out;
    }

    out.decision = IntermediaryShareDecision::FORWARD_UPSTREAM;
    return out;
}

void populate_forwarded_submit_share(
    capnp::MallocMessageBuilder& out_msg,
    uint8_t upstream_share_id,
    uint32_t upstream_job_id,
    uint8_t upstream_target_id,
    const stratum::capnp::SubmitShare::Reader& downstream_share,
    uint32_t ntime,
    uint32_t version,
    std::span<const uint8_t> upstream_session_extranonce,
    std::span<const uint8_t> full_miner_extranonce,
    std::span<const uint8_t> extra_appended_vouts,
    uint16_t extra_appended_vout_count,
    std::span<const uint8_t> extra_miner_graffiti,
    uint32_t coinbase_weight_need) {

    std::vector<uint8_t> forwarded_extranonce;
    forwarded_extranonce.reserve(upstream_session_extranonce.size() + full_miner_extranonce.size());
    forwarded_extranonce.insert(forwarded_extranonce.end(),
                                upstream_session_extranonce.begin(),
                                upstream_session_extranonce.end());
    forwarded_extranonce.insert(forwarded_extranonce.end(),
                                full_miner_extranonce.begin(),
                                full_miner_extranonce.end());

    auto root = out_msg.initRoot<stratum::capnp::StratumMessage>();
    auto forwarded = root.initSubmitShare();
    forwarded.setShareId(upstream_share_id);
    forwarded.setJobId(upstream_job_id);
    forwarded.setTargetId(upstream_target_id);
    forwarded.setNonce(downstream_share.getNonce());
    forwarded.setNtime(ntime);
    forwarded.setVersion(version);
    forwarded.setMinerExtranonce(
        capnp::Data::Reader(forwarded_extranonce.data(), forwarded_extranonce.size()));

    if (extra_miner_graffiti.empty()) {
        if (downstream_share.hasMinerGraffiti()) {
            forwarded.setMinerGraffiti(downstream_share.getMinerGraffiti());
        }
    } else {
        auto downstream_graf = downstream_share.getMinerGraffiti();
        std::vector<uint8_t> combined_graf;
        combined_graf.reserve(extra_miner_graffiti.size() + downstream_graf.size());
        combined_graf.insert(combined_graf.end(), extra_miner_graffiti.begin(), extra_miner_graffiti.end());
        combined_graf.insert(combined_graf.end(), downstream_graf.begin(), downstream_graf.end());
        forwarded.setMinerGraffiti(capnp::Data::Reader(combined_graf.data(), combined_graf.size()));
    }

    if (extra_appended_vout_count == 0 && extra_appended_vouts.empty()) {
        if (downstream_share.hasMinerVouts()) {
            forwarded.setMinerVouts(downstream_share.getMinerVouts());
            forwarded.setMinerVoutCount(downstream_share.getMinerVoutCount());
        }
    } else {
        auto miner_vouts = downstream_share.getMinerVouts();
        std::vector<uint8_t> combined_vouts;
        combined_vouts.reserve(miner_vouts.size() + extra_appended_vouts.size());
        combined_vouts.insert(combined_vouts.end(), miner_vouts.begin(), miner_vouts.end());
        combined_vouts.insert(combined_vouts.end(), extra_appended_vouts.begin(), extra_appended_vouts.end());
        uint16_t combined_count = static_cast<uint16_t>(
            downstream_share.getMinerVoutCount() + extra_appended_vout_count);
        forwarded.setMinerVoutCount(combined_count);
        forwarded.setMinerVouts(capnp::Data::Reader(combined_vouts.data(), combined_vouts.size()));
    }

    forwarded.setCoinbaseWeightNeed(coinbase_weight_need);
}

kj::Promise<StratumServer::ShareResult> forward_intermediary_share_upstream(
    IntermediaryUpstreamPeer& upstream_peer,
    UpstreamShareTracker& share_tracker,
    size_t upstream_idx,
    uint32_t upstream_job_id,
    const stratum::capnp::SubmitShare::Reader& downstream_share,
    const ClientSession* session,
    const IntermediaryShareEvaluation& eval,
    std::span<const uint8_t> extra_appended_vouts,
    uint16_t extra_appended_vout_count,
    std::span<const uint8_t> extra_miner_graffiti,
    uint32_t coinbase_weight_need) {

    const uint32_t combined_vout_count =
        static_cast<uint32_t>(downstream_share.getMinerVoutCount()) + extra_appended_vout_count;
    if (combined_vout_count > UINT16_MAX) {
        StratumServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::REJECTED;
        result.reason = "payout-output-size-mismatch";
        return kj::Promise<StratumServer::ShareResult>(result);
    }

    auto tracked = share_tracker.trackShare(
        upstream_idx,
        downstream_share.getShareId(),
        session != nullptr ? session->session_id : 0,
        upstream_job_id);
    if (!tracked.has_value()) {
        StratumServer::ShareResult result;
        result.status = stratum::capnp::ShareStatus::REJECTED;
        result.reason = "x-too-many-in-flight-shares";
        return kj::Promise<StratumServer::ShareResult>(result);
    }
    uint8_t upstream_share_id = tracked->upstream_share_id;

    // Pre-size Segment 0 so forwarded multi-payout SubmitShare frames stay single-segment.
    const size_t downstream_vout_bytes = downstream_share.hasMinerVouts()
        ? downstream_share.getMinerVouts().size() : 0;
    const size_t payload_bytes = downstream_vout_bytes
                               + extra_appended_vouts.size()
                               + upstream_peer.session_extranonce.size()
                               + eval.full_miner_extranonce.size()
                               + extra_miner_graffiti.size()
                               + 256;
    const uint32_t initial_words = static_cast<uint32_t>(
        std::max<size_t>(1024, (payload_bytes / sizeof(::capnp::word)) + 64));
    ::capnp::MallocMessageBuilder forward_msg(initial_words);
    populate_forwarded_submit_share(
        forward_msg,
        upstream_share_id,
        upstream_job_id,
        upstream_peer.upstream_target_id,
        downstream_share,
        eval.resolved_ntime,
        eval.resolved_version,
        upstream_peer.session_extranonce,
        eval.full_miner_extranonce,
        extra_appended_vouts,
        extra_appended_vout_count,
        extra_miner_graffiti,
        coinbase_weight_need);

    upstream_peer.connection->enqueueFrame(
        forward_msg,
        [&share_tracker, upstream_idx, upstream_share_id]() {
            share_tracker.handleWriteFailure(upstream_idx, upstream_share_id);
        });

    double effective_target_diff = eval.effective_target_diff;
    bool local_block_found = eval.pow.block_found;
    return kj::mv(tracked->promise).then([effective_target_diff, local_block_found](StratumServer::ShareResult res) {
        if (res.status == stratum::capnp::ShareStatus::ACCEPTED) {
            if (res.validated_diff == 0.0) {
                res.validated_diff = effective_target_diff;
            }
            if (local_block_found) {
                res.block_found = true;
            }
        }
        return res;
    });
}

} // namespace stratum_local

