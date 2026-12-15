#include "stratum-local/message_validator.h"
#include "crypto/common.h"
#include <capnp/serialize.h>
#include <cstring>

namespace stratum_local {

bool MessageValidator::validateRegisterRequest(
    const stratum::capnp::RegisterRequest::Reader& req,
    ValidatedRegisterRequest& out,
    std::string& err) {

    if (req.hasUserIdentity()) {
        auto raw_id = req.getUserIdentity();
        if (raw_id.size() > MAX_USER_IDENTITY_LEN) {
            err = "RegisterRequest userIdentity exceeds maximum "
                + std::to_string(MAX_USER_IDENTITY_LEN) + " bytes (got "
                + std::to_string(raw_id.size()) + ")";
            return false;
        }
        out.user_identity.assign(raw_id.cStr(), raw_id.size());
    } else {
        out.user_identity.clear();
    }

    std::string agent = req.hasUserAgent() ? req.getUserAgent().cStr() : "";
    if (agent.size() > MAX_USER_AGENT_LEN) {
        agent.resize(MAX_USER_AGENT_LEN);
    }
    out.user_agent = std::move(agent);

    out.nominal_hash_rate = req.getNominalHashRate();
    return true;
}

bool MessageValidator::validateRegisterResponse(
    const stratum::capnp::RegisterResponse::Reader& resp,
    ValidatedRegisterResponse& out,
    std::string& err) {

    out.status = resp.getStatus();
    out.network_magic = resp.getNetworkMagic();

    std::string server_id = resp.hasServerIdentity() ? resp.getServerIdentity().cStr() : "";
    if (server_id.size() > MAX_SERVER_IDENTITY_LEN) {
        server_id.resize(MAX_SERVER_IDENTITY_LEN);
    }
    out.server_identity = std::move(server_id);

    std::string server_agent = resp.hasServerAgent() ? resp.getServerAgent().cStr() : "";
    if (server_agent.size() > MAX_SERVER_AGENT_LEN) {
        server_agent.resize(MAX_SERVER_AGENT_LEN);
    }
    out.server_agent = std::move(server_agent);

    std::string reason = resp.hasRejectReason() ? resp.getRejectReason().cStr() : "";
    if (reason.size() > MAX_REJECT_REASON_LEN) {
        reason.resize(MAX_REJECT_REASON_LEN);
    }
    out.reject_reason = std::move(reason);

    out.session_extranonce.clear();
    if (resp.hasSessionExtranonce()) {
        auto session_en = resp.getSessionExtranonce();
        out.session_extranonce.assign(session_en.begin(), session_en.end());
    }

    if (out.status == stratum::capnp::RegisterStatus::ACCEPTED) {
        if (out.session_extranonce.empty() || out.session_extranonce.size() > MAX_SESSION_EXTRANONCE_LEN) {
            err = "Invalid sessionExtranonce length: " + std::to_string(out.session_extranonce.size())
                + " (expected 1.." + std::to_string(MAX_SESSION_EXTRANONCE_LEN) + ")";
            return false;
        }
    } else {
        if (out.session_extranonce.size() > MAX_SESSION_EXTRANONCE_LEN) {
            err = "Oversized sessionExtranonce in non-accepted RegisterResponse: "
                + std::to_string(out.session_extranonce.size())
                + " (max " + std::to_string(MAX_SESSION_EXTRANONCE_LEN) + ")";
            return false;
        }
    }

    return true;
}

bool MessageValidator::validateSetTarget(
    const stratum::capnp::SetTarget::Reader& st,
    ValidatedSetTarget& out,
    std::string& err) {

    if (!st.hasTarget() || st.getTarget().size() != 32) {
        size_t sz = st.hasTarget() ? st.getTarget().size() : 0;
        err = "SetTarget target must be exactly 32 bytes (got " + std::to_string(sz) + ")";
        return false;
    }

    std::memcpy(out.target.data(), st.getTarget().begin(), 32);
    out.target_id = st.getTargetId();
    return true;
}

bool MessageValidator::validateSetTarget(
    const stratum::capnp::SetTarget::Reader& st,
    std::string& err) {

    if (!st.hasTarget() || st.getTarget().size() != 32) {
        size_t sz = st.hasTarget() ? st.getTarget().size() : 0;
        err = "SetTarget target must be exactly 32 bytes (got " + std::to_string(sz) + ")";
        return false;
    }

    return true;
}

bool MessageValidator::validateMiningJob(
    const stratum::capnp::MiningJob::Reader& job,
    std::string& err) {

    // prevHash MUST be exactly 32 bytes
    if (!job.hasPrevHash() || job.getPrevHash().size() != 32) {
        size_t sz = job.hasPrevHash() ? job.getPrevHash().size() : 0;
        err = "MiningJob prevHash must be exactly 32 bytes (got " + std::to_string(sz) + ")";
        return false;
    }

    // Merkle path length MUST be a multiple of 32 bytes and <= 512 bytes (0..16 branches)
    size_t merkle_branches = 0;
    if (job.hasMerklePath()) {
        auto mp = job.getMerklePath();
        if (mp.size() % 32 != 0) {
            err = "MiningJob merklePath size must be a multiple of 32 bytes (got "
                + std::to_string(mp.size()) + ")";
            return false;
        }
        if (mp.size() > MAX_MERKLE_PATH_BYTES) {
            err = "MiningJob merklePath exceeds maximum " + std::to_string(MAX_MERKLE_PATH_BYTES)
                + " bytes (got " + std::to_string(mp.size()) + ")";
            return false;
        }
        merkle_branches = mp.size() / 32;
    }

    // txCount consistency: txCount >= 1 and merklePath branches == ceil(log2(txCount))
    const uint16_t tx_count = job.getTxCount();
    if (tx_count == 0) {
        err = "MiningJob txCount must be at least 1";
        return false;
    }

    {
        size_t expected_branches = 0;
        uint32_t n = tx_count;
        while (n > 1) {
            n = (n + 1) / 2;
            ++expected_branches;
        }
        if (merkle_branches != expected_branches) {
            err = "MiningJob merklePath branch count (" + std::to_string(merkle_branches)
                + ") inconsistent with txCount=" + std::to_string(tx_count)
                + " (expected " + std::to_string(expected_branches) + ")";
            return false;
        }
    }

    // Reward balance: unallocatedSats <= totalSats
    if (job.getUnallocatedSats() > job.getTotalSats()) {
        err = "MiningJob unallocatedSats (" + std::to_string(job.getUnallocatedSats())
            + ") exceeds totalSats (" + std::to_string(job.getTotalSats()) + ")";
        return false;
    }

    // Serialized templateVouts match declared templateVoutCount & value balance
    // (templateVoutCount == 0 is permitted when templateVouts is empty, e.g. pre-SegWit Open Mode)
    const uint16_t template_vout_count = job.getTemplateVoutCount();
    {
        auto tv = job.getTemplateVouts();
        std::span<const uint8_t> tv_span(reinterpret_cast<const uint8_t*>(tv.begin()), tv.size());
        size_t ofs = 0;
        uint64_t template_sats = 0;
        for (uint16_t i = 0; i < template_vout_count; ++i) {
            if (ofs + 8 > tv_span.size()) {
                err = "MiningJob templateVouts truncated at output " + std::to_string(i);
                return false;
            }
            uint64_t val = 0;
            for (int b = 0; b < 8; ++b) {
                val |= static_cast<uint64_t>(tv_span[ofs + static_cast<size_t>(b)]) << (8 * b);
            }
            if (val > UINT64_MAX - template_sats) {
                err = "MiningJob templateVouts value sum overflow";
                return false;
            }
            template_sats += val;
            ofs += 8;

            uint64_t spk_len = 0;
            size_t consumed = 0;
            if (!read_compact_size(tv_span.subspan(ofs), spk_len, consumed)) {
                err = "MiningJob templateVouts malformed scriptPubKey length at output " + std::to_string(i);
                return false;
            }
            ofs += consumed;
            if (spk_len > tv_span.size() - ofs) {
                err = "MiningJob templateVouts truncated scriptPubKey at output " + std::to_string(i);
                return false;
            }
            ofs += static_cast<size_t>(spk_len);
        }
        if (ofs != tv_span.size()) {
            err = "MiningJob templateVouts byte length (" + std::to_string(tv_span.size())
                + ") does not match templateVoutCount=" + std::to_string(template_vout_count);
            return false;
        }
        if (template_sats > job.getTotalSats() - job.getUnallocatedSats()) {
            err = "MiningJob templateVouts value sum (" + std::to_string(template_sats)
                + ") exceeds totalSats - unallocatedSats ("
                + std::to_string(job.getTotalSats() - job.getUnallocatedSats()) + ")";
            return false;
        }
    }

    // scriptSig length bounds
    size_t head_len = job.hasScriptSigHead() ? job.getScriptSigHead().size() : 0;
    size_t tg_len = job.hasTemplateGraffiti() ? job.getTemplateGraffiti().size() : 0;
    size_t tail_len = job.hasScriptSigTail() ? job.getScriptSigTail().size() : 0;
    size_t static_script_sig_len = head_len + tg_len + tail_len;

    if (static_script_sig_len > 100) {
        err = "MiningJob scriptSig static parts exceed consensus 100-byte limit (got "
            + std::to_string(static_script_sig_len) + " bytes)";
        return false;
    }

    // Closed mode checks (BIP §4.1 rule 3)
    if (job.getScriptSigLen() > 0) {
        if (job.getScriptSigLen() < 2 || job.getScriptSigLen() > 100) {
            err = "MiningJob closed-mode scriptSigLen out of range [2, 100] (got "
                + std::to_string(job.getScriptSigLen()) + ")";
            return false;
        }
        if (job.getGraffitiBudget() != 0) {
            err = "MiningJob closed-mode graffitiBudget must be 0 (got "
                + std::to_string(job.getGraffitiBudget()) + ")";
            return false;
        }
        if (static_script_sig_len >= job.getScriptSigLen()) {
            err = "MiningJob closed-mode scriptSig static parts leave no room for minerExtranonce";
            return false;
        }
    }

    // Segment 0 streaming order (BIP Section 1.1): when templateVouts is non-empty,
    // non-empty scriptSig slices MUST precede templateVouts so constrained clients can
    // stream templateVouts directly into SHA-256 without buffering it.
    if (job.hasTemplateVouts() && job.getTemplateVouts().size() > 0) {
        const auto vouts_addr = reinterpret_cast<uintptr_t>(job.getTemplateVouts().begin());
        if (head_len > 0 &&
            reinterpret_cast<uintptr_t>(job.getScriptSigHead().begin()) > vouts_addr) {
            err = "MiningJob scriptSigHead must precede templateVouts in Segment 0";
            return false;
        }
        if (tg_len > 0 &&
            reinterpret_cast<uintptr_t>(job.getTemplateGraffiti().begin()) > vouts_addr) {
            err = "MiningJob templateGraffiti must precede templateVouts in Segment 0";
            return false;
        }
        if (tail_len > 0 &&
            reinterpret_cast<uintptr_t>(job.getScriptSigTail().begin()) > vouts_addr) {
            err = "MiningJob scriptSigTail must precede templateVouts in Segment 0";
            return false;
        }
    }

    return true;
}

void unpack_mining_job(
    const stratum::capnp::MiningJob::Reader& job,
    MiningJobData& out_job) {

    out_job.job_id = job.getJobId();
    out_job.version_rolling_mask = job.getVersionRollingMask();
    out_job.coinbase_version = job.getCoinbaseVersion();
    out_job.coinbase_sequence = job.getCoinbaseSequence();
    out_job.coinbase_lock_time = job.getCoinbaseLockTime();
    out_job.version = job.getVersion();

    auto ph = job.getPrevHash();
    if (ph.size() == 32) {
        std::memcpy(out_job.prev_hash.data(), ph.begin(), 32);
    } else {
        out_job.prev_hash.fill(0);
    }

    out_job.nbits = job.getNbits();
    out_job.ntime = job.getNtime();
    out_job.height = job.getHeight();
    out_job.tx_count = job.getTxCount();
    out_job.total_sats = job.getTotalSats();
    out_job.unallocated_sats = job.getUnallocatedSats();
    out_job.coinbase_weight_budget = job.getCoinbaseWeightBudget();
    out_job.graffiti_budget = job.getGraffitiBudget();
    out_job.script_sig_len = job.getScriptSigLen();
    out_job.template_vout_count = job.getTemplateVoutCount();

    if (job.hasScriptSigHead()) {
        auto ssh = job.getScriptSigHead();
        out_job.script_sig_head.assign(ssh.begin(), ssh.end());
    } else {
        out_job.script_sig_head.clear();
    }

    if (job.hasScriptSigTail()) {
        auto sst = job.getScriptSigTail();
        out_job.script_sig_tail.assign(sst.begin(), sst.end());
    } else {
        out_job.script_sig_tail.clear();
    }

    if (job.hasTemplateGraffiti()) {
        auto tg = job.getTemplateGraffiti();
        out_job.template_graffiti.assign(tg.begin(), tg.end());
    } else {
        out_job.template_graffiti.clear();
    }

    if (job.hasTemplateVouts()) {
        auto tv = job.getTemplateVouts();
        out_job.template_vouts.assign(tv.begin(), tv.end());
    } else {
        out_job.template_vouts.clear();
    }

    out_job.merkle_path.clear();
    if (job.hasMerklePath()) {
        auto mp = job.getMerklePath();
        for (size_t off = 0; off + 32 <= mp.size(); off += 32) {
            std::array<uint8_t, 32> h{};
            std::memcpy(h.data(), mp.begin() + off, 32);
            out_job.merkle_path.push_back(h);
        }
    }

    // Wire jobs never carry node-local IPC context.
    out_job.root_context.reset();
}

void populate_mining_job_builder(
    stratum::capnp::MiningJob::Builder& out,
    const MiningJobData& job) {

    out.setJobId(job.job_id);
    out.setVersionRollingMask(job.version_rolling_mask);

    out.setCoinbaseVersion(job.coinbase_version);
    out.setCoinbaseSequence(job.coinbase_sequence);
    out.setCoinbaseLockTime(job.coinbase_lock_time);

    if (!job.script_sig_head.empty()) {
        out.setScriptSigHead(capnp::Data::Reader(job.script_sig_head.data(), job.script_sig_head.size()));
    }
    if (!job.script_sig_tail.empty()) {
        out.setScriptSigTail(capnp::Data::Reader(job.script_sig_tail.data(), job.script_sig_tail.size()));
    }
    if (!job.template_graffiti.empty()) {
        out.setTemplateGraffiti(capnp::Data::Reader(job.template_graffiti.data(), job.template_graffiti.size()));
    }
    if (!job.template_vouts.empty()) {
        out.setTemplateVouts(capnp::Data::Reader(job.template_vouts.data(), job.template_vouts.size()));
    }

    if (!job.merkle_path.empty()) {
        out.setMerklePath(capnp::Data::Reader(
            reinterpret_cast<const capnp::byte*>(job.merkle_path.data()),
            job.merkle_path.size() * sizeof(std::array<uint8_t, 32>)));
    }

    out.setVersion(job.version);
    out.setPrevHash(capnp::Data::Reader(job.prev_hash.data(), job.prev_hash.size()));
    out.setNtime(job.ntime);
    out.setNbits(job.nbits);

    out.setHeight(job.height);
    out.setTotalSats(job.total_sats);
    out.setUnallocatedSats(job.unallocated_sats);
    out.setTxCount(job.tx_count);
    out.setCoinbaseWeightBudget(job.coinbase_weight_budget);
    out.setTemplateVoutCount(job.template_vout_count);
    out.setGraffitiBudget(job.graffiti_budget);
    out.setScriptSigLen(job.script_sig_len);
}

std::vector<uint8_t> serialize_mining_job(const MiningJobData& job) {
    // Size Segment 0 upfront so large payout sets (> 8 KiB) remain strictly
    // single-segment per BIP Section 1.1.
    const size_t payload_bytes = job.script_sig_head.size()
                               + job.script_sig_tail.size()
                               + job.template_graffiti.size()
                               + job.template_vouts.size()
                               + job.merkle_path.size() * sizeof(std::array<uint8_t, 32>)
                               + job.prev_hash.size();
    const uint32_t initial_words = static_cast<uint32_t>(
        std::max<size_t>(1024, (payload_bytes / sizeof(::capnp::word)) + 128));
    ::capnp::MallocMessageBuilder msg(initial_words);
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto mjob = root.initMiningJob();
    populate_mining_job_builder(mjob, job);

    auto flat = capnp::messageToFlatArray(msg);
    auto bytes = flat.asBytes();
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

bool MessageValidator::validateMiningJob(
    const stratum::capnp::MiningJob::Reader& job,
    MiningJobData& out_job,
    std::string& err) {

    if (!validateMiningJob(job, err)) {
        return false;
    }

    unpack_mining_job(job, out_job);
    return true;
}

bool MessageValidator::validateShareResponse(
    const stratum::capnp::ShareResponse::Reader& sr,
    ValidatedShareResponse& out,
    std::string& err) {
    (void)err;

    out.share_id = sr.getShareId();
    out.job_id = sr.getJobId();
    out.status = sr.getStatus();
    out.block_found = sr.getBlockFound();

    std::string reason = sr.hasReason() ? sr.getReason().cStr() : "";
    if (reason.size() > MAX_REJECT_REASON_LEN) {
        reason.resize(MAX_REJECT_REASON_LEN);
    }
    out.reason = std::move(reason);

    return true;
}

bool MessageValidator::validateSubmitShareWire(
    const stratum::capnp::SubmitShare::Reader& share,
    ValidatedSubmitShareWire& out,
    std::string& err) {

    // Note: minerExtranonce length > 16 is rejected at the share-validation layer
    // with ShareResponse(REJECTED, "invalid-extranonce-prefix") per BIP Appendix B.1,
    // rather than closing the connection at the frame layer.
    out.share_id = share.getShareId();
    out.job_id = share.getJobId();
    out.nonce = share.getNonce();
    out.ntime = share.getNtime();
    out.version = share.getVersion();

    if (share.hasMinerExtranonce()) {
        auto en = share.getMinerExtranonce();
        out.miner_extranonce.assign(en.begin(), en.end());
    } else {
        out.miner_extranonce.clear();
    }

    if (share.hasMinerGraffiti()) {
        auto g = share.getMinerGraffiti();
        out.miner_graffiti.assign(g.begin(), g.end());
    } else {
        out.miner_graffiti.clear();
    }

    out.miner_vout_count = share.getMinerVoutCount();
    if (share.hasMinerVouts()) {
        auto mv = share.getMinerVouts();
        out.miner_vouts.assign(mv.begin(), mv.end());
    } else {
        out.miner_vouts.clear();
    }

    out.coinbase_weight_need = share.getCoinbaseWeightNeed();
    out.target_id = share.getTargetId();
    if (out.coinbase_weight_need == 0) {
        err = "Invalid coinbaseWeightNeed: 0 (every share must report its absolute coinbase weight)";
        return false;
    }
    if (out.coinbase_weight_need > MAX_BLOCK_RESERVED_WEIGHT) {
        err = "Invalid coinbaseWeightNeed: " + std::to_string(out.coinbase_weight_need)
            + " (exceeds maximum " + std::to_string(MAX_BLOCK_RESERVED_WEIGHT) + " WU)";
        return false;
    }

    return true;
}

bool MessageValidator::validateMessage(
    const stratum::capnp::StratumMessage::Reader& msg,
    std::string& err,
    bool allow_unknown_union_tag) {

    switch (msg.which()) {
        case stratum::capnp::StratumMessage::REGISTER_REQUEST: {
            // Note: oversized userIdentity (> MAX_USER_IDENTITY_LEN) is rejected at the
            // registration handler layer with RegisterResponse(REJECTED, "invalid-identity")
            // per BIP Appendix B.1, rather than closing at the frame layer.
            // Still traverse text pointers here so malformed Cap'n Proto pointers fail closed.
            auto req = msg.getRegisterRequest();
            if (req.hasUserIdentity()) {
                (void)req.getUserIdentity();
            }
            if (req.hasUserAgent()) {
                (void)req.getUserAgent();
            }
            return true;
        }
        case stratum::capnp::StratumMessage::REGISTER_RESPONSE: {
            ValidatedRegisterResponse out;
            return validateRegisterResponse(msg.getRegisterResponse(), out, err);
        }
        case stratum::capnp::StratumMessage::MINING_JOB: {
            return validateMiningJob(msg.getMiningJob(), err);
        }
        case stratum::capnp::StratumMessage::SET_TARGET: {
            return validateSetTarget(msg.getSetTarget(), err);
        }
        case stratum::capnp::StratumMessage::SHARE_RESPONSE: {
            ValidatedShareResponse out;
            return validateShareResponse(msg.getShareResponse(), out, err);
        }
        case stratum::capnp::StratumMessage::SUBMIT_SHARE: {
            ValidatedSubmitShareWire out;
            return validateSubmitShareWire(msg.getSubmitShare(), out, err);
        }
        default:
            if (allow_unknown_union_tag) {
                return true;
            }
            err = "Unknown StratumMessage union discriminant";
            return false;
    }
}

bool MessageValidator::validateSingleSegmentWords(
    kj::ArrayPtr<const capnp::word> words,
    std::string& err) {
    if (words.size() < 2) {
        err = "Truncated Cap'n Proto frame: fewer than 2 words";
        return false;
    }
    const auto* raw = reinterpret_cast<const uint8_t*>(words.begin());
    const uint32_t num_segs_minus_1 = ReadLE32(raw);
    if (num_segs_minus_1 != 0) {
        err = "Multi-segment Cap'n Proto frames are prohibited (segments="
            + std::to_string(static_cast<uint64_t>(num_segs_minus_1) + 1) + ")";
        return false;
    }
    const uint32_t seg0_words = ReadLE32(raw + 4);
    if (seg0_words == 0 || static_cast<size_t>(seg0_words) + 1 != words.size()) {
        err = "Invalid single-segment Cap'n Proto frame length (seg0_words="
            + std::to_string(seg0_words) + ", frame_words=" + std::to_string(words.size()) + ")";
        return false;
    }
    return true;
}

bool MessageValidator::validateReader(
    capnp::MessageReader& reader,
    stratum::capnp::StratumMessage::Reader& out_msg,
    std::string& err,
    bool allow_unknown_union_tag) {
    try {
        out_msg = reader.getRoot<stratum::capnp::StratumMessage>();
        return validateMessage(out_msg, err, allow_unknown_union_tag);
    } catch (const kj::Exception& e) {
        err = std::string("Malformed Cap'n Proto frame: ") + e.getDescription().cStr();
        return false;
    }
}

} // namespace stratum_local
