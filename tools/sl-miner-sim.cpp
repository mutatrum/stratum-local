#include "proto/stratum.capnp.h"
#include "stratum-local/common.h"
#include "stratum-local/message_validator.h"
#include "stratum-local/endpoint.h"
#include "stratum-local/prefix_slicer.h"
#include "stratum-local/framing.h"

#include <poll.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

struct JobState {
    uint32_t job_id{0};
    uint32_t version{0};
    uint32_t ntime{0};
    uint32_t nbits{0};
    uint32_t coinbase_version{0};
    uint32_t coinbase_sequence{0};
    uint32_t coinbase_lock_time{0};
    uint8_t script_sig_len{0};
    uint8_t graffiti_budget{0};
    uint64_t unallocated_reward{0};
    uint32_t cb_weight_budget{0};
    std::array<uint8_t, 32> prev_hash{};
    std::vector<uint8_t> script_sig_head;
    std::vector<uint8_t> script_sig_tail;
    std::vector<uint8_t> template_graffiti;
    std::vector<uint8_t> template_vouts;
    uint16_t template_vout_count{0};
    std::vector<uint8_t> merkle_path_bytes;
    std::vector<std::array<uint8_t, 32>> merkle_path;
    double target_difficulty{1.0};
};

struct SessionState {
    std::vector<uint8_t> extranonce;
    // Number of extranonce2 bytes the closed-mode scriptSig leaves for this miner.
    uint8_t en2_len{0};
    // Configured graffiti vs active graffiti permitted by the current job's mode & budget.
    std::vector<uint8_t> configured_graffiti;
    std::vector<uint8_t> active_graffiti;
    std::vector<uint8_t> miner_en2;
    std::vector<uint8_t> miner_vouts;
    uint16_t miner_vout_count{0};
    std::array<uint8_t, 32> target{};
    uint8_t target_id{0};
    JobState job;
};

bool set_target(SessionState& state, const stratum::capnp::SetTarget::Reader& st) {
    stratum_local::ValidatedSetTarget vst;
    std::string err;
    if (!stratum_local::MessageValidator::validateSetTarget(st, vst, err)) {
        std::cerr << "[MINER ERROR] Invalid SetTarget: " << err << std::endl;
        return false;
    }
    std::memcpy(state.target.data(), vst.target.data(), state.target.size());
    state.target_id = vst.target_id;
    state.job.target_difficulty = stratum_local::difficulty_from_target(state.target);
    return true;
}

bool load_job(SessionState& state, const stratum::capnp::MiningJob::Reader& job) {
    stratum_local::MiningJobData validated;
    std::string val_err;
    if (!stratum_local::MessageValidator::validateMiningJob(job, validated, val_err)) {
        std::cerr << "[MINER ERROR] Invalid MiningJob: " << val_err << std::endl;
        return false;
    }

    JobState j;
    j.target_difficulty = state.job.target_difficulty;
    j.job_id = validated.job_id;
    j.version = validated.version;
    j.ntime = validated.ntime;
    j.nbits = validated.nbits;
    j.coinbase_version = validated.coinbase_version;
    j.coinbase_sequence = validated.coinbase_sequence;
    j.coinbase_lock_time = validated.coinbase_lock_time;
    j.script_sig_len = validated.script_sig_len;
    j.graffiti_budget = validated.graffiti_budget;
    j.prev_hash = validated.prev_hash;
    j.script_sig_head = std::move(validated.script_sig_head);
    j.script_sig_tail = std::move(validated.script_sig_tail);
    j.template_graffiti = std::move(validated.template_graffiti);
    j.template_vouts = std::move(validated.template_vouts);
    j.template_vout_count = validated.template_vout_count;
    j.merkle_path = std::move(validated.merkle_path);
    j.unallocated_reward = validated.unallocated_sats;
    j.cb_weight_budget = validated.coinbase_weight_budget;

    // Verify reward balance (unallocatedSats + sum(templateVouts) <= totalSats) before hashing.
    uint64_t total_sats = validated.total_sats;
    uint64_t template_sum = 0;
    size_t offset = 0;
    for (uint16_t i = 0; i < j.template_vout_count; ++i) {
        uint64_t value = 0;
        for (size_t b = 0; b < 8; ++b) {
            value |= static_cast<uint64_t>(j.template_vouts[offset + b]) << (8 * b);
        }
        offset += 8;
        uint64_t spk_len = 0;
        size_t cs_len = 0;
        if (!stratum_local::read_compact_size(
                std::span<const uint8_t>(j.template_vouts).subspan(offset), spk_len, cs_len) ||
            spk_len > j.template_vouts.size() - (offset + cs_len) ||
            value > UINT64_MAX - template_sum) {
            std::cerr << "[MINER ERROR] Malformed templateVouts in MiningJob" << std::endl;
            return false;
        }
        offset += cs_len + static_cast<size_t>(spk_len);
        template_sum += value;
    }
    if (offset != j.template_vouts.size() ||
        j.unallocated_reward > total_sats ||
        template_sum > total_sats - j.unallocated_reward) {
        std::cerr << "[MINER ERROR] MiningJob reward invariant violated "
                  << "(unallocatedSats=" << j.unallocated_reward
                  << " + templateVouts=" << template_sum
                  << " > totalSats=" << total_sats << "); refusing to hash" << std::endl;
        return false;
    }

    std::vector<uint8_t> miner_vouts;
    uint16_t miner_vout_count = 0;
    if (j.unallocated_reward > 0) {
        miner_vout_count = 1;
        miner_vouts.resize(31);
        for (size_t i = 0; i < 8; ++i) {
            miner_vouts[i] = static_cast<uint8_t>((j.unallocated_reward >> (8 * i)) & 0xFF);
        }
        miner_vouts[8] = 22; // CompactSize scriptPubKey length (22 bytes)
        miner_vouts[9] = 0x00; // OP_0
        miner_vouts[10] = 0x14; // PUSH 20
        for (size_t i = 0; i < 20; ++i) {
            miner_vouts[11 + i] = 0x42; // dummy pubkeyhash
        }
    }
    if (j.template_vout_count == 0 && miner_vout_count == 0) {
        std::cerr << "[MINER ERROR] MiningJob has templateVoutCount=0 and no minerVouts to add; refusing to hash"
                  << std::endl;
        return false;
    }

    // Enforce Closed Mode (scriptSigLen > 0) and graffitiBudget:
    // Never send minerGraffiti in Closed Mode or when graffitiBudget == 0.
    std::vector<uint8_t> active_graffiti;
    if (j.script_sig_len == 0 && j.graffiti_budget > 0 && !state.configured_graffiti.empty()) {
        size_t max_graf = std::min<size_t>(state.configured_graffiti.size(), j.graffiti_budget);
        size_t base_script = j.script_sig_head.size() + j.script_sig_tail.size() +
                             j.template_graffiti.size() + state.extranonce.size();
        if (base_script < stratum_local::MAX_SCRIPTSIG_LEN) {
            max_graf = std::min(max_graf, stratum_local::MAX_SCRIPTSIG_LEN - base_script);
            active_graffiti.assign(
                state.configured_graffiti.begin(),
                state.configured_graffiti.begin() + static_cast<std::ptrdiff_t>(max_graf));
        }
    }

    // Closed mode fixes the scriptSig length: whatever is left after head, tail,
    // templateGraffiti, and active graffiti belongs to the miner's extranonce2.
    size_t fixed_len = j.script_sig_head.size() + j.script_sig_tail.size() +
                       j.template_graffiti.size() + active_graffiti.size();
    uint8_t en2_len = 0;
    std::vector<uint8_t> miner_en2;
    if (j.script_sig_len > 0) {
        if (j.script_sig_len <= fixed_len) {
            std::cerr << "[MINER ERROR] scriptSigLen " << static_cast<int>(j.script_sig_len)
                      << " leaves no extranonce2 space" << std::endl;
            return false;
        }
        en2_len = static_cast<uint8_t>(j.script_sig_len - fixed_len);
        if (en2_len < state.extranonce.size()) {
            std::cerr << "[MINER ERROR] scriptSigLen " << static_cast<int>(j.script_sig_len)
                      << " leaves less space (" << static_cast<int>(en2_len)
                      << "B) than sessionExtranonce (" << state.extranonce.size() << "B)" << std::endl;
            return false;
        }
        miner_en2 = state.extranonce;
        miner_en2.resize(en2_len, 0x00);
    } else {
        en2_len = 0;
        miner_en2 = state.extranonce;
        if (fixed_len + miner_en2.size() < 2) {
            miner_en2.resize(2 - fixed_len, 0x00);
        }
        if (fixed_len + miner_en2.size() > stratum_local::MAX_SCRIPTSIG_LEN) {
            std::cerr << "[MINER ERROR] Open mode scriptSig length "
                      << (fixed_len + miner_en2.size())
                      << " exceeds MAX_SCRIPTSIG_LEN (" << stratum_local::MAX_SCRIPTSIG_LEN << ")"
                      << std::endl;
            return false;
        }
    }

    // (len(miner_extranonce) + len(miner_graffiti) + len(minerVouts) + ΔCompactSize(voutCount)) * 4 <= cb_weight_budget
    size_t vout_varint_delta = stratum_local::vout_count_varint_delta_bytes(
        j.template_vout_count, miner_vout_count);
    size_t additions_wu =
        (miner_en2.size() + active_graffiti.size() + miner_vouts.size() + vout_varint_delta) * 4;
    if (additions_wu > j.cb_weight_budget) {
        std::cerr << "[MINER ERROR] Candidate additions weight " << additions_wu
                  << " WU exceeds coinbaseWeightBudget " << j.cb_weight_budget << " WU" << std::endl;
        return false;
    }

    state.job = std::move(j);
    state.miner_vouts = std::move(miner_vouts);
    state.miner_vout_count = miner_vout_count;
    state.active_graffiti = std::move(active_graffiti);
    state.en2_len = en2_len;
    state.miner_en2 = std::move(miner_en2);

    std::cout << "[MINER] Received MiningJob: job_id=" << state.job.job_id
              << " height=" << job.getHeight()
              << " merkle_branches=" << state.job.merkle_path.size()
              << " unallocatedSats=" << state.job.unallocated_reward << " sats"
              << " coinbaseWeightBudget=" << state.job.cb_weight_budget << " WU"
              << " target_diff=" << state.job.target_difficulty << std::endl;
    return true;
}

/**
 * Reads the next frame, absorbing asynchronous SetTarget and MiningJob
 * broadcasts. Returns the first ShareResponse reached.
 */
struct ShareVerdict {
    int status{0};
    std::string reason;
    bool block_found{false};
};

bool read_until_response(kj::AsyncIoStream& stream,
                         kj::WaitScope& waitScope,
                         SessionState& state,
                         ShareVerdict& out) {
    for (;;) {
        auto words = stratum_local::readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        stratum::capnp::StratumMessage::Reader msg;
        std::string val_err;
        if (!stratum_local::MessageValidator::validateReader(reader, msg, val_err)) {
            out.reason = "invalid message: " + val_err;
            return false;
        }
        if (msg.isSetTarget()) {
            if (!set_target(state, msg.getSetTarget())) {
                out.reason = "invalid SetTarget";
                return false;
            }
            std::cout << "[MINER] Received SetTarget: target_diff=" << state.job.target_difficulty << std::endl;
            continue;
        }
        if (msg.isMiningJob()) {
            if (!load_job(state, msg.getMiningJob())) {
                out.reason = "invalid MiningJob";
                return false;
            }
            continue;
        }
        if (!msg.isShareResponse()) {
            out.reason = "unexpected message type " + std::to_string(static_cast<int>(msg.which()));
            return false;
        }
        auto resp = msg.getShareResponse();
        out.status = static_cast<int>(resp.getStatus());
        out.reason = resp.hasReason() ? resp.getReason().cStr() : "";
        out.block_found = resp.getBlockFound();
        return true;
    }
}

/**
 * Absorbs one pending broadcast without blocking. Returns true when the job or
 * target changed, so the caller must restart its search.
 */
bool absorb_pending(kj::AsyncIoStream& stream, kj::WaitScope& waitScope, SessionState& state) {
    KJ_IF_MAYBE(fd, stream.getFd()) {
        struct pollfd p{};
        p.fd = *fd;
        p.events = POLLIN;
        if (::poll(&p, 1, 0) <= 0) {
            return false;
        }
        auto words = stratum_local::readFrame(stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        stratum::capnp::StratumMessage::Reader msg;
        std::string val_err;
        if (!stratum_local::MessageValidator::validateReader(reader, msg, val_err)) {
            return false;
        }
        if (msg.isSetTarget()) {
            return set_target(state, msg.getSetTarget());
        }
        if (msg.isMiningJob()) {
            return load_job(state, msg.getMiningJob());
        }
    }
    return false;
}

} // namespace

int main(int argc, char* argv[]) {
    std::string endpoint_uri = "stratum-local://127.0.0.1:3332";
    std::string identity = "sim_miner_01";
    std::string worker_graffiti = "/sim/";
    uint32_t expected_magic = 0;
    uint64_t nominal_hashrate = 1000000ULL;
    uint32_t shares = 1;
    uint64_t search_budget = 0; // 0 = no nonce budget
    uint32_t solve_timeout_s = 15;
    bool nonce_given = false;
    uint32_t start_nonce = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "[MINER ERROR] " << name << " needs a value" << std::endl;
                std::exit(1);
            }
            return argv[++i];
        };
        if (arg == "--port") {
            endpoint_uri = "stratum-local://127.0.0.1:" + next("--port");
        } else if (arg.rfind("--port=", 0) == 0) {
            endpoint_uri = "stratum-local://127.0.0.1:" + arg.substr(7);
        } else if (arg == "--endpoint") {
            endpoint_uri = next("--endpoint");
        } else if (arg.rfind("--endpoint=", 0) == 0) {
            endpoint_uri = arg.substr(11);
        } else if (arg == "--worker") {
            identity = next("--worker");
        } else if (arg.rfind("--worker=", 0) == 0) {
            identity = arg.substr(9);
        } else if (arg == "--graffiti") {
            worker_graffiti = next("--graffiti");
        } else if (arg.rfind("--graffiti=", 0) == 0) {
            worker_graffiti = arg.substr(11);
        } else if (arg == "--hashrate") {
            nominal_hashrate = std::strtoull(next("--hashrate").c_str(), nullptr, 10);
        } else if (arg.rfind("--hashrate=", 0) == 0) {
            nominal_hashrate = std::strtoull(arg.substr(11).c_str(), nullptr, 10);
        } else if (arg == "--shares") {
            shares = static_cast<uint32_t>(std::strtoul(next("--shares").c_str(), nullptr, 10));
        } else if (arg.rfind("--shares=", 0) == 0) {
            shares = static_cast<uint32_t>(std::strtoul(arg.substr(9).c_str(), nullptr, 10));
        } else if (arg == "--search-budget") {
            search_budget = std::strtoull(next("--search-budget").c_str(), nullptr, 10);
        } else if (arg.rfind("--search-budget=", 0) == 0) {
            search_budget = std::strtoull(arg.substr(16).c_str(), nullptr, 10);
        } else if (arg == "--solve-timeout") {
            solve_timeout_s = static_cast<uint32_t>(std::strtoul(next("--solve-timeout").c_str(), nullptr, 10));
        } else if (arg.rfind("--solve-timeout=", 0) == 0) {
            solve_timeout_s = static_cast<uint32_t>(std::strtoul(arg.substr(16).c_str(), nullptr, 10));
        } else if (arg == "--nonce") {
            start_nonce = static_cast<uint32_t>(std::strtoul(next("--nonce").c_str(), nullptr, 0));
            nonce_given = true;
        } else if (arg.rfind("--nonce=", 0) == 0) {
            start_nonce = static_cast<uint32_t>(std::strtoul(arg.substr(8).c_str(), nullptr, 0));
            nonce_given = true;
        } else if (arg == "--magic") {
            stratum_local::parse_magic(next("--magic"), expected_magic);
        } else if (arg.rfind("--magic=", 0) == 0) {
            stratum_local::parse_magic(arg.substr(8), expected_magic);
        } else if (arg == "-h" || arg == "--help") {
            std::cout << "usage: sl-miner-sim [--endpoint URI | --port N] [--worker NAME]\n"
                         "                    [--graffiti TEXT] [--hashrate HASHES_PER_SECOND]\n"
                         "                    [--shares N] [--search-budget N | --solve-timeout SECONDS]\n"
                         "                    [--nonce HEX] [--magic HEX]\n"
                         "  A share needs about 2^32 * difficulty hashes on average. Declare a\n"
                         "  hashrate the machine can actually reach, and run the upstream with a\n"
                         "  low vardiff min_difficulty when the difficulty is not already low.\n";
            return 0;
        } else {
            std::cerr << "[MINER ERROR] Unknown option: " << arg << std::endl;
            return 1;
        }
    }

    if (!nonce_given) {
        start_nonce = static_cast<uint32_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    }

    auto ioContext = kj::setupAsyncIo();
    auto& waitScope = ioContext.waitScope;

    auto ep = stratum_local::Endpoint::parse(endpoint_uri, 3332);
    std::cout << "[MINER] Connecting to " << ep.to_string() << "..." << std::endl;
    auto stream = ep.connect(ioContext).wait(waitScope);
    std::cout << "[MINER] Connection established!" << std::endl;

    SessionState state;
    state.configured_graffiti.assign(worker_graffiti.begin(), worker_graffiti.end());
    {
        std::vector<uint8_t> ex;
        try {
            auto session_info = stratum_local::performUpstreamRegistration(
                *stream,
                "MINER",
                {
                    .user_identity = identity,
                    .nominal_hashrate = nominal_hashrate,
                    .user_agent = "sl-miner-sim/" STRATUM_LOCAL_VERSION,
                    .expected_magic = expected_magic
                }
            ).wait(waitScope);
            state.extranonce = std::move(session_info.session_extranonce);
        } catch (const kj::Exception& e) {
            std::cerr << "[MINER ERROR] Registration failed: " << e.getDescription().cStr() << std::endl;
            return 1;
        }
    }

    // Initial SetTarget and MiningJob arrive before the first share.
    {
        bool got_target = false;
        bool got_job = false;
        for (int i = 0; i < 6 && !(got_target && got_job); ++i) {
            auto words = stratum_local::readFrame(*stream).wait(waitScope);
            capnp::FlatArrayMessageReader reader(words);
            stratum::capnp::StratumMessage::Reader msg;
            std::string val_err;
            if (!stratum_local::MessageValidator::validateReader(reader, msg, val_err)) {
                std::cerr << "[MINER ERROR] Invalid handshake message: " << val_err << std::endl;
                return 1;
            }
            if (msg.isSetTarget()) {
                if (!set_target(state, msg.getSetTarget())) return 1;
                got_target = true;
            } else if (msg.isMiningJob()) {
                if (!load_job(state, msg.getMiningJob())) return 1;
                got_job = true;
            }
        }
        if (!got_target || !got_job) {
            std::cerr << "[MINER ERROR] Missing initial SetTarget or MiningJob" << std::endl;
            return 1;
        }
    }

    uint8_t share_id = 1;
    uint32_t nonce = start_nonce;
    uint32_t accepted = 0;
    uint32_t rejected = 0;

    for (uint32_t n = 0; n < shares; ++n) {
        bool submitted = false;
        while (!submitted) {
            uint32_t chosen = nonce;
            bool met = false;
            bool restart = false;
            double found_diff = 0.0;
            uint64_t attempts = 0;
            auto expected_hashes = 4294967296.0 * state.job.target_difficulty;
            std::cout << "[MINER] Share #" << (n + 1) << " at target_diff="
                      << state.job.target_difficulty << " (expected ~" << static_cast<uint64_t>(expected_hashes)
                      << " hashes)" << std::endl;
            if (expected_hashes > 1e10) {
                std::cout << "[MINER] Warning: that is far above what a CPU reaches in the timeout;"
                             " use a low-difficulty upstream for this test" << std::endl;
            }
            auto candidate_cb = stratum_local::assemble_legacy_coinbase(
                state.job.coinbase_version,
                state.job.script_sig_head,
                state.job.script_sig_tail,
                state.miner_en2,
                state.job.template_graffiti,
                state.active_graffiti,
                state.miner_vouts,
                state.miner_vout_count,
                state.job.template_vouts,
                state.job.template_vout_count,
                state.job.coinbase_sequence,
                state.job.coinbase_lock_time);
            auto cb_txid = stratum_local::sha256d(candidate_cb);
            auto merkle_root = stratum_local::fold_merkle_root(cb_txid, state.job.merkle_path);
            auto header = stratum_local::assemble_block_header(
                state.job.version,
                state.job.prev_hash,
                merkle_root,
                state.job.ntime,
                state.job.nbits,
                nonce);

            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(solve_timeout_s);
            for (;; ++attempts) {
                if ((attempts & 0xFFF) == 0) {
                    if (search_budget != 0 && attempts >= search_budget) {
                        break;
                    }
                    if (solve_timeout_s != 0 && std::chrono::steady_clock::now() >= deadline) {
                        break;
                    }
                    // A new job or target invalidates the header being hashed.
                    if (absorb_pending(*stream, waitScope, state)) {
                        restart = true;
                        break;
                    }
                }
                chosen = nonce++;
                header[76] = static_cast<uint8_t>(chosen & 0xff);
                header[77] = static_cast<uint8_t>((chosen >> 8) & 0xff);
                header[78] = static_cast<uint8_t>((chosen >> 16) & 0xff);
                header[79] = static_cast<uint8_t>((chosen >> 24) & 0xff);
                auto header_hash = stratum_local::sha256d(header);
                if (stratum_local::check_target(header_hash, state.target)) {
                    met = true;
                    found_diff = stratum_local::difficulty_from_target(header_hash);
                    break;
                }
            }
            if (restart) {
                std::cout << "[MINER] Job or target changed; restarting search" << std::endl;
                continue;
            }
            if (!met) {
                std::cout << "[MINER] Search stopped after " << attempts
                          << " nonces at target_diff=" << state.job.target_difficulty
                          << "; submitting anyway" << std::endl;
            } else {
                std::cout << "[MINER] Found share diff=" << found_diff
                          << " at target_diff=" << state.job.target_difficulty << std::endl;
            }

            const uint32_t share_words = static_cast<uint32_t>(
                std::max<size_t>(1024, (state.miner_vouts.size() + 256) / sizeof(::capnp::word)));
            ::capnp::MallocMessageBuilder share_msg(share_words);
            auto root = share_msg.initRoot<stratum::capnp::StratumMessage>();
            auto submit = root.initSubmitShare();
            submit.setShareId(share_id);
            submit.setJobId(state.job.job_id);
            submit.setTargetId(state.target_id);
            submit.setNonce(chosen);
            submit.setNtime(state.job.ntime);
            submit.setVersion(state.job.version);
            submit.setMinerExtranonce(capnp::Data::Reader(state.miner_en2.data(), state.miner_en2.size()));
            if (!state.active_graffiti.empty()) {
                submit.setMinerGraffiti(capnp::Data::Reader(state.active_graffiti.data(), state.active_graffiti.size()));
            }
            submit.setMinerVoutCount(state.miner_vout_count);
            if (!state.miner_vouts.empty()) {
                submit.setMinerVouts(capnp::Data::Reader(state.miner_vouts.data(), state.miner_vouts.size()));
            }
            {
                const std::array<uint8_t, 32> witness_reserved{};
                submit.setCoinbaseWeightNeed(static_cast<uint32_t>(
                    stratum_local::compute_coinbase_weight(candidate_cb.size(), witness_reserved)));
            }

            stratum_local::writeFrame(*stream, share_msg).wait(waitScope);
            std::cout << "[MINER] Submitted share #" << (n + 1) << " id=" << static_cast<int>(share_id)
                      << " job_id=" << state.job.job_id << " nonce=0x" << std::hex << chosen << std::dec
                      << " attempts=" << attempts << std::endl;
            share_id = static_cast<uint8_t>(share_id + 1);

            ShareVerdict verdict;
            if (!read_until_response(*stream, waitScope, state, verdict)) {
                std::cerr << "[MINER ERROR] " << verdict.reason << std::endl;
                return 1;
            }
            bool ok = verdict.status == static_cast<int>(stratum::capnp::ShareStatus::ACCEPTED);
            if (ok) {
                ++accepted;
            } else {
                ++rejected;
            }
            std::cout << "[MINER] ShareResponse: accepted=" << (ok ? "true" : "false")
                      << " reason=" << verdict.reason
                      << " blockFound=" << (verdict.block_found ? "true" : "false") << std::endl;
            submitted = true;
        }
    }

    std::cout << "[MINER] Done: accepted=" << accepted << " rejected=" << rejected << std::endl;
    return accepted > 0 ? 0 : 2;
}
