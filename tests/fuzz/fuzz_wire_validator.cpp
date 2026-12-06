#include "stratum-local/message_validator.h"
#include "stratum-local/validator.h"

#include <capnp/serialize.h>
#include <kj/exception.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

stratum_local::MiningJobData make_reference_job() {
    // Matches the MiningJob / SubmitShare vectors in spec/bip-stratum-local/test-vectors.md
    stratum_local::MiningJobData job;
    job.job_id = 101;
    job.version_rolling_mask = 0x1fffffe0;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xFFFFFFFF;
    job.coinbase_lock_time = 0;
    job.version = 0x20000000;
    job.nbits = 0x207fffff;
    job.ntime = 1700000000;
    job.height = 840000;
    job.tx_count = 1;
    job.total_sats = 362500000;
    job.unallocated_sats = 362500000;
    job.script_sig_head = {0x03, 0x20, 0xa1, 0x07, 0x53, 0x4c, 0xff};
    job.script_sig_tail = {};
    // Minimal OP_RETURN witness commitment output (0 sats, 2-byte script: OP_RETURN OP_0)
    job.template_vouts = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x6a, 0x00
    };
    job.template_vout_count = 1;
    job.graffiti_budget = 32;
    job.script_sig_len = 0;
    job.coinbase_weight_budget = 8000;
    return job;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > stratum_local::MAX_FRAME_SIZE) {
        return 0;
    }

    const size_t word_count = (size + sizeof(capnp::word) - 1) / sizeof(capnp::word);
    std::vector<capnp::word> words(word_count);
    std::memset(words.data(), 0, word_count * sizeof(capnp::word));
    std::memcpy(words.data(), data, size);

    std::string err;
    kj::ArrayPtr<const capnp::word> word_ptr(words.data(), words.size());

    // 1. Exercise BIP 1.1 single-segment wire header check.
    (void)stratum_local::MessageValidator::validateSingleSegmentWords(word_ptr, err);

    // 2. Attempt Cap'n Proto deserialization with traversal limits.
    try {
        capnp::ReaderOptions opts;
        opts.traversalLimitInWords = 8 * 1024;
        opts.nestingLimit = 64;

        // Cap'n Proto FlatArrayMessageReader expects the full single-segment
        // stream frame starting at Word 0 (matching ws_server and framing.cpp).
        capnp::FlatArrayMessageReader reader(word_ptr, opts);
        stratum::capnp::StratumMessage::Reader msg;

        // Validate in both server-strict and client-tolerant modes.
        bool ok_server = stratum_local::MessageValidator::validateReader(reader, msg, err, false);
        bool ok_client = stratum_local::MessageValidator::validateReader(reader, msg, err, true);

        if (ok_server || ok_client) {
            if (msg.isMiningJob()) {
                stratum_local::MiningJobData parsed_job;
                if (stratum_local::MessageValidator::validateMiningJob(msg.getMiningJob(), parsed_job, err)) {
                    (void)stratum_local::serialize_mining_job(parsed_job);
                }
            } else if (msg.isSubmitShare()) {
                static const stratum_local::MiningJobData ref_job = make_reference_job();
                static const std::array<uint8_t, 4> session_en = {0x01, 0x02, 0x03, 0x04};
                stratum_local::CoreShareValidationOptions core_opts;
                core_opts.allow_unallocated = true;
                core_opts.allow_non_standard_payouts = false;
                (void)stratum_local::validate_share_core(
                    msg.getSubmitShare(), ref_job, session_en, nullptr, core_opts);
            }
        }
    } catch (const kj::Exception&) {
        // Expected on malformed Cap'n Proto payloads.
    } catch (const std::exception&) {
        // Expected on malformed inputs.
    }

    return 0;
}
