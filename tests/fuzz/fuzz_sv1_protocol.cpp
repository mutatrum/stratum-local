#include "stratum-local/sv1/sv1_protocol.h"
#include "stratum-local/sv1/coinbase_splitter.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 64 * 1024) {
        return 0;
    }

    // 1. Fuzz SV1 JSON-RPC line parser and parameter extractors.
    std::string_view line(reinterpret_cast<const char*>(data), size);
    stratum_local::Sv1Message msg;
    if (stratum_local::Sv1Protocol::parse_line(line, msg)) {
        stratum_local::Sv1SubscribeResult sub_res;
        (void)stratum_local::Sv1Protocol::parse_subscribe_response(msg, sub_res);

        uint32_t mask = 0;
        (void)stratum_local::Sv1Protocol::parse_configure_mask(msg, mask);
        (void)stratum_local::Sv1Protocol::parse_configure_response(msg, mask);

        stratum_local::Sv1NotifyParams notify;
        (void)stratum_local::Sv1Protocol::parse_notify_params(msg, notify);

        double diff = 0.0;
        (void)stratum_local::Sv1Protocol::parse_difficulty_param(msg, diff);
    }

    // 2. Fuzz SV1 coinb1/coinb2 parser (Mode B).
    if (size >= 4) {
        const uint8_t en1_len = static_cast<uint8_t>(data[0] % 9);
        const uint8_t en2_size = static_cast<uint8_t>(data[1] % 9);
        const size_t split_hint = static_cast<size_t>(data[2]) | (static_cast<size_t>(data[3]) << 8);

        const uint8_t* body = data + 4;
        const size_t body_len = size - 4;
        if (body_len >= en1_len) {
            std::span<const uint8_t> extranonce1(body, en1_len);
            const uint8_t* rem = body + en1_len;
            const size_t rem_len = body_len - en1_len;
            const size_t split_pos = rem_len > 0 ? (split_hint % (rem_len + 1)) : 0;

            std::span<const uint8_t> coinb1(rem, split_pos);
            std::span<const uint8_t> coinb2(rem + split_pos, rem_len - split_pos);

            stratum_local::MiningJobData job;
            if (stratum_local::CoinbaseSplitter::parse_coinb_to_job(
                    coinb1, coinb2, extranonce1, en2_size, job)) {
                stratum_local::Sv1CoinbaseSplit roundtrip;
                (void)stratum_local::CoinbaseSplitter::split_job_to_coinb(
                    job, en1_len, en2_size, roundtrip);
            }
        }
    }

    return 0;
}
