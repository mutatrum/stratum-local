#pragma once

#include <cstdint>
#include <vector>

namespace stratum_local {

/**
 * Test helper: serializes a block height according to minimal BIP 34 script format:
 * - height 0       -> OP_0 (0x00)
 * - height 1..16   -> OP_1..OP_16 (0x51..0x60)
 * - height >= 17   -> [op_push length] [little-endian height bytes (+ 0x00 sign byte if MSB >= 0x80)]
 * (e.g. height 1 -> 0x51; height 500000 -> 0x03 0x20 0xa1 0x07).
 */
inline std::vector<uint8_t> encode_bip34_height(uint32_t height) {
    if (height == 0) {
        return {0x00};
    }
    if (height <= 16) {
        return {static_cast<uint8_t>(0x50 + height)};
    }

    std::vector<uint8_t> height_bytes;
    uint32_t temp = height;
    while (temp > 0) {
        height_bytes.push_back(static_cast<uint8_t>(temp & 0xff));
        temp >>= 8;
    }

    if (height_bytes.back() & 0x80) {
        height_bytes.push_back(0x00);
    }

    std::vector<uint8_t> result;
    result.push_back(static_cast<uint8_t>(height_bytes.size()));
    result.insert(result.end(), height_bytes.begin(), height_bytes.end());
    return result;
}

} // namespace stratum_local
