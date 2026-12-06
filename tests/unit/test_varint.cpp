#include "test_helpers.h"
#include "stratum-local/common.h"

#include <cassert>
#include <iostream>
#include <vector>

void test_varint_encoding_decoding() {
    std::cout << "[RUN] test_varint_encoding_decoding..." << std::endl;

    struct TestCase {
        uint64_t value;
        size_t expected_len;
        std::vector<uint8_t> expected_bytes;
    };

    std::vector<TestCase> cases = {
        {0, 1, {0x00}},
        {1, 1, {0x01}},
        {127, 1, {0x7f}},
        {128, 2, {0x80, 0x01}},
        {255, 2, {0xff, 0x01}},
        {16383, 2, {0xff, 0x7f}},
        {16384, 3, {0x80, 0x80, 0x01}},
        {2097151, 3, {0xff, 0xff, 0x7f}},
        {2097152, 4, {0x80, 0x80, 0x80, 0x01}},
        {0xffffffffffffffffULL, 10, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}}
    };

    for (const auto &tc : cases) {
        uint8_t buf[16] = {0};
        size_t written = stratum_local::encode_varint7(tc.value, buf);
        assert(written == tc.expected_len);
        for (size_t i = 0; i < written; ++i) {
            assert(buf[i] == tc.expected_bytes[i]);
        }

        uint64_t decoded_val = 0;
        size_t consumed = 0;
        bool ok = stratum_local::decode_varint7(std::span<const uint8_t>(buf, written), decoded_val, consumed);
        assert(ok);
        assert(decoded_val == tc.value);
        assert(consumed == tc.expected_len);
    }

    std::cout << "  -> All varint encoding/decoding test cases passed!" << std::endl;
}

void test_varint_error_handling() {
    std::cout << "[RUN] test_varint_error_handling..." << std::endl;

    // Truncated buffer: continuation bit is set on last byte
    std::vector<uint8_t> truncated = {0x80, 0x80}; // expects more bytes
    uint64_t val = 0;
    size_t consumed = 0;
    bool ok = stratum_local::decode_varint7(truncated, val, consumed);
    assert(!ok);
    assert(consumed == 0);

    // Empty buffer
    std::vector<uint8_t> empty;
    ok = stratum_local::decode_varint7(empty, val, consumed);
    assert(!ok);
    assert(consumed == 0);

    std::cout << "  -> Truncated and empty buffer error handling passed!" << std::endl;
}

void test_target_boundary_checks() {
    std::cout << "[RUN] test_target_boundary_checks..." << std::endl;

    std::array<uint8_t, 32> target = {0};
    // Set target to high difficulty: byte 31 is 0x00, byte 30 is 0x00, byte 29 is 0x01
    target[29] = 0x01;

    std::array<uint8_t, 32> winning_hash = {0};
    winning_hash[29] = 0x00; // strictly less than target

    std::array<uint8_t, 32> equal_hash = target; // equal

    std::array<uint8_t, 32> losing_hash = {0};
    losing_hash[29] = 0x02; // strictly greater than target

    assert(stratum_local::check_target(winning_hash, target));
    assert(stratum_local::check_target(equal_hash, target));
    assert(!stratum_local::check_target(losing_hash, target));

    std::cout << "  -> PoW target boundary comparison tests passed!" << std::endl;
}

void test_bip34_height_encoding() {
    std::cout << "[RUN] test_bip34_height_encoding..." << std::endl;

    // Height 0 -> OP_0 (0x00)
    auto h0 = stratum_local::encode_bip34_height(0);
    assert(h0.size() == 1 && h0[0] == 0x00);

    // Height 1 -> OP_1 (0x51), Height 16 -> OP_16 (0x60)
    auto h1 = stratum_local::encode_bip34_height(1);
    assert(h1.size() == 1 && h1[0] == 0x51);
    auto h16 = stratum_local::encode_bip34_height(16);
    assert(h16.size() == 1 && h16[0] == 0x60);

    // Height 17 -> 0x01 0x11
    auto h17 = stratum_local::encode_bip34_height(17);
    assert(h17.size() == 2 && h17[0] == 0x01 && h17[1] == 0x11);

    // Height 800000 (0x0c3500)
    auto h800k = stratum_local::encode_bip34_height(800000);
    assert(h800k[0] == 3);
    assert(h800k[1] == 0x00);
    assert(h800k[2] == 0x35);
    assert(h800k[3] == 0x0c);

    std::cout << "  -> BIP 34 height serialization tests passed!" << std::endl;
}

int main() {
    test_varint_encoding_decoding();
    test_varint_error_handling();
    test_target_boundary_checks();
    test_bip34_height_encoding();

    std::cout << "[SUCCESS] test_varint completed successfully." << std::endl;
    return 0;
}
