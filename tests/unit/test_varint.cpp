#include "stratum-local/common.h"

#include <cassert>
#include <iostream>
#include <vector>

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

    // Height 1 -> 0x01 0x01
    auto h1 = stratum_local::encode_bip34_height(1);
    assert(h1.size() == 2);
    assert(h1[0] == 0x01);
    assert(h1[1] == 0x01);

    // Height 800000 (0x0c3500)
    auto h800k = stratum_local::encode_bip34_height(800000);
    assert(h800k[0] == 3);
    assert(h800k[1] == 0x00);
    assert(h800k[2] == 0x35);
    assert(h800k[3] == 0x0c);

    std::cout << "  -> BIP 34 height serialization tests passed!" << std::endl;
}

int main() {
    test_target_boundary_checks();
    test_bip34_height_encoding();

    std::cout << "[SUCCESS] test_varint completed successfully." << std::endl;
    return 0;
}
