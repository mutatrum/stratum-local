#include "stratum-local/compat/script_builder.h"
#include "stratum-local/endpoint.h"

#include <kj/exception.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 4096) {
        return 0;
    }

    std::string text(reinterpret_cast<const char*>(data), size);

    // 1. Fuzz C address/script parsers (Bech32/Bech32m, Base58Check, raw hex).
    uint8_t script[MAX_SCRIPTPUBKEY_LEN];
    size_t script_len = 0;
    if (address_to_scriptpubkey(text.c_str(), script, &script_len) == 0) {
        char addr_out[MAX_ADDRESS_STRING_LEN];
        scriptpubkey_to_address(script, script_len, addr_out, sizeof(addr_out), "bc", false);
        scriptpubkey_to_address(script, script_len, addr_out, sizeof(addr_out), "tb", true);

        uint8_t txout[MAX_COINBASE_OUTPUT_LEN];
        (void)build_coinbase_output(txout, sizeof(txout), 5000000000ULL, script, script_len);
    }

    uint8_t scripts_out[MAX_USER_ADDRESSES][MAX_SCRIPTPUBKEY_LEN];
    size_t script_lens[MAX_USER_ADDRESSES];
    (void)parse_user_scriptpubkeys(text.c_str(), scripts_out, script_lens, MAX_USER_ADDRESSES);

    // 2. Fuzz binary scriptPubKey -> address decoding directly.
    char raw_addr_out[MAX_ADDRESS_STRING_LEN];
    scriptpubkey_to_address(data, size, raw_addr_out, sizeof(raw_addr_out), "bc", false);
    scriptpubkey_to_address(data, size, raw_addr_out, sizeof(raw_addr_out), "bcrt", true);

    // 3. Fuzz Endpoint URI parser.
    try {
        auto ep = stratum_local::Endpoint::parse(text);
        (void)ep.to_string();
    } catch (const kj::Exception&) {
    } catch (const std::exception&) {
    }

    return 0;
}
