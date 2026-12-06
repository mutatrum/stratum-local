#include "stratum-local/json_codec.h"
#include "stratum-local/message_validator.h"

#include <capnp/message.h>
#include <kj/exception.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 64 * 1024) {
        return 0;
    }

    const char* chars = reinterpret_cast<const char*>(data);
    kj::ArrayPtr<const char> input(chars, size);

    // 1. Fuzz hex decoding directly.
    try {
        auto bytes = stratum_local::from_hex_string(input);
        (void)stratum_local::to_hex_string(kj::arrayPtr(bytes.data(), bytes.size()));
    } catch (const kj::Exception&) {
    } catch (const std::exception&) {
    }

    // 2. Fuzz Cap'n Proto <-> JSON transcoder and downstream message validation.
    static const stratum_local::JsonTranscoder transcoder;
    try {
        capnp::MallocMessageBuilder builder;
        auto msg = builder.initRoot<stratum::capnp::StratumMessage>();
        transcoder.decodeMessage(input, msg);

        std::string err;
        auto reader = msg.asReader();
        (void)stratum_local::MessageValidator::validateMessage(reader, err, false);
        (void)stratum_local::MessageValidator::validateMessage(reader, err, true);
        (void)transcoder.encodeMessage(reader);
    } catch (const kj::Exception&) {
        // Expected on invalid JSON or schema mismatches.
    } catch (const std::exception&) {
    }

    return 0;
}
