#include "stratum-local/json_codec.h"
#include "stratum-local/common.h"

#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace stratum_local {

std::string to_hex_string(kj::ArrayPtr<const kj::byte> bytes) {
    return to_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(bytes.begin()), bytes.size()));
}

std::vector<uint8_t> from_hex_string(kj::ArrayPtr<const char> hex) {
    return from_hex(std::string_view(hex.begin(), hex.size()));
}

void HexDataHandler::encode(const capnp::JsonCodec& /*codec*/, capnp::Data::Reader input,
                            capnp::JsonValue::Builder output) const {
    output.setString(to_hex_string(input));
}

capnp::Orphan<capnp::Data> HexDataHandler::decode(const capnp::JsonCodec& /*codec*/,
                                                 capnp::JsonValue::Reader input,
                                                 capnp::Orphanage orphanage) const {
    if (!input.isString()) {
        return capnp::Orphan<capnp::Data>();
    }
    auto hex_str = input.getString();
    auto bytes = from_hex_string(hex_str.asArray());
    auto orphan = orphanage.newOrphan<capnp::Data>(static_cast<uint32_t>(bytes.size()));
    if (!bytes.empty()) {
        memcpy(orphan.get().begin(), bytes.data(), bytes.size());
    }
    return orphan;
}

JsonTranscoder::JsonTranscoder() {
    m_codec.setPrettyPrint(false);
    m_codec.setRejectUnknownFields(false);
    m_codec.addTypeHandler<capnp::Data>(m_hex_handler);
}

JsonTranscoder::~JsonTranscoder() = default;

kj::String JsonTranscoder::encodeMessage(const stratum::capnp::StratumMessage::Reader& msg) const {
    return m_codec.encode(msg);
}

void JsonTranscoder::decodeMessage(kj::ArrayPtr<const char> jsonText,
                                   stratum::capnp::StratumMessage::Builder& builder) const {
    m_codec.decode(jsonText, builder);
}

} // namespace stratum_local
