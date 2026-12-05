#include "stratum-local/framing.h"
#include "stratum-local/tcp_server.h"
#include "crypto/common.h"

#include <cstring>

namespace stratum_local {

kj::Promise<void> readExact(kj::AsyncInputStream& stream, void* buffer, size_t remaining) {
    uint8_t* ptr = static_cast<uint8_t*>(buffer);
    return stream.read(ptr, 1, remaining).then([&stream, ptr, remaining](size_t amount) mutable -> kj::Promise<void> {
        if (amount == 0) {
            return KJ_EXCEPTION(DISCONNECTED, "Stream disconnected unexpectedly");
        }
        if (amount >= remaining) {
            return kj::READY_NOW;
        }
        return readExact(stream, ptr + amount, remaining - amount);
    });
}

JobBuffer serializeCapnpMessage(::capnp::MessageBuilder& msg) {
    auto words = ::capnp::messageToFlatArray(msg);
    auto bytes = words.asBytes();
    std::vector<uint8_t> buf(bytes.size());
    if (bytes.size() > 0) {
        std::memcpy(buf.data(), bytes.begin(), bytes.size());
    }
    return makeJobBuffer(std::move(buf));
}

kj::Promise<void> writeFrame(kj::AsyncOutputStream& stream, const void* data, size_t size) {
    auto buffer = kj::heapArray<uint8_t>(size);
    if (size > 0) {
        std::memcpy(buffer.begin(), data, size);
    }

    auto slice = buffer.asPtr();
    return stream.write(slice.begin(), slice.size()).attach(kj::mv(buffer));
}

kj::Promise<void> writeFrame(kj::AsyncOutputStream& stream, ::capnp::MessageBuilder& msg) {
    auto words = ::capnp::messageToFlatArray(msg);
    auto bytes = words.asBytes();
    return stream.write(bytes.begin(), bytes.size()).attach(kj::mv(words));
}

kj::Promise<void> writeFrame(kj::AsyncOutputStream& stream, kj::ArrayPtr<const ::capnp::word> words) {
    auto bytes = words.asBytes();
    return writeFrame(stream, bytes.begin(), bytes.size());
}

kj::Promise<kj::Array<::capnp::word>> readFrameBody(
    kj::AsyncInputStream& stream,
    const uint8_t hdr[8],
    size_t max_size) {
    const uint32_t num_segs_minus_1 = ReadLE32(hdr);
    if (num_segs_minus_1 != 0) {
        return KJ_EXCEPTION(FAILED, "Multi-segment Cap'n Proto frames are prohibited");
    }
    const uint32_t seg0_words = ReadLE32(hdr + 4);
    if (seg0_words == 0) {
        return KJ_EXCEPTION(FAILED, "Invalid frame length (seg0_words=0)");
    }
    const uint64_t total_words = 1ULL + static_cast<uint64_t>(seg0_words);
    const uint64_t total_bytes = total_words * sizeof(::capnp::word);
    if (total_bytes > max_size) {
        return KJ_EXCEPTION(FAILED, "Invalid frame length");
    }
    auto words = kj::heapArray<::capnp::word>(static_cast<size_t>(total_words));
    auto* bytes_ptr = reinterpret_cast<uint8_t*>(words.begin());
    std::memcpy(bytes_ptr, hdr, 8);
    const size_t body_bytes = static_cast<size_t>(seg0_words) * sizeof(::capnp::word);
    return readExact(stream, bytes_ptr + 8, body_bytes).then([words = kj::mv(words)]() mutable -> kj::Promise<kj::Array<::capnp::word>> {
        return kj::mv(words);
    });
}

kj::Promise<kj::Array<::capnp::word>> readFrame(kj::AsyncInputStream& stream, size_t max_size) {
    auto hdr_buf = kj::heapArray<uint8_t>(8);
    auto hdr_ptr = hdr_buf.begin();
    return readExact(stream, hdr_ptr, 8).then([&stream, hdr_buf = kj::mv(hdr_buf), max_size]() mutable -> kj::Promise<kj::Array<::capnp::word>> {
        return readFrameBody(stream, hdr_buf.begin(), max_size);
    });
}

kj::Promise<UpstreamSessionInfo> performUpstreamRegistration(
    kj::AsyncIoStream& stream,
    const std::string& upstream_name,
    const UpstreamRegistrationConfig& config) {

    // 1. Build RegisterRequest
    ::capnp::MallocMessageBuilder reg_msg;
    auto root = reg_msg.initRoot<stratum::capnp::StratumMessage>();
    auto req = root.initRegisterRequest();
    req.setUserIdentity(config.user_identity);
    req.setNominalHashRate(config.nominal_hashrate);
    req.setUserAgent(config.user_agent);

    return writeFrame(stream, reg_msg)
        .then([&stream]() {
            return readFrame(stream);
        })
        .then([upstream_name, config](kj::Array<::capnp::word> words) -> kj::Promise<UpstreamSessionInfo> {
            ::capnp::FlatArrayMessageReader reader(words);
            auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
            if (!msg.isRegisterResponse()) {
                return KJ_EXCEPTION(FAILED, "Expected RegisterResponse from upstream");
            }
            auto resp = msg.getRegisterResponse();
            ValidatedRegisterResponse vrr;
            std::string val_err;
            if (!MessageValidator::validateRegisterResponse(resp, vrr, val_err)) {
                SL_LOG_ERROR("[UPSTREAM] " << upstream_name << " invalid RegisterResponse: " << val_err);
                return KJ_EXCEPTION(FAILED, val_err.c_str());
            }

            if (vrr.status != stratum::capnp::RegisterStatus::ACCEPTED) {
                SL_LOG_WARN("[UPSTREAM] " << upstream_name << " registration rejected: " << vrr.reject_reason);
                return KJ_EXCEPTION(FAILED, "Upstream registration rejected");
            }

            if (config.expected_magic != 0 && vrr.network_magic != config.expected_magic) {
                SL_LOG_ERROR("[UPSTREAM] " << upstream_name << " networkMagic mismatch: expected 0x"
                             << std::hex << config.expected_magic << " but upstream returned 0x"
                             << vrr.network_magic << std::dec << ". Rejecting upstream connection.");
                return KJ_EXCEPTION(FAILED, "Upstream networkMagic mismatch");
            }

            UpstreamSessionInfo info;
            info.server_identity = std::move(vrr.server_identity);
            info.server_agent = std::move(vrr.server_agent);
            info.session_extranonce = std::move(vrr.session_extranonce);
            info.network_magic = vrr.network_magic;

            SL_LOG_INFO("[UPSTREAM] Registered: peer=" << upstream_name
                        << " identity=" << sanitize_log_field(info.server_identity.empty() ? "-" : info.server_identity)
                        << " agent=" << sanitize_log_field(info.server_agent.empty() ? "-" : info.server_agent)
                        << " magic=0x" << std::hex << info.network_magic << std::dec
                        << " extranonce=" << to_hex(info.session_extranonce));

            return info;
        });
}

kj::Promise<void> runServerAcceptLoop(kj::ConnectionReceiver& receiver, StratumServer& server, kj::TaskSet* tasks) {
    // accept() can throw synchronously (EMFILE); evalNow routes that to the error handler too.
    return kj::evalNow([&receiver]() { return receiver.accept(); }).then(
        [&receiver, &server, tasks](kj::Own<kj::AsyncIoStream> client_stream) mutable {
            auto promise = server.acceptSession(kj::mv(client_stream));
            if (tasks != nullptr) {
                tasks->add(kj::mv(promise));
            } else {
                promise.detach([](kj::Exception&&) {});
            }
            return runServerAcceptLoop(receiver, server, tasks);
        },
        [&receiver, &server, tasks](kj::Exception&& e) mutable -> kj::Promise<void> {
            std::string_view desc(e.getDescription().cStr());
            if (e.getType() == kj::Exception::Type::DISCONNECTED ||
                e.getType() == kj::Exception::Type::UNIMPLEMENTED ||
                desc.find("accept:") == std::string_view::npos) {
                return kj::READY_NOW;
            }
            if (auto* timer = server.getTimer(); timer != nullptr) {
                SL_LOG_WARN("[NET] accept() failed (retrying): "
                            << sanitize_log_field(desc, 256));
                return timer->afterDelay(100 * kj::MILLISECONDS).then([&receiver, &server, tasks]() mutable {
                    return runServerAcceptLoop(receiver, server, tasks);
                });
            }
            SL_LOG_WARN("[NET] accept() failed with no timer configured for backoff; stopping accept loop: "
                        << sanitize_log_field(desc, 256));
            return kj::READY_NOW;
        });
}

} // namespace stratum_local
