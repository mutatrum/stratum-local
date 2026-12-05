#include "stratum-local/upstream_connection.h"
#include "stratum-local/framing.h"

#include <cstring>
#include <utility>

namespace stratum_local {

namespace {

std::shared_ptr<const std::vector<uint8_t>> toByteBuffer(std::string_view text) {
    auto buf = std::make_shared<std::vector<uint8_t>>(text.size());
    if (!text.empty()) {
        std::memcpy(buf->data(), text.data(), text.size());
    }
    return buf;
}

} // anonymous namespace

void LoggingTaskErrorHandler::taskFailed(kj::Exception&& e) {
    SL_LOG_DEBUG("[NET] Background task ended: "
                 << sanitize_log_field(e.getDescription().cStr(), 512));
}

UpstreamConnection::UpstreamConnection(
    kj::AsyncIoContext& context,
    Endpoint endpoint,
    Callbacks callbacks,
    kj::Duration retry_delay,
    kj::Duration read_timeout)
    : m_context(context),
      m_endpoint(std::move(endpoint)),
      m_callbacks(std::move(callbacks)),
      m_retry_delay(retry_delay),
      m_read_timeout(read_timeout),
      m_tasks(m_task_error_handler) {}

UpstreamConnection::~UpstreamConnection() {
    stop();
}

void UpstreamConnection::start() {
    if (m_running.exchange(true)) {
        return;
    }
    m_tasks.add(connectOnce());
}

void UpstreamConnection::stop() {
    if (!m_running.exchange(false)) {
        return;
    }
    m_tasks.clear();
    disconnect();
}

void UpstreamConnection::disconnect() {
    bool was_connected = m_connected.exchange(false);
    m_connecting = false;
    ++m_generation;
    m_pending_writes = 0;
    m_outbound_chain = kj::READY_NOW;
    m_stream = nullptr;

    if (m_callbacks.on_disconnect) {
        m_callbacks.on_disconnect(was_connected);
    }
}

std::string UpstreamConnection::resolveDisplayName() const {
    if (m_callbacks.display_name) {
        std::string name = m_callbacks.display_name();
        if (!name.empty()) {
            return name;
        }
    }
    return m_endpoint.to_string();
}

void UpstreamConnection::scheduleReconnect() {
    if (!m_running.load() || m_connecting || m_connected.load() || m_stream.get() != nullptr) {
        return;
    }
    m_tasks.add(
        m_context.provider->getTimer().afterDelay(m_retry_delay).then([this]() -> kj::Promise<void> {
            if (!m_running.load()) {
                return kj::READY_NOW;
            }
            return connectOnce();
        })
    );
}

kj::Promise<void> UpstreamConnection::runWatchdog(uint64_t expected_gen) {
    if (!m_running.load() || !m_connected.load() || m_generation != expected_gen ||
        m_read_timeout <= 0 * kj::SECONDS) {
        return kj::NEVER_DONE;
    }

    auto elapsed_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - m_last_activity).count();
    kj::Duration elapsed = (elapsed_ns > 0) ? (static_cast<int64_t>(elapsed_ns) * kj::NANOSECONDS)
                                            : (static_cast<int64_t>(0) * kj::NANOSECONDS);
    if (elapsed >= m_read_timeout) {
        int64_t timeout_s = m_read_timeout / kj::SECONDS;
        return KJ_EXCEPTION(DISCONNECTED, "Upstream read-silence timeout", timeout_s);
    }

    kj::Duration remaining = m_read_timeout - elapsed;
    return m_context.provider->getTimer().afterDelay(remaining)
        .then([this, expected_gen]() -> kj::Promise<void> {
            return runWatchdog(expected_gen);
        });
}

kj::Promise<void> UpstreamConnection::connectOnce() {
    if (!m_running.load() || m_connected.load() || m_connecting || m_stream.get() != nullptr) {
        return kj::READY_NOW;
    }
    m_connecting = true;

    SL_LOG_INFO("[UPSTREAM] Connecting: peer=" << m_endpoint.to_string());

    return m_endpoint.connect(m_context)
        .then([this](kj::Own<kj::AsyncIoStream> stream) mutable -> kj::Promise<void> {
            if (!m_running.load()) {
                return kj::READY_NOW;
            }
            ++m_generation;
            m_pending_writes = 0;
            m_outbound_chain = kj::READY_NOW;
            m_stream = kj::mv(stream);

            if (m_callbacks.on_connect) {
                return m_callbacks.on_connect(*m_stream);
            }
            return kj::READY_NOW;
        })
        .then([this]() -> kj::Promise<void> {
            if (!m_running.load() || m_stream.get() == nullptr) {
                return kj::READY_NOW;
            }
            m_connecting = false;
            m_connected.store(true);
            m_last_activity = std::chrono::steady_clock::now();

            if (!m_callbacks.read_loop) {
                return kj::READY_NOW;
            }

            uint64_t expected_gen = m_generation;
            auto loop_promise = m_callbacks.read_loop(*m_stream);
            if (m_read_timeout > 0 * kj::SECONDS) {
                loop_promise = loop_promise.exclusiveJoin(runWatchdog(expected_gen));
            }

            return loop_promise.then([this]() {
                if (!m_running.load()) {
                    return;
                }
                SL_LOG_WARN("[UPSTREAM] " << resolveDisplayName() << " disconnected");
                disconnect();
                scheduleReconnect();
            }, [this](kj::Exception&& e) {
                // Teardown cancels the pending read; that is not a failure.
                if (!m_running.load()) {
                    return;
                }
                SL_LOG_WARN("[UPSTREAM] " << resolveDisplayName() << " disconnected: "
                            << sanitize_log_field(e.getDescription().cStr(), 512));
                disconnect();
                scheduleReconnect();
            });
        })
        .catch_([this](kj::Exception&& e) -> kj::Promise<void> {
            disconnect();
            // Teardown cancels the pending connect; that is not a failure.
            if (!m_running.load()) {
                return kj::READY_NOW;
            }
            SL_LOG_WARN("[UPSTREAM] " << m_endpoint.to_string() << " connection failed: "
                        << sanitize_log_field(e.getDescription().cStr(), 512) << ". Retrying in 2s...");
            scheduleReconnect();
            return kj::READY_NOW;
        });
}

bool UpstreamConnection::enqueueBytes(
    std::shared_ptr<const std::vector<uint8_t>> data,
    std::function<void()> on_write_error) {

    if (!isStreamOpen()) {
        if (on_write_error) {
            on_write_error();
        }
        return false;
    }
    if (!data || data->empty()) {
        return true;
    }
    if (m_pending_writes >= kMaxPendingWrites) {
        SL_LOG_WARN("[UPSTREAM] " << resolveDisplayName()
                    << " outbound write queue full (" << m_pending_writes << " frames); dropping write");
        if (on_write_error) {
            on_write_error();
        }
        return false;
    }

    ++m_pending_writes;
    uint64_t expected_gen = m_generation;
    auto step = m_outbound_chain
        .then([this, expected_gen, data = std::move(data)]() mutable -> kj::Promise<void> {
            if (!m_running.load() || m_stream.get() == nullptr || m_generation != expected_gen) {
                return KJ_EXCEPTION(DISCONNECTED, "Upstream stream closed before queued write");
            }
            const uint8_t* ptr = data->data();
            size_t sz = data->size();
            return m_stream->write(ptr, sz).attach(std::move(data));
        })
        .then([this, expected_gen]() {
            if (m_generation == expected_gen && m_pending_writes > 0) {
                --m_pending_writes;
            }
        }, [this, expected_gen, on_err = std::move(on_write_error)](kj::Exception&&) mutable {
            if (m_generation == expected_gen && m_pending_writes > 0) {
                --m_pending_writes;
            }
            if (on_err) {
                on_err();
            }
        });

    m_outbound_chain = step.eagerlyEvaluate(nullptr);
    return true;
}

bool UpstreamConnection::enqueueText(
    std::string_view text,
    std::function<void()> on_write_error) {

    if (!isStreamOpen()) {
        if (on_write_error) {
            on_write_error();
        }
        return false;
    }
    if (text.empty()) {
        return true;
    }
    return enqueueBytes(toByteBuffer(text), std::move(on_write_error));
}

bool UpstreamConnection::enqueueFrame(
    ::capnp::MessageBuilder& msg,
    std::function<void()> on_write_error) {

    if (!isStreamOpen()) {
        if (on_write_error) {
            on_write_error();
        }
        return false;
    }
    return enqueueBytes(serializeCapnpMessage(msg), std::move(on_write_error));
}

kj::Promise<void> UpstreamConnection::writeBytes(std::shared_ptr<const std::vector<uint8_t>> data) {
    if (!isStreamOpen()) {
        return KJ_EXCEPTION(DISCONNECTED, "Upstream stream is not open");
    }
    if (!data || data->empty()) {
        return kj::READY_NOW;
    }

    uint64_t expected_gen = m_generation;
    auto step = m_outbound_chain.then(
        [this, expected_gen, data = std::move(data)]() mutable -> kj::Promise<void> {
            if (!m_running.load() || m_stream.get() == nullptr || m_generation != expected_gen) {
                return KJ_EXCEPTION(DISCONNECTED, "Upstream stream closed before write");
            }
            const uint8_t* ptr = data->data();
            size_t sz = data->size();
            return m_stream->write(ptr, sz).attach(std::move(data));
        });

    auto forked = step.fork();
    m_outbound_chain = forked.addBranch().catch_([](kj::Exception&&) {}).eagerlyEvaluate(nullptr);
    return forked.addBranch();
}

kj::Promise<void> UpstreamConnection::writeText(std::string_view text) {
    if (!isStreamOpen()) {
        return KJ_EXCEPTION(DISCONNECTED, "Upstream stream is not open");
    }
    if (text.empty()) {
        return kj::READY_NOW;
    }
    return writeBytes(toByteBuffer(text));
}

kj::Promise<void> UpstreamConnection::writeFrame(::capnp::MessageBuilder& msg) {
    if (!isStreamOpen()) {
        return KJ_EXCEPTION(DISCONNECTED, "Upstream stream is not open");
    }
    return writeBytes(serializeCapnpMessage(msg));
}

} // namespace stratum_local

