#pragma once

#include "stratum-local/endpoint.h"
#include "stratum-local/logging.h"

#include <kj/async-io.h>
#include <capnp/message.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace stratum_local {

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wnon-virtual-dtor"
class LoggingTaskErrorHandler final : public kj::TaskSet::ErrorHandler {
public:
    void taskFailed(kj::Exception&& e) override;
};
#pragma GCC diagnostic pop

/**
 * Reusable KJ-based upstream client connection manager.
 *
 * Centralizes:
 * - Connection establishment (TCP / UNIX / TLS via Endpoint) and handshake hook
 * - Generation-guarded serialized outbound stream writes (both Cap'n Proto frames and raw text/bytes)
 * - Background read-loop supervision inside a dedicated kj::TaskSet
 * - Idempotent disconnect teardown (cancelling outbound write chain before closing stream,
 *   resetting connection flags, and invoking caller's on_disconnect cleanup)
 * - Automatic reconnect scheduling (default 2s backoff) on connect failure or mid-run disconnect
 */
class UpstreamConnection final {
public:
    struct Callbacks {
        // Human-readable name for [UPSTREAM] disconnect logs (defaults to endpoint string if empty).
        std::function<std::string()> display_name;

        // Executed immediately after Endpoint::connect() yields a live stream, before `isConnected()`
        // flips to true and before `read_loop` begins.
        std::function<kj::Promise<void>(kj::AsyncIoStream&)> on_connect;

        // Continuous message reader executed after `on_connect` resolves. When this promise resolves
        // or rejects, UpstreamConnection logs the disconnect, runs `disconnect()`, and schedules a reconnect.
        std::function<kj::Promise<void>(kj::AsyncIoStream&)> read_loop;

        // Invoked whenever an active or attempted connection is torn down (after the outbound write
        // chain and stream are reset). `was_connected` is true iff `on_connect` had completed.
        std::function<void(bool was_connected)> on_disconnect;
    };

    UpstreamConnection(
        kj::AsyncIoContext& context,
        Endpoint endpoint,
        Callbacks callbacks,
        kj::Duration retry_delay = 2 * kj::SECONDS,
        kj::Duration read_timeout = 90 * kj::SECONDS);

    ~UpstreamConnection();

    UpstreamConnection(const UpstreamConnection&) = delete;
    UpstreamConnection& operator=(const UpstreamConnection&) = delete;

    // Starts managing the upstream connection (initiates initial connect in background TaskSet).
    void start();

    // Permanently stops the upstream connection, cancelling active read/reconnect tasks,
    // cancelling queued writes, closing the stream, and invoking `on_disconnect`.
    void stop();

    // Tears down the current outbound write chain & stream and invokes `on_disconnect(was_connected)`.
    void disconnect();

    // Configure read-silence watchdog timeout (0 disables). Effective on next connect or immediately if lowered.
    void setReadTimeout(kj::Duration timeout) { m_read_timeout = timeout; }
    kj::Duration readTimeout() const { return m_read_timeout; }

    // Records incoming protocol activity from upstream to reset the read-silence watchdog.
    void notifyActivity() { m_last_activity = std::chrono::steady_clock::now(); }

    bool isRunning() const { return m_running.load(); }
    bool isConnected() const { return m_connected.load(); }
    bool isStreamOpen() const { return m_running.load() && m_stream.get() != nullptr; }
    const Endpoint& endpoint() const { return m_endpoint; }

    // Serialized fire-and-forget writes on the active stream.
    // Returns false immediately (and runs `on_write_error` if provided) if no stream is open.
    bool enqueueBytes(
        std::shared_ptr<const std::vector<uint8_t>> data,
        std::function<void()> on_write_error = nullptr);
    bool enqueueText(
        std::string_view text,
        std::function<void()> on_write_error = nullptr);
    bool enqueueFrame(
        ::capnp::MessageBuilder& msg,
        std::function<void()> on_write_error = nullptr);

    // Serialized awaitable writes on the active stream.
    // Rejects with KJ_EXCEPTION(DISCONNECTED, ...) if closed before or during the write.
    kj::Promise<void> writeBytes(std::shared_ptr<const std::vector<uint8_t>> data);
    kj::Promise<void> writeText(std::string_view text);
    kj::Promise<void> writeFrame(::capnp::MessageBuilder& msg);

private:
    std::string resolveDisplayName() const;
    kj::Promise<void> connectOnce();
    kj::Promise<void> runWatchdog(uint64_t expected_gen);
    void scheduleReconnect();

    kj::AsyncIoContext& m_context;
    Endpoint m_endpoint;
    Callbacks m_callbacks;
    kj::Duration m_retry_delay;
    kj::Duration m_read_timeout;
    std::chrono::steady_clock::time_point m_last_activity{};

    std::atomic<bool> m_running{false};
    std::atomic<bool> m_connected{false};
    bool m_connecting{false};
    uint64_t m_generation{0};

    static constexpr size_t kMaxPendingWrites = 256;
    kj::Own<kj::AsyncIoStream> m_stream;
    size_t m_pending_writes{0};
    kj::Promise<void> m_outbound_chain{kj::READY_NOW};

    // TaskSet declared last so active tasks cancel before member destruction
    LoggingTaskErrorHandler m_task_error_handler;
    kj::TaskSet m_tasks;
};

} // namespace stratum_local

