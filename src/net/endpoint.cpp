#include "stratum-local/endpoint.h"
#include "stratum-local/inproc_bus.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/logging.h"

#include <kj/debug.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <stdexcept>

#ifdef STRATUM_LOCAL_ENABLE_TLS
#include <kj/compat/tls.h>
#include <fstream>
#include <sstream>
#include <map>
#include <memory>
#include <mutex>

namespace {
kj::TlsContext& get_default_tls_context() {
    static kj::TlsContext context;
    return context;
}

struct CustomTlsContextEntry {
    std::unique_ptr<kj::TlsCertificate> cert;
    std::unique_ptr<kj::TlsContext> context;
};

kj::TlsContext& get_custom_tls_context(const std::string& ca) {
    static std::mutex s_mutex;
    static std::map<std::string, CustomTlsContextEntry> s_custom_contexts;

    std::lock_guard<std::mutex> lock(s_mutex);
    auto it = s_custom_contexts.find(ca);
    if (it != s_custom_contexts.end()) {
        return *(it->second.context);
    }

    std::string pem_content;
    if (ca.find("-----BEGIN CERTIFICATE-----") != std::string::npos) {
        pem_content = ca;
    } else {
        std::ifstream f(ca);
        if (!f.is_open()) {
            SL_LOG_ERROR("[NET] Could not open pinned TLS CA file: " << ca);
            KJ_FAIL_REQUIRE("Could not open pinned TLS CA file", ca);
        }
        std::stringstream ss;
        ss << f.rdbuf();
        pem_content = ss.str();
        if (pem_content.empty()) {
            SL_LOG_ERROR("[NET] Pinned TLS CA file is empty: " << ca);
            KJ_FAIL_REQUIRE("Pinned TLS CA file is empty", ca);
        }
    }

    CustomTlsContextEntry entry;
    entry.cert = std::make_unique<kj::TlsCertificate>(kj::StringPtr(pem_content.c_str()));
    kj::TlsContext::Options opts;
    opts.useSystemTrustStore = false;
    opts.trustedCertificates = kj::arrayPtr(entry.cert.get(), 1);
    entry.context = std::make_unique<kj::TlsContext>(kj::mv(opts));
    auto [inserted_it, _] = s_custom_contexts.emplace(ca, std::move(entry));
    return *(inserted_it->second.context);
}
} // namespace
#endif

namespace stratum_local {

Endpoint Endpoint::parse(
    const std::string& uri,
    uint16_t default_port,
    const std::string& default_host) {

    Endpoint ep;
    if (uri.empty()) {
        ep.type = EndpointType::TCP;
        ep.host_or_path = default_host;
        ep.port = default_port;
        return ep;
    }

    // 0. Process-local KJ TwoWayPipe endpoints (used by sld topologies)
    if (uri.rfind("inproc://", 0) == 0) {
        ep.type = EndpointType::IN_PROCESS;
        ep.host_or_path = uri.substr(9);
        ep.port = 0;
        return ep;
    }

    // 1. Unix domain sockets (BIP Appendix A.3 & standard POSIX / abstract paths)
    if (uri.rfind("stratum-local+unix://", 0) == 0) {
        ep.type = EndpointType::UNIX_SOCKET;
        ep.host_or_path = uri.substr(21);
        ep.port = 0;
        return ep;
    }

    if (uri.rfind("unix://", 0) == 0) {
        ep.type = EndpointType::UNIX_SOCKET;
        ep.host_or_path = uri.substr(7);
        ep.port = 0;
        return ep;
    }

    if (uri.rfind("unix:", 0) == 0) {
        ep.type = EndpointType::UNIX_SOCKET;
        ep.host_or_path = uri.substr(5);
        ep.port = 0;
        return ep;
    }

    if (uri.front() == '/' || uri.front() == '.' || uri.front() == '@') {
        ep.type = EndpointType::UNIX_SOCKET;
        ep.host_or_path = uri;
        ep.port = 0;
        return ep;
    }

    // 2. Network URI schemes (BIP Appendix A.0)
    std::string s = uri;
    uint16_t effective_default_port = default_port;

    auto extract_query = [&ep](std::string& str) {
        auto qpos = str.find('?');
        if (qpos != std::string::npos) {
            std::string query = str.substr(qpos + 1);
            str = str.substr(0, qpos);
            auto ca_pos = query.find("ca=");
            if (ca_pos != std::string::npos) {
                auto ca_val = query.substr(ca_pos + 3);
                auto amp_pos = ca_val.find('&');
                if (amp_pos != std::string::npos) {
                    ca_val = ca_val.substr(0, amp_pos);
                }
                ep.ca_file = ca_val;
            }
        }
    };

    if (s.rfind("stratum-local+tls://", 0) == 0) {
        effective_default_port = 4332;
        ep.is_tls = true;
        s = s.substr(20);
    } else if (s.rfind("stratum-local+wss://", 0) == 0) {
        effective_default_port = 443;
        ep.is_tls = true;
        s = s.substr(20);
    } else if (s.rfind("stratum-local+ws://", 0) == 0) {
        effective_default_port = 80;
        ep.is_tls = false;
        s = s.substr(19);
    } else if (s.rfind("stratum-local+mcast://", 0) == 0) {
        effective_default_port = 3332;
        ep.is_tls = false;
        s = s.substr(22);
    } else if (s.rfind("stratum-local+tcp://", 0) == 0) {
        effective_default_port = 3332;
        ep.is_tls = false;
        s = s.substr(20);
    } else if (s.rfind("stratum-local://", 0) == 0) {
        effective_default_port = 3332;
        ep.is_tls = false;
        s = s.substr(16);
    } else if (s.rfind("tls://", 0) == 0) {
        effective_default_port = 4332;
        ep.is_tls = true;
        s = s.substr(6);
    } else if (s.rfind("ssl://", 0) == 0) {
        effective_default_port = 4332;
        ep.is_tls = true;
        s = s.substr(6);
    } else if (s.rfind("wss://", 0) == 0) {
        effective_default_port = 443;
        ep.is_tls = true;
        s = s.substr(6);
    } else if (s.rfind("ws://", 0) == 0) {
        effective_default_port = 80;
        ep.is_tls = false;
        s = s.substr(5);
    } else if (s.rfind("tcp://", 0) == 0) {
        ep.is_tls = false;
        s = s.substr(6);
    } else if (s.rfind("stratum+tcp://", 0) == 0) {
        // Legacy SV1 pool schemes used by sl-sv1-upstream and sl-sv1-listener.
        ep.is_tls = false;
        s = s.substr(14);
    } else if (s.rfind("stratum+tls://", 0) == 0) {
        ep.is_tls = true;
        s = s.substr(14);
    } else if (s.rfind("stratum+ssl://", 0) == 0) {
        ep.is_tls = true;
        s = s.substr(14);
    }

    ep.type = EndpointType::TCP;

    // 3. Extract optional query parameters (?ca=...) first before path splitting
    extract_query(s);

    // 4. Extract optional path (e.g. in WebSocket URLs /path)
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        ep.path = s.substr(slash);
        s = s.substr(0, slash);
    }

    // 4. Extract optional user identifier [user@]
    auto at = s.find('@');
    if (at != std::string::npos) {
        ep.user = s.substr(0, at);
        s = s.substr(at + 1);
    }

    // 5. Host and port extraction (handling IPv6 [::1]:port and standard host:port)
    if (!s.empty() && s.front() == '[') {
        auto close_bracket = s.find(']');
        if (close_bracket != std::string::npos) {
            ep.host_or_path = s.substr(1, close_bracket - 1);
            if (close_bracket + 1 < s.size() && s[close_bracket + 1] == ':') {
                try {
                    ep.port = static_cast<uint16_t>(std::stoul(s.substr(close_bracket + 2)));
                } catch (...) {
                    ep.port = effective_default_port;
                }
            } else {
                ep.port = effective_default_port;
            }
            return ep;
        }
    }

    auto colon = s.rfind(':');
    if (colon != std::string::npos) {
        std::string host_part = s.substr(0, colon);
        std::string port_part = s.substr(colon + 1);

        ep.host_or_path = host_part.empty() ? default_host : host_part;
        try {
            ep.port = static_cast<uint16_t>(std::stoul(port_part));
        } catch (...) {
            ep.port = effective_default_port;
        }
    } else {
        // No colon: check if string is pure number (just a port)
        if (!s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); })) {
            ep.host_or_path = default_host;
            try {
                ep.port = static_cast<uint16_t>(std::stoul(s));
            } catch (...) {
                ep.port = effective_default_port;
            }
        } else {
            ep.host_or_path = s.empty() ? default_host : s;
            ep.port = effective_default_port;
        }
    }

    return ep;
}

std::string Endpoint::to_string() const {
    if (type == EndpointType::IN_PROCESS) {
        return "inproc://" + host_or_path;
    }
    if (type == EndpointType::UNIX_SOCKET) {
        return "unix://" + host_or_path;
    }
    std::string res = is_tls ? "stratum-local+tls://" : "tcp://";
    if (!user.empty()) {
        res += user + "@";
    }
    res += host_or_path + ":" + std::to_string(port);
    if (!path.empty()) {
        res += path;
    }
    return res;
}

kj::Promise<kj::Own<kj::NetworkAddress>> Endpoint::resolve(kj::AsyncIoContext& context) const {
    if (type == EndpointType::UNIX_SOCKET) {
        std::string addr_str = (!host_or_path.empty() && host_or_path.front() == '@')
            ? ("unix-abstract:" + host_or_path.substr(1))
            : ("unix:" + host_or_path);
        return context.provider->getNetwork().parseAddress(addr_str.c_str());
    } else {
        return context.provider->getNetwork().parseAddress(host_or_path.c_str(), port);
    }
}

kj::Promise<kj::Own<kj::AsyncIoStream>> Endpoint::connect(kj::AsyncIoContext& context) const {
    if (type == EndpointType::IN_PROCESS) {
        return InProcessBus::instance().connect(host_or_path);
    }
    if (is_tls) {
#ifdef STRATUM_LOCAL_ENABLE_TLS
        std::string host = host_or_path;
        if (!ca_file.empty()) {
            return resolve(context).then([host, ca = ca_file](kj::Own<kj::NetworkAddress> addr) {
                auto& ctx = get_custom_tls_context(ca);
                auto tls_addr = ctx.wrapAddress(kj::mv(addr), host);
                return tls_addr->connect();
            });
        }

        return resolve(context).then([host](kj::Own<kj::NetworkAddress> addr) {
            auto tls_addr = get_default_tls_context().wrapAddress(kj::mv(addr), host);
            return tls_addr->connect();
        });
#else
        return kj::Promise<kj::Own<kj::AsyncIoStream>>(
            KJ_EXCEPTION(UNIMPLEMENTED,
                "Native TLS client support is disabled in this build. "
                "Rebuild with -DENABLE_TLS=ON or connect via plaintext."));
#endif
    }

    return resolve(context).then([](kj::Own<kj::NetworkAddress> addr) {
        return addr->connect();
    });
}

namespace {

constexpr int kUnixProbeTimeoutMs = 1000;

int create_unix_stream_socket() {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    return ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#else
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0) {
        ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
    return fd;
#endif
}

void unlink_if_same_socket(const std::string& path, dev_t dev, ino_t ino) noexcept {
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) &&
        st.st_dev == dev && st.st_ino == ino) {
        ::unlink(path.c_str());
    }
}

void probe_and_remove_stale_unix_socket(
    const std::string& sock_path,
    const struct sockaddr_un& addr,
    socklen_t addr_len) {
    struct stat existing{};
    if (::lstat(sock_path.c_str(), &existing) != 0) {
        if (errno == ENOENT) {
            return;
        }
        throw std::runtime_error(
            "lstat(" + sock_path + ") failed: " + std::strerror(errno));
    }
    if (!S_ISSOCK(existing.st_mode)) {
        throw std::runtime_error(
            "Unix socket path exists and is not a socket: " + sock_path);
    }

    kj::AutoCloseFd probe_fd(create_unix_stream_socket());
    if (probe_fd.get() < 0) {
        throw std::runtime_error(
            "socket(AF_UNIX) probe failed for " + sock_path + ": " + std::strerror(errno));
    }

    const int rc = ::connect(
        probe_fd.get(), reinterpret_cast<const struct sockaddr*>(&addr), addr_len);
    if (rc == 0) {
        throw std::runtime_error("Unix socket is already in use: " + sock_path);
    }

    int err = errno;
    if (err == EINPROGRESS || err == EAGAIN) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kUnixProbeTimeoutMs);
        while (true) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                throw std::runtime_error(
                    "Unix socket probe timed out; leaving existing socket intact: " + sock_path);
            }
            const int remaining_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            struct pollfd pfd{};
            pfd.fd = probe_fd.get();
            pfd.events = POLLOUT;
            const int poll_rc = ::poll(&pfd, 1, remaining_ms > 0 ? remaining_ms : 1);
            if (poll_rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw std::runtime_error(
                    "poll() during Unix socket probe failed for " + sock_path + ": " +
                    std::strerror(errno));
            }
            if (poll_rc == 0) {
                throw std::runtime_error(
                    "Unix socket probe timed out; leaving existing socket intact: " + sock_path);
            }
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            if (::getsockopt(probe_fd.get(), SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
                throw std::runtime_error(
                    "getsockopt(SO_ERROR) during Unix socket probe failed for " + sock_path +
                    ": " + std::strerror(errno));
            }
            if (so_err == 0) {
                throw std::runtime_error("Unix socket is already in use: " + sock_path);
            }
            err = so_err;
            break;
        }
    }

    if (err == ECONNREFUSED) {
        unlink_if_same_socket(sock_path, existing.st_dev, existing.st_ino);
        return;
    }
    if (err == ENOENT) {
        return;
    }
    throw std::runtime_error(
        "Unix socket probe failed for " + sock_path + ": " + std::strerror(err));
}

// RAII guard attached to a filesystem Unix socket ConnectionReceiver via
// kj::Own::attach so shutdown unlinks the path only if it still refers to the
// same (dev, ino) bound here.
struct UnixSocketUnlinkGuard {
    std::string path;
    dev_t dev{0};
    ino_t ino{0};
    bool active{true};

    UnixSocketUnlinkGuard(std::string p, dev_t d, ino_t i) noexcept
        : path(std::move(p)), dev(d), ino(i), active(true) {}
    UnixSocketUnlinkGuard(UnixSocketUnlinkGuard&& o) noexcept
        : path(std::move(o.path)), dev(o.dev), ino(o.ino), active(o.active) {
        o.active = false;
    }
    UnixSocketUnlinkGuard(const UnixSocketUnlinkGuard&) = delete;
    UnixSocketUnlinkGuard& operator=(const UnixSocketUnlinkGuard&) = delete;
    UnixSocketUnlinkGuard& operator=(UnixSocketUnlinkGuard&&) = delete;

    ~UnixSocketUnlinkGuard() noexcept {
        if (active) {
            unlink_if_same_socket(path, dev, ino);
        }
    }
};

kj::Own<kj::ConnectionReceiver> create_unix_listener(
    kj::LowLevelAsyncIoProvider& low_level,
    const std::string& sock_path) {
    struct sockaddr_un addr{};
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        throw std::runtime_error("Unix socket path too long: " + sock_path);
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size() + 1);

    const socklen_t addr_len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + sock_path.size() + 1);

    probe_and_remove_stale_unix_socket(sock_path, addr, addr_len);

    kj::AutoCloseFd fd(create_unix_stream_socket());
    if (fd.get() < 0) {
        throw std::runtime_error(
            "socket(AF_UNIX) failed for " + sock_path + ": " + std::strerror(errno));
    }

    if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), addr_len) != 0) {
        throw std::runtime_error(
            "bind(" + sock_path + ") failed: " + std::strerror(errno));
    }

    // Apply owner/group permissions (BIP Appendix A.2) before listen() so no peer
    // can connect or be queued while the socket still has default umask permissions,
    // and verify the path is still a socket rather than a replacement symlink.
    struct stat st{};
    const int lstat_rc = ::lstat(sock_path.c_str(), &st);
    if (lstat_rc != 0 || !S_ISSOCK(st.st_mode)) {
        const int err = (lstat_rc != 0) ? errno : EEXIST;
        throw std::runtime_error(
            "Unix socket path changed before chmod(" + sock_path + "): " + std::strerror(err));
    }
    if (::chmod(sock_path.c_str(), 0660) != 0) {
        const int err = errno;
        unlink_if_same_socket(sock_path, st.st_dev, st.st_ino);
        throw std::runtime_error(
            "chmod(" + sock_path + ", 0660) failed: " + std::strerror(err));
    }

    if (::listen(fd.get(), SOMAXCONN) != 0) {
        const int err = errno;
        unlink_if_same_socket(sock_path, st.st_dev, st.st_ino);
        throw std::runtime_error(
            "listen(" + sock_path + ") failed: " + std::strerror(err));
    }

    auto inner = low_level.wrapListenSocketFd(kj::mv(fd));
    return inner.attach(UnixSocketUnlinkGuard{sock_path, st.st_dev, st.st_ino});
}

} // namespace

kj::Promise<kj::Own<kj::ConnectionReceiver>> Endpoint::listen(
    kj::AsyncIoContext& context,
    bool reuse_port) const {
    if (type == EndpointType::IN_PROCESS) {
        return InProcessBus::instance().listen(host_or_path);
    }
    if (type == EndpointType::TCP && reuse_port) {
        return create_reuseport_listener(*context.lowLevelProvider, host_or_path, port);
    }
    const bool filesystem_socket =
        type == EndpointType::UNIX_SOCKET && !host_or_path.empty() && host_or_path.front() != '@';
    if (filesystem_socket) {
        std::filesystem::path sock_path(host_or_path);
        if (sock_path.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(sock_path.parent_path(), ec);
        }
        try {
            return create_unix_listener(*context.lowLevelProvider, host_or_path);
        } catch (const std::exception& e) {
            return KJ_EXCEPTION(FAILED, e.what());
        }
    }
    return resolve(context).then([](kj::Own<kj::NetworkAddress> addr) {
        return addr->listen();
    });
}

} // namespace stratum_local
