#include "stratum-local/endpoint.h"
#include <kj/async-io.h>
#include <iostream>
#include <cassert>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

using namespace stratum_local;

void test_endpoint_parsing() {
    std::cout << "[RUN] test_endpoint_parsing..." << std::endl;

    // 1. TCP default parsing
    {
        auto ep = Endpoint::parse("127.0.0.1:4331");
        assert(ep.type == EndpointType::TCP);
        assert(ep.host_or_path == "127.0.0.1");
        assert(ep.port == 4331);
        assert(ep.to_string() == "tcp://127.0.0.1:4331");
    }

    // 2. TCP with scheme
    {
        auto ep = Endpoint::parse("tcp://0.0.0.0:3333");
        assert(ep.type == EndpointType::TCP);
        assert(ep.host_or_path == "0.0.0.0");
        assert(ep.port == 3333);
        assert(ep.to_string() == "tcp://0.0.0.0:3333");
    }

    // 3. Port only
    {
        auto ep = Endpoint::parse("5555", 4331, "192.168.1.1");
        assert(ep.type == EndpointType::TCP);
        assert(ep.host_or_path == "192.168.1.1");
        assert(ep.port == 5555);
    }

    // 4. Unix domain socket with unix:// scheme
    {
        auto ep = Endpoint::parse("unix:///tmp/test_mining.sock");
        assert(ep.type == EndpointType::UNIX_SOCKET);
        assert(ep.host_or_path == "/tmp/test_mining.sock");
        assert(ep.port == 0);
        assert(ep.to_string() == "unix:///tmp/test_mining.sock");
    }

    // 5. Unix domain socket starting with slash
    {
        auto ep = Endpoint::parse("/run/bitcoin/mining.sock");
        assert(ep.type == EndpointType::UNIX_SOCKET);
        assert(ep.host_or_path == "/run/bitcoin/mining.sock");
        assert(ep.to_string() == "unix:///run/bitcoin/mining.sock");
    }

    // 6. Unix domain socket starting with dot
    {
        auto ep = Endpoint::parse("./local.sock");
        assert(ep.type == EndpointType::UNIX_SOCKET);
        assert(ep.host_or_path == "./local.sock");
        assert(ep.to_string() == "unix://./local.sock");
    }

    // 7. BIP Appendix A.0 Canonical Schemes
    {
        // stratum-local:// default port 3332
        auto ep = Endpoint::parse("stratum-local://127.0.0.1");
        assert(ep.type == EndpointType::TCP);
        assert(ep.host_or_path == "127.0.0.1");
        assert(ep.port == 3332);

        // stratum-local+tcp:// with custom port
        auto ep_tcp = Endpoint::parse("stratum-local+tcp://192.168.1.100:3334");
        assert(ep_tcp.type == EndpointType::TCP);
        assert(ep_tcp.host_or_path == "192.168.1.100");
        assert(ep_tcp.port == 3334);

        // stratum-local+tls:// default port 4332
        auto ep_tls = Endpoint::parse("stratum-local+tls://pool.example.com");
        assert(ep_tls.type == EndpointType::TCP);
        assert(ep_tls.host_or_path == "pool.example.com");
        assert(ep_tls.port == 4332);
        assert(ep_tls.is_tls);
        assert(ep_tls.to_string() == "stratum-local+tls://pool.example.com:4332");

        // stratum-local+tls:// with custom port
        auto ep_tls_custom = Endpoint::parse("stratum-local+tls://pool.example.com:8443");
        assert(ep_tls_custom.type == EndpointType::TCP);
        assert(ep_tls_custom.host_or_path == "pool.example.com");
        assert(ep_tls_custom.port == 8443);
        assert(ep_tls_custom.is_tls);

        // stratum-local+mcast:// default port 3332
        auto ep_mcast = Endpoint::parse("stratum-local+mcast://239.255.33.32");
        assert(ep_mcast.type == EndpointType::TCP);
        assert(ep_mcast.host_or_path == "239.255.33.32");
        assert(ep_mcast.port == 3332);
        assert(!ep_mcast.is_tls);

        // Legacy SV1 pool schemes
        auto ep_sv1 = Endpoint::parse("stratum+tcp://pool.example.com:3333");
        assert(ep_sv1.host_or_path == "pool.example.com");
        assert(ep_sv1.port == 3333);
        assert(!ep_sv1.is_tls);

        auto ep_sv1_tls = Endpoint::parse("stratum+tls://pool.example.com:3333");
        assert(ep_sv1_tls.host_or_path == "pool.example.com");
        assert(ep_sv1_tls.port == 3333);
        assert(ep_sv1_tls.is_tls);

        // stratum-local+ws:// default port 80 and path
        auto ep_ws = Endpoint::parse("stratum-local+ws://127.0.0.1:8080/ws");
        assert(ep_ws.type == EndpointType::TCP);
        assert(ep_ws.host_or_path == "127.0.0.1");
        assert(ep_ws.port == 8080);
        assert(ep_ws.path == "/ws");
        assert(!ep_ws.is_tls);

        // stratum-local+wss:// default port 443 and path
        auto ep_wss = Endpoint::parse("stratum-local+wss://farm.internal/ws/capnp");
        assert(ep_wss.type == EndpointType::TCP);
        assert(ep_wss.host_or_path == "farm.internal");
        assert(ep_wss.port == 443);
        assert(ep_wss.path == "/ws/capnp");
        assert(ep_wss.is_tls);

        // tls:// and ssl:// aliases
        auto ep_tls_alias = Endpoint::parse("tls://node.pool.org:4332");
        assert(ep_tls_alias.is_tls);
        assert(ep_tls_alias.port == 4332);

        auto ep_ssl_alias = Endpoint::parse("ssl://node.pool.org:4332");
        assert(ep_ssl_alias.is_tls);

        // URI with custom CA parameter (?ca=...)
        auto ep_ca = Endpoint::parse("stratum-local+tls://pool.example.com:4332?ca=/etc/ssl/pool-ca.crt");
        assert(ep_ca.is_tls);
        assert(ep_ca.host_or_path == "pool.example.com");
        assert(ep_ca.port == 4332);
        assert(ep_ca.ca_file == "/etc/ssl/pool-ca.crt");

        // stratum-local+unix:// filesystem socket path
        auto ep_unix = Endpoint::parse("stratum-local+unix:///run/stratum.sock");
        assert(ep_unix.type == EndpointType::UNIX_SOCKET);
        assert(ep_unix.host_or_path == "/run/stratum.sock");
        assert(ep_unix.port == 0);
        assert(!ep_unix.is_tls);

        // stratum-local+unix:// abstract namespace socket
        auto ep_abs = Endpoint::parse("stratum-local+unix://@sl-server");
        assert(ep_abs.type == EndpointType::UNIX_SOCKET);
        assert(ep_abs.host_or_path == "@sl-server");
        assert(ep_abs.port == 0);
        assert(!ep_abs.is_tls);

        // stratum-local:// with user identifier
        auto ep_user = Endpoint::parse("stratum-local://miner01@10.0.0.5:3332");
        assert(ep_user.type == EndpointType::TCP);
        assert(ep_user.user == "miner01");
        assert(ep_user.host_or_path == "10.0.0.5");
        assert(ep_user.port == 3332);
        assert(!ep_user.is_tls);
        assert(ep_user.to_string() == "tcp://miner01@10.0.0.5:3332");
    }

    std::cout << "  [PASS] Endpoint parsing tests passed!" << std::endl;
}

void test_endpoint_tcp_roundtrip() {
    std::cout << "[RUN] test_endpoint_tcp_roundtrip..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    auto server_ep = Endpoint::parse("127.0.0.1:29660");
    auto receiver = server_ep.listen(io_context).wait(waitScope);

    auto client_ep = Endpoint::parse("tcp://127.0.0.1:29660");
    auto client_stream = client_ep.connect(io_context).wait(waitScope);

    auto server_stream = receiver->accept().wait(waitScope);

    // Client writes to server
    const char msg[] = "ping_tcp";
    client_stream->write(msg, sizeof(msg)).wait(waitScope);

    char buf[16]{};
    server_stream->read(buf, 1, sizeof(msg)).wait(waitScope);
    assert(std::strcmp(buf, msg) == 0);

    std::cout << "  [PASS] Endpoint TCP roundtrip passed!" << std::endl;
}

void test_endpoint_unix_socket_roundtrip() {
    std::cout << "[RUN] test_endpoint_unix_socket_roundtrip..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    const std::string sock_dir = "/tmp/test_endpoint_roundtrip_dir";
    const std::string sock_path = sock_dir + "/sub/test.sock";
    std::filesystem::remove_all(sock_dir);
    std::filesystem::create_directories(sock_dir + "/sub");

    auto server_ep = Endpoint::parse("unix://" + sock_path);

    // Existing regular file must be refused and left intact.
    {
        std::ofstream regular(sock_path);
        regular << "keep";
    }
    bool refused_regular = false;
    try {
        (void)server_ep.listen(io_context).wait(waitScope);
    } catch (...) {
        refused_regular = true;
    }
    assert(refused_regular);
    assert(std::filesystem::is_regular_file(sock_path));
    std::filesystem::remove(sock_path);

    // Stale (closed, ECONNREFUSED) Unix socket must be replaced cleanly.
    {
        auto stale_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        assert(stale_fd >= 0);
        struct sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, sock_path.data(), sock_path.size() + 1);
        assert(::bind(stale_fd, reinterpret_cast<struct sockaddr*>(&sa),
                      static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + sock_path.size() + 1)) == 0);
        ::close(stale_fd);
    }

    auto receiver = server_ep.listen(io_context).wait(waitScope);

    // Parent directories are created and the socket is restricted to owner/group (0660, BIP Appendix A.2).
    assert(std::filesystem::is_directory(sock_dir + "/sub"));
    struct stat st {};
    assert(stat(sock_path.c_str(), &st) == 0);
    assert((st.st_mode & 0777) == 0660);

    auto client_ep = Endpoint::parse(sock_path);
    auto client_stream = client_ep.connect(io_context).wait(waitScope);

    auto server_stream = receiver->accept().wait(waitScope);

    // Client writes to server over UNIX socket
    const char msg[] = "ping_unix_socket";
    client_stream->write(msg, sizeof(msg)).wait(waitScope);

    char buf[32]{};
    server_stream->read(buf, 1, sizeof(msg)).wait(waitScope);
    assert(std::strcmp(buf, msg) == 0);

    // Active Unix socket must be refused and left intact (tested after roundtrip
    // because the liveness probe connects to the listener's accept queue).
    bool refused_active = false;
    try {
        (void)server_ep.listen(io_context).wait(waitScope);
    } catch (...) {
        refused_active = true;
    }
    assert(refused_active);
    assert(std::filesystem::exists(sock_path));

    // Destroying the receiver unlinks the socket it owns.
    receiver = nullptr;
    assert(!std::filesystem::exists(sock_path));

    // Destroying an older receiver does not unlink a replacement socket at the same path.
    {
        auto first = server_ep.listen(io_context).wait(waitScope);
        assert(::unlink(sock_path.c_str()) == 0);
        auto second = server_ep.listen(io_context).wait(waitScope);
        struct stat second_st{};
        assert(::lstat(sock_path.c_str(), &second_st) == 0);
        first = nullptr;
        struct stat after_first_st{};
        assert(::lstat(sock_path.c_str(), &after_first_st) == 0);
        assert(after_first_st.st_dev == second_st.st_dev && after_first_st.st_ino == second_st.st_ino);
        second = nullptr;
        assert(!std::filesystem::exists(sock_path));
    }

    std::filesystem::remove_all(sock_dir);
    std::cout << "  [PASS] Endpoint UNIX domain socket roundtrip passed!" << std::endl;

#ifdef __linux__
    // Abstract namespace socket (@name) must resolve via unix-abstract: without creating a file on disk.
    {
        const std::string abs_name = "@test-sl-abstract-" + std::to_string(::getpid());
        auto abs_ep = Endpoint::parse("stratum-local+unix://" + abs_name);
        assert(abs_ep.type == EndpointType::UNIX_SOCKET);
        assert(abs_ep.host_or_path == abs_name);

        auto abs_receiver = abs_ep.listen(io_context).wait(waitScope);
        assert(!std::filesystem::exists(abs_name));

        auto abs_client = abs_ep.connect(io_context).wait(waitScope);
        auto abs_server = abs_receiver->accept().wait(waitScope);

        const char ping[] = "ping_abstract";
        abs_client->write(ping, sizeof(ping)).wait(waitScope);
        char rx[32]{};
        abs_server->read(rx, 1, sizeof(ping)).wait(waitScope);
        assert(std::strcmp(rx, ping) == 0);
        assert(!std::filesystem::exists(abs_name));
        std::cout << "  [PASS] Endpoint Linux abstract UNIX socket roundtrip passed!" << std::endl;
    }
#endif
}

#ifdef STRATUM_LOCAL_ENABLE_TLS
#include <kj/compat/tls.h>

static const char TEST_TLS_KEY[] =
"-----BEGIN PRIVATE KEY-----\n"
"MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCygXJ874SqFeqa\n"
"X3/cDO121eIoPDOnIzfqKnVddbbNU5gg5zgXqrEy6ll55oZd35Lg3+GCgKwBSMHn\n"
"ku6eKzJIXfwzQaUWjYmvI6UKOzHL9prlQfInCrvGDoL27RfssTOSiTb3b1bN/nac\n"
"/5SGfCs455PPCh9OWQ0X0XjBdeY/zg1qgAVq862r4fqwVow4dabnz9UklZv5nHo0\n"
"Ngg0ht4yLLB2b9JgQDR8nJO6S954wEw+Mb8W61JUDyiMlsbqe44nqsA+T0xaLBYD\n"
"WJHiWEx6oRFYLdR4PTbDQZ/TlJVgstiX0b9GbsHIS2rhQz/vQIZ12Jw4jOGbZuiY\n"
"JKJCirrbAgMBAAECggEAOJCzlmqSCBHU22Fa04DXOPqS5XwaRCLxY4db1KdqK4uL\n"
"YBXVHQ7OgxtnCi1mM9YWpaLcQ64Bk5CaPYc+jSmUEAGUWyu4pDpqwHCTqnfSklcN\n"
"g4uPsBaDJUJQ9u1v0OXgOVW48NS71aAGtz54MtujGK+tk4SaIgovD3amBOwW7+2U\n"
"DG22sc8zBuBGSn+MVhUkxU/R33WS8lnLi8UkwbbEXvA5rqRg22lwRnRE3bIv52xe\n"
"IIsquwpdtcnzmPSpZbABOE1ZO3ragQdG9KOZ7aRXPF9A67EwtSKGt2nG4pmDZrMK\n"
"9RKrXhknowomgiK/EaJ4RiB9mON7L52ERgAYtNGdcQKBgQDrmPAuSHxYNS/XsjP8\n"
"WpT+B0lHpchzzlQHAu1HP7a13cfFAlu3dLEjxtwNEHyXxvoc03PunPNQYTzkx/pc\n"
"dx036lwm9lKNiC9TAZZ7ZEsaFqhlUAVh8//lr0fTfzW5XDD5rkHSVHS84JfrOI1h\n"
"/ng+RCm+1SOX8ZiS7X9UVaenawKBgQDB9tEdwWYb48LRtJaV1mbKgv5koMZvCA/a\n"
"Hyxupqdd2cuaDdT12XP8n+CYyMyJ0DZUPRjoO+0QeVMs3AkBeecqzTrCEr1tni+f\n"
"ebeaW2KE9C2pdl2iGcsb/JElEqT8yteu0s+uadf5so5eigTysDNyj4TL2s8mjhFe\n"
"tuArUYbGUQKBgCLsmfYScrRUthHgbcpj1yBNDjTbw3o/RL+BVJEyRbBx/vIaZmQs\n"
"nTGzgd1B62ZIbb0mL1JY28y3jWJQrrFUSvWF/UEdVKF8ZZ+FZbxG4scsQqw6D4I0\n"
"vGNc92XHvrwKiYwJo+I8+M0i8gJBcNvs8AAy9IlAaTVV8Asfv7dNtzufAoGAA6Mq\n"
"RsGStaEuzRny3Pp5UQDl3mM5dWmUSoXdInITn2nvLINn4/hg+XLSFmtlkowKCMhg\n"
"iDJffriXu7agoJt1n1Lb8DnDvaOCxx3UOJvQHCgsFwp2NQ0AxxSUcDqKR4dSRiAD\n"
"7wRjHXagvtsdvqNZQ6O3XM9MpS9y2fDaAVX1DhECgYBC2myfBZKs4NxGB+1+u7VP\n"
"0/QCn2NBqDOJtEY7pXHfnPBoRA8vrbzgUmLiorQJqTGw5YjwzSpPmHuNfVaOgT6j\n"
"E+gKcLTziMR1Sp8XHQjEYqi8KM92QzVdI6FOdMnYeIBELfcIEUwAAjngVxVUgKZA\n"
"ZfFvfqhNOP3viGLQLtt11w==\n"
"-----END PRIVATE KEY-----\n";

static const char TEST_TLS_CERT[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIDJTCCAg2gAwIBAgIUKXBtY0oNb1+oAK6t7uUMn6dLKMQwDQYJKoZIhvcNAQEL\n"
"BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTAyMTA4NDMyMFoXDTM2MTAx\n"
"ODA4NDMyMFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF\n"
"AAOCAQ8AMIIBCgKCAQEAsoFyfO+EqhXqml9/3AztdtXiKDwzpyM36ip1XXW2zVOY\n"
"IOc4F6qxMupZeeaGXd+S4N/hgoCsAUjB55LunisySF38M0GlFo2JryOlCjsxy/aa\n"
"5UHyJwq7xg6C9u0X7LEzkok2929Wzf52nP+UhnwrOOeTzwofTlkNF9F4wXXmP84N\n"
"aoAFavOtq+H6sFaMOHWm58/VJJWb+Zx6NDYINIbeMiywdm/SYEA0fJyTukveeMBM\n"
"PjG/FutSVA8ojJbG6nuOJ6rAPk9MWiwWA1iR4lhMeqERWC3UeD02w0Gf05SVYLLY\n"
"l9G/Rm7ByEtq4UM/70CGddicOIzhm2bomCSiQoq62wIDAQABo28wbTAdBgNVHQ4E\n"
"FgQUxRTIYma8ErQhPUOWBFNQaWwQlMAwHwYDVR0jBBgwFoAUxRTIYma8ErQhPUOW\n"
"BFNQaWwQlMAwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARhwR/AAABgglsb2Nh\n"
"bGhvc3QwDQYJKoZIhvcNAQELBQADggEBAA4tqMlAXu2NJTw+MU8eyCNk9WEkB2WV\n"
"+Dn4rRpuU4reX9zzLcxoS0O4sql4cY3I5/5tlGLYSHBLutyik8M8iQoCeQCHQCyQ\n"
"R2RZgmWmF+/3Z3yuBx81knLzI0Z4cCZMJNgoCQ1Xm2xYpYiFuOyWcSCqbJkaGH5j\n"
"OO0TWBTOim4jaiLlZOF+Djzrn1anPkp+mZ7/6aVHRDO0beNuW8mLktyguMu7EM+3\n"
"EU7odsrIBoBbgj98fz0d4C6kTqV7wca0rl9rQakgrE0aGPTSdSvzVkjRX1Szjnqk\n"
"+N69Di84KQHgPWCmSBzZB6KVCXoFfRi8rL/gBUFa+4ZnRy3pMXIT6e0=\n"
"-----END CERTIFICATE-----\n";

void test_endpoint_tls_roundtrip() {
    std::cout << "[RUN] test_endpoint_tls_roundtrip..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    // 1. Setup mock TLS server
    kj::TlsPrivateKey priv_key(TEST_TLS_KEY);
    kj::TlsCertificate cert(TEST_TLS_CERT);
    kj::TlsKeypair keypair{kj::mv(priv_key), kj::mv(cert)};

    kj::TlsContext::Options server_opts;
    server_opts.defaultKeypair = keypair;
    kj::TlsContext server_ctx(kj::mv(server_opts));

    auto server_addr = io_context.provider->getNetwork().parseAddress("127.0.0.1", 29665).wait(waitScope);
    auto raw_receiver = server_addr->listen();

    // 2. Client endpoint configured with custom trusted CA
    auto client_ep = Endpoint::parse("stratum-local+tls://127.0.0.1:29665");
    assert(client_ep.is_tls);
    client_ep.ca_file = TEST_TLS_CERT;

    auto client_promise = client_ep.connect(io_context);

    // Accept and upgrade server connection to TLS
    auto raw_server_stream = raw_receiver->accept().wait(waitScope);
    auto server_stream = server_ctx.wrapServer(kj::mv(raw_server_stream)).wait(waitScope);
    auto client_stream = client_promise.wait(waitScope);

    // 3. Bidirectional data transfer over TLS
    const char ping[] = "ping_tls_endpoint";
    client_stream->write(ping, sizeof(ping)).wait(waitScope);

    char buf[32]{};
    server_stream->read(buf, 1, sizeof(ping)).wait(waitScope);
    assert(std::strcmp(buf, ping) == 0);

    const char pong[] = "pong_tls_endpoint";
    server_stream->write(pong, sizeof(pong)).wait(waitScope);

    char resp[32]{};
    client_stream->read(resp, 1, sizeof(pong)).wait(waitScope);
    assert(std::strcmp(resp, pong) == 0);

    std::cout << "  [PASS] Endpoint TLS roundtrip passed!" << std::endl;
}

void test_endpoint_tls_missing_pinned_ca_fails_closed() {
    std::cout << "[RUN] test_endpoint_tls_missing_pinned_ca_fails_closed..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    auto ep = Endpoint::parse("stratum-local+tls://127.0.0.1:29666?ca=/nonexistent/stratum-local-pinned-ca.crt");
    assert(ep.is_tls);
    assert(ep.ca_file == "/nonexistent/stratum-local-pinned-ca.crt");

    bool threw = false;
    try {
        (void)ep.connect(io_context).wait(waitScope);
    } catch (const kj::Exception&) {
        threw = true;
    }
    assert(threw);
    std::cout << "  [PASS] Missing pinned CA file failed closed without falling back to system CAs!" << std::endl;
}
#endif

void test_endpoint_inproc_roundtrip() {
    std::cout << "[RUN] test_endpoint_inproc_roundtrip..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    auto ep = Endpoint::parse("inproc://server.node1");
    assert(ep.type == EndpointType::IN_PROCESS);
    assert(ep.host_or_path == "server.node1");
    assert(ep.port == 0);
    assert(ep.to_string() == "inproc://server.node1");

    // Connecting before listen() fails cleanly with DISCONNECTED
    bool threw_before = false;
    try {
        (void)ep.connect(io_context).wait(waitScope);
    } catch (const kj::Exception&) {
        threw_before = true;
    }
    assert(threw_before);

    // Bind in-process listener and exchange bidirectional frames over kj::TwoWayPipe
    {
        auto receiver = ep.listen(io_context).wait(waitScope);
        auto accept_promise = receiver->accept();
        auto client_stream = ep.connect(io_context).wait(waitScope);
        auto server_stream = accept_promise.wait(waitScope);

        // kj::newTwoWayPipe() is unbuffered: pair write() with concurrent read().
        const char ping[] = "hello_inproc";
        auto write_ping = client_stream->write(ping, sizeof(ping));
        char buf[32]{};
        server_stream->read(buf, 1, sizeof(ping)).wait(waitScope);
        write_ping.wait(waitScope);
        assert(std::strcmp(buf, ping) == 0);

        const char pong[] = "ack_inproc";
        auto write_pong = server_stream->write(pong, sizeof(pong));
        char resp[32]{};
        client_stream->read(resp, 1, sizeof(pong)).wait(waitScope);
        write_pong.wait(waitScope);
        assert(std::strcmp(resp, pong) == 0);
    }

    // After receiver drops, connecting fails cleanly again
    bool threw_after = false;
    try {
        (void)ep.connect(io_context).wait(waitScope);
    } catch (const kj::Exception&) {
        threw_after = true;
    }
    assert(threw_after);

    std::cout << "  [PASS] Endpoint inproc:// KJ TwoWayPipe roundtrip passed!" << std::endl;
}

void test_endpoint_reuseport() {
    std::cout << "[RUN] test_endpoint_reuseport..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;

    // Bind an ephemeral port with SO_REUSEPORT, then bind a second listener on the exact same port.
    auto ep0 = Endpoint::parse("tcp://127.0.0.1:0");
    auto rx1 = ep0.listen(io_context, /*reuse_port=*/true).wait(waitScope);
    uint16_t bound_port = static_cast<uint16_t>(rx1->getPort());
    assert(bound_port > 0);

    auto ep_same = Endpoint::parse("tcp://127.0.0.1:" + std::to_string(bound_port));
    auto rx2 = ep_same.listen(io_context, /*reuse_port=*/true).wait(waitScope);
    assert(rx2->getPort() == bound_port);

    std::cout << "  [PASS] Endpoint TCP SO_REUSEPORT shared bind verified!" << std::endl;
}

int main() {
    test_endpoint_parsing();
    test_endpoint_tcp_roundtrip();
    test_endpoint_unix_socket_roundtrip();
    test_endpoint_inproc_roundtrip();
    test_endpoint_reuseport();
#ifdef STRATUM_LOCAL_ENABLE_TLS
    test_endpoint_tls_roundtrip();
    test_endpoint_tls_missing_pinned_ca_fails_closed();
#endif
    std::cout << "\n>>> ALL ENDPOINT TESTS PASSED! <<<\n" << std::endl;
    return 0;
}
