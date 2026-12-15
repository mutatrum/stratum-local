#include "test_helpers.h"
#include "stratum-local/sld/sld_daemon.h"
#include "stratum-local/sld/topology.h"
#include "stratum-local/tcp_server.h"
#include "stratum-local/framing.h"
#include "stratum-local/job.h"
#include "stratum-local/common.h"
#include "stratum-local/compat/script_builder.h"
#include "proto/stratum.capnp.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/async-io.h>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace stratum_local;

namespace {

std::string write_temp_conf(const std::string& name, const std::string& content) {
    std::string path = "/tmp/" + name;
    std::ofstream f(path);
    assert(f.is_open());
    f << content;
    f.close();
    return path;
}

MiningJobData make_root_job(uint32_t job_id) {
    MiningJobData job;
    job.job_id = job_id;
    job.height = 840500;
    job.version = 0x20000000;
    job.version_rolling_mask = 0x1fffffe0;
    job.prev_hash.fill(0x33);
    job.nbits = 0x207fffff; // easy regtest target
    job.ntime = static_cast<uint32_t>(std::time(nullptr));
    job.total_sats = 312500000ULL;
    job.unallocated_sats = 312500000ULL;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xfffffffe;
    job.coinbase_lock_time = 840499;
    job.tx_count = 1;
    job.graffiti_budget = 32;
    job.script_sig_len = 0;
    job.coinbase_weight_budget = 4000;
    job.root_context.emplace().max_coinbase_weight = 8000 - kCoinbaseEnvelopeWeightWu;

    job.script_sig_head = encode_bip34_height(840500);
    job.script_sig_head.insert(job.script_sig_head.end(), {0x53, 0x4c, 0xff});

    std::vector<uint8_t> segwit_script = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    segwit_script.resize(38, 0xbb);
    uint8_t seg_buf[64];
    size_t seg_len = build_coinbase_output(seg_buf, sizeof(seg_buf), 0, segwit_script.data(), segwit_script.size());
    job.template_vouts.assign(seg_buf, seg_buf + seg_len);
    job.template_vout_count = 1;
    return job;
}

void test_topology_parsing_and_wiring() {
    std::cout << "[RUN] test_topology_parsing_and_wiring..." << std::endl;

    // Declare sections in reverse dependency order to verify topological sort.
    const std::string conf = R"(
[global]
magic = 0xDAB5BFFA
loglevel = debug

[observer.web]
upstream = router.main
listen = tcp://127.0.0.1:18080

[sv1-listener.asics]
upstream = main
listen = tcp://127.0.0.1:13333

[pool.friends]
upstream = tag.banner
listen = tcp://127.0.0.1:13335
fallback-address = bc1qur3tyhrzyf707hlhfg90s90ng4c953sslunyrg

[tag.banner]
upstream = router.main
text = sld-banner

[router.main]
upstream = server.node1
upstream = backup
listen = tcp://127.0.0.1:13332

[sv1-upstream.backup]
upstream = 127.0.0.1:19999
user = worker1

[server.node1]
socket = /tmp/nonexistent-mining.sock
)";

    std::string path = write_temp_conf("test_sld_topo.conf", conf);
    TopologyConfig cfg;
    std::string err;
    bool ok = load_topology_file(path, cfg, err);
    if (!ok) {
        std::cerr << "Unexpected topology parse error: " << err << std::endl;
    }
    assert(ok);
    assert(cfg.log_level == LogLevel::DEBUG);
    assert(cfg.nodes.size() == 7);

    std::unordered_map<std::string, size_t> pos;
    for (size_t i = 0; i < cfg.nodes.size(); ++i) {
        pos[cfg.nodes[i].id] = i;
    }

    // Verify topological order: every upstream precedes every downstream
    assert(pos["server.node1"] < pos["router.main"]);
    assert(pos["sv1-upstream.backup"] < pos["router.main"]);
    assert(pos["router.main"] < pos["tag.banner"]);
    assert(pos["router.main"] < pos["sv1-listener.asics"]);
    assert(pos["router.main"] < pos["observer.web"]);
    assert(pos["tag.banner"] < pos["pool.friends"]);

    // Verify auto-synthesized inproc:// listeners
    const auto& server_node = cfg.nodes[pos["server.node1"]];
    assert(server_node.server.magic == 0xDAB5BFFA);
    assert(server_node.server.listen_endpoints.size() == 1);
    assert(server_node.server.listen_endpoints[0].type == EndpointType::IN_PROCESS);
    assert(server_node.server.listen_endpoints[0].host_or_path == "server.node1");

    const auto& router_node = cfg.nodes[pos["router.main"]];
    assert(router_node.router.upstreams.size() == 2);
    assert(router_node.router.upstreams[0].endpoint.to_string() == "inproc://server.node1");
    assert(router_node.router.upstreams[1].endpoint.to_string() == "inproc://sv1-upstream.backup");
    // Explicit TCP listen + appended inproc://router.main
    assert(router_node.router.listen_endpoints.size() == 2);
    assert(router_node.router.listen_endpoints[0].to_string() == "tcp://127.0.0.1:13332");
    assert(router_node.router.listen_endpoints[1].to_string() == "inproc://router.main");

    const auto& tag_node = cfg.nodes[pos["tag.banner"]];
    assert(tag_node.tag.upstream_endpoint.to_string() == "inproc://router.main");
    assert(tag_node.tag.listen_endpoint.to_string() == "inproc://tag.banner");

    const auto& pool_node = cfg.nodes[pos["pool.friends"]];
    assert(pool_node.pool.upstream_endpoint.to_string() == "inproc://tag.banner");
    assert(pool_node.pool.listen_endpoint.to_string() == "tcp://127.0.0.1:13335");

    // Verify external-listener counting ignores inproc://-only nodes
    // (external: observer.web, sv1-listener.asics, pool.friends, router.main = 4;
    //  internal: tag.banner, sv1-upstream.backup, server.node1 = 3).
    assert(SldDaemon::countExternalListeners(cfg) == 4);
    assert(SldDaemon::externalListenerCap(cfg) ==
           std::max<size_t>(1, default_connection_cap() / 4));

    std::remove(path.c_str());
    std::cout << "  [PASS] Topology parsing, symbolic wiring, and topological sort verified." << std::endl;
}

void test_topology_error_cases() {
    std::cout << "[RUN] test_topology_error_cases..." << std::endl;

    // 1. Cycle detection
    {
        std::string path = write_temp_conf("test_sld_cycle.conf", R"(
[router.a]
upstream = router.b
listen = tcp://127.0.0.1:14001

[router.b]
upstream = router.a
listen = tcp://127.0.0.1:14002
)");
        TopologyConfig cfg;
        std::string err;
        assert(!load_topology_file(path, cfg, err));
        assert(err.find("cyclic") != std::string::npos);
        std::remove(path.c_str());
    }

    // 2. Ambiguous short name
    {
        std::string path = write_temp_conf("test_sld_ambig.conf", R"(
[server.dup]
socket = /tmp/a.sock

[tag.dup]
upstream = tcp://127.0.0.1:3332
listen = tcp://127.0.0.1:14003

[router.main]
upstream = dup
listen = tcp://127.0.0.1:14004
)");
        TopologyConfig cfg;
        std::string err;
        assert(!load_topology_file(path, cfg, err));
        assert(err.find("ambiguous") != std::string::npos);
        std::remove(path.c_str());
    }

    // 3. Invalid upstream target kind (observer cannot be a Stratum Local upstream)
    {
        std::string path = write_temp_conf("test_sld_bad_target.conf", R"(
[observer.web]
upstream = tcp://127.0.0.1:3332
listen = tcp://127.0.0.1:14005

[router.main]
upstream = observer.web
listen = tcp://127.0.0.1:14006
)");
        TopologyConfig cfg;
        std::string err;
        assert(!load_topology_file(path, cfg, err));
        assert(err.find("cannot be used as a Stratum Local upstream") != std::string::npos);
        std::remove(path.c_str());
    }

    std::cout << "  [PASS] Topology error cases (cycles, ambiguity, invalid upstream kind) verified." << std::endl;
}

void test_sld_inproc_chain_e2e() {
    std::cout << "[RUN] test_sld_inproc_chain_e2e..." << std::endl;

    auto io_context = kj::setupAsyncIo();
    auto& waitScope = io_context.waitScope;
    auto& network = io_context.provider->getNetwork();
    auto& timer = io_context.provider->getTimer();

    // 1. Start mock root upstream StratumTcpServer on ephemeral TCP port
    auto root_addr = network.parseAddress("127.0.0.1", 0).wait(waitScope);
    auto root_rx = root_addr->listen();
    uint16_t root_port = static_cast<uint16_t>(root_rx->getPort());

    StratumTcpServer root_server(root_port);
    root_server.setServerIdentity("mock-root");
    root_server.setNetworkMagic(0xDAB5BFFA);
    root_server.setInitialTargetForZeroNominal(true);
    root_server.setNetworkTarget(target_from_difficulty(1000.0));
    VardiffConfig root_vcfg;
    root_vcfg.min_difficulty = 1e-30;
    root_vcfg.initial_difficulty = 1e-30;
    root_server.setVardiffEngine(std::make_shared<VardiffEngine>(root_vcfg));

    auto root_job = make_root_job(7001);
    auto root_job_buf = makeJobBuffer(serialize_mining_job(root_job));
    root_server.setCurrentJob(root_job_buf);

    size_t root_shares_received = 0;
    root_server.setAsyncShareCallback([&](const stratum::capnp::SubmitShare::Reader&,
                                          std::shared_ptr<ClientSession>)
                                          -> kj::Promise<StratumTcpServer::ShareResult> {
        root_shares_received++;
        return StratumTcpServer::ShareResult{
            stratum::capnp::ShareStatus::ACCEPTED, "", false, std::nullopt, 1.0};
    });

    LoggingTaskErrorHandler root_err;
    kj::TaskSet root_tasks(root_err);
    root_tasks.add(runServerAcceptLoop(*root_rx, root_server, &root_tasks));

    // Pick free TCP ports for pool and observer external listeners
    uint16_t pool_port = 0;
    uint16_t obs_port = 0;
    {
        auto p1 = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
        pool_port = static_cast<uint16_t>(p1->getPort());
        auto p2 = network.parseAddress("127.0.0.1", 0).wait(waitScope)->listen();
        obs_port = static_cast<uint16_t>(p2->getPort());
    }

    // 2. Build a 4-component sld topology:
    //    mock-root (TCP) -> tag.opret (inproc) -> router.core (inproc) -> pool.micro (TCP)
    //                                                                  \-> observer.mon (HTTP/WS)
    std::string conf =
        "[global]\n"
        "magic = 0xDAB5BFFA\n"
        "\n"
        "[tag.opret]\n"
        "upstream = tcp://127.0.0.1:" + std::to_string(root_port) + "\n"
        "text = sld-inproc-ok\n"
        "\n"
        "[router.core]\n"
        "upstream = tag.opret\n"
        "\n"
        "[pool.micro]\n"
        "upstream = router.core\n"
        "listen = tcp://127.0.0.1:" + std::to_string(pool_port) + "\n"
        "fallback-address = bc1qur3tyhrzyf707hlhfg90s90ng4c953sslunyrg\n"
        "min-diff = 1e-30\n"
        "initial-diff = 1e-30\n"
        "\n"
        "[observer.mon]\n"
        "upstream = router.core\n"
        "listen = tcp://127.0.0.1:" + std::to_string(obs_port) + "\n";

    std::string conf_path = write_temp_conf("test_sld_e2e.conf", conf);
    TopologyConfig topo;
    std::string err;
    assert(load_topology_file(conf_path, topo, err));
    assert(topo.nodes.size() == 4);

    SldDaemon daemon(io_context, std::move(topo));
    assert(daemon.prepare(err));
    daemon.start().wait(waitScope);

    // Give the in-process chain a brief moment to complete upstream registrations and propagate the job
    timer.afterDelay(150 * kj::MILLISECONDS).wait(waitScope);

    // 3. Connect an external TCP miner to pool.micro and verify end-to-end job + share flow
    auto miner_stream = network.parseAddress("127.0.0.1", pool_port).wait(waitScope)->connect().wait(waitScope);

    {
        capnp::MallocMessageBuilder reg_msg;
        auto req = reg_msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("bc1qur3tyhrzyf707hlhfg90s90ng4c953sslunyrg");
        req.setNominalHashRate(0);
        req.setUserAgent("sld-test-miner/1.0");
        writeFrame(*miner_stream, reg_msg).wait(waitScope);
    }

    // Read RegisterResponse, optional SetTarget, and MiningJob
    std::vector<uint8_t> session_en;
    MiningJobData received_job;
    bool got_job = false;
    for (int i = 0; i < 6 && !got_job; ++i) {
        auto words = readFrame(*miner_stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isRegisterResponse()) {
            auto rr = msg.getRegisterResponse();
            assert(rr.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
            auto en = rr.getSessionExtranonce();
            session_en.assign(en.begin(), en.end());
        } else if (msg.isMiningJob()) {
            std::string job_err;
            assert(MessageValidator::validateMiningJob(msg.getMiningJob(), received_job, job_err));
            got_job = true;
        }
    }
    assert(!session_en.empty());
    assert(got_job);
    assert(received_job.height == 840500);

    // Verify the OP_RETURN "sld-inproc-ok" injected by tag.opret survived through router.core + pool.micro!
    const std::string needle = "sld-inproc-ok";
    auto it = std::search(
        received_job.template_vouts.begin(), received_job.template_vouts.end(),
        needle.begin(), needle.end());
    assert(it != received_job.template_vouts.end());

    // Mine a real PoW-valid nonce meeting regtest nbits (0x207fffff -> ~2 hashes)
    {
        std::vector<uint8_t> miner_en = session_en;
        miner_en.push_back(0x01);
        miner_en.push_back(0x02);

        std::vector<uint8_t> miner_vouts;
        uint16_t miner_vout_count = 0;
        if (received_job.unallocated_sats > 0) {
            miner_vout_count = 1;
            miner_vouts.resize(31, 0);
            for (size_t b = 0; b < 8; ++b) {
                miner_vouts[b] = static_cast<uint8_t>((received_job.unallocated_sats >> (8 * b)) & 0xFF);
            }
            miner_vouts[8] = 22;
            miner_vouts[9] = 0x00;
            miner_vouts[10] = 0x14;
            for (size_t b = 0; b < 20; ++b) {
                miner_vouts[11 + b] = 0x42;
            }
        }

        auto leg_cb = assemble_legacy_coinbase(
            received_job.coinbase_version,
            received_job.script_sig_head,
            received_job.script_sig_tail,
            miner_en,
            received_job.template_graffiti,
            {},
            miner_vouts,
            miner_vout_count,
            received_job.template_vouts,
            received_job.template_vout_count,
            received_job.coinbase_sequence,
            received_job.coinbase_lock_time);
        auto cb_txid = sha256d(leg_cb);
        auto merkle_root = fold_merkle_root(cb_txid, received_job.merkle_path);
        auto nbits_target = target_from_nbits(received_job.nbits);

        uint32_t winning_nonce = 0;
        bool found_nonce = false;
        for (uint32_t n = 0; n < 10000; ++n) {
            auto hdr = assemble_block_header(
                received_job.version, received_job.prev_hash, merkle_root,
                received_job.ntime, received_job.nbits, n);
            auto h = sha256d(hdr);
            if (check_target(h, nbits_target)) {
                winning_nonce = n;
                found_nonce = true;
                break;
            }
        }
        assert(found_nonce);

        capnp::MallocMessageBuilder sh_msg;
        auto sh = sh_msg.initRoot<stratum::capnp::StratumMessage>().initSubmitShare();
        sh.setShareId(9);
        sh.setJobId(received_job.job_id);
        sh.setMinerExtranonce(capnp::Data::Reader(miner_en.data(), miner_en.size()));
        sh.setMinerVoutCount(miner_vout_count);
        if (!miner_vouts.empty()) {
            sh.setMinerVouts(capnp::Data::Reader(miner_vouts.data(), miner_vouts.size()));
        }
        sh.setNonce(winning_nonce);
        sh.setNtime(received_job.ntime);
        sh.setVersion(received_job.version);
        sh.setCoinbaseWeightNeed(2000);
        writeFrame(*miner_stream, sh_msg).wait(waitScope);
    }

    bool got_ack = false;
    for (int i = 0; i < 4 && !got_ack; ++i) {
        auto words = readFrame(*miner_stream).wait(waitScope);
        capnp::FlatArrayMessageReader reader(words);
        auto msg = reader.getRoot<stratum::capnp::StratumMessage>();
        if (msg.isShareResponse()) {
            auto sr = msg.getShareResponse();
            assert(sr.getShareId() == 9);
            assert(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            got_ack = true;
        }
    }
    assert(got_ack);

    // Give upstream forwarding a moment to land at mock-root
    timer.afterDelay(100 * kj::MILLISECONDS).wait(waitScope);
    assert(root_shares_received >= 1);

    // Clean shutdown
    miner_stream = nullptr;
    daemon.stop();
    root_tasks.clear();
    root_rx = nullptr;
    waitScope.poll();
    std::remove(conf_path.c_str());

    std::cout << "  [PASS] sld 4-component inproc:// E2E chain (tag -> router -> pool + observer) verified!" << std::endl;
}

} // anonymous namespace

int main() {
    init_crypto();
    test_topology_parsing_and_wiring();
    test_topology_error_cases();
    test_sld_inproc_chain_e2e();
    std::cout << "\n>>> ALL SLD TESTS PASSED! <<<\n" << std::endl;
    return 0;
}
