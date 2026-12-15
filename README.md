# Stratum Local Reference Implementation

> **Binary Mining Protocol for Local Networks**

`stratum-local` is the reference implementation and companion daemon suite for the **Stratum Local** mining protocol specified in [BIP: Stratum Local](spec/bip-stratum-local.md).

It bridges Bitcoin Core v31.1 and v32.x multiprocess Cap'n Proto IPC (`interfaces::Mining` via `mining.capnp`) to autonomous local miners (such as the Bitaxe, ESP32 microcontrollers, and ASIC control boards) using a lightweight, zero-allocation binary wire protocol.

> [!NOTE]
> **Draft Protocol (Pre-1.0):** The Stratum Local specification ([`spec/bip-stratum-local.md`](spec/bip-stratum-local.md)) and wire schema ([`proto/stratum.capnp`](proto/stratum.capnp)) are still under active review and may include breaking wire changes before `v1.0.0`. For matched server and firmware builds, pin to a tagged release.

---

## Where to Start

Most home solo setups only need **`sl-server`**; the remaining companions and specifications are opt-in depending on your role:

| Audience | Components Needed | Start Here |
| :--- | :--- | :--- |
| **Home / Solo Miner** | `sl-server` *(+ optional `sl-observer` dashboard, `sl-sv1-listener` for stock SV1 ASICs)* | [Topologies 1–2](docs/topologies.md#topology-1-sovereign-solo-mining-bitaxe--esp32--asic), [`[server]` Config](docs/configuration.md#31-core-server-sl-server) |
| **Firmware / Hardware Developer** *(Bitaxe, ESP32, control boards, web UIs)* | `sl-miner-sim` (test harness), `sl-observer` (WS/REST) | [BIP Spec](spec/bip-stratum-local.md), [Embedded Profile](docs/embedded-profile.md), [Test Vectors](spec/bip-stratum-local/test-vectors.md), [Web Bindings](docs/web-bindings.md) |
| **Micro-Pool / Community Pool Operator** | `sl-server` + `sl-pool` | [Topology 6](docs/topologies.md#topology-6-accountless-on-chain-pplns-micro-pool), [`sl-pool` Design](src/pool/README.md), [`[pool]` Config](docs/configuration.md#33-pplns-micro-pool-sl-pool) |
| **Farm / Warehouse / Hosting Operator** | `sl-server` + `sl-router`, `sl-sv1-listener`, `sl-sv1-upstream` | [Topologies 3–5 & 7–8](docs/topologies.md#part-b--scale-out--advanced-architectures), [`sl-router` Design](src/router/README.md), [Translation Reference](docs/translation-reference.md) |

---

## Built Components & Executables

Building this repository (`cmake --build build`) produces the following components:

| Binary | Source Location | Role | Description |
| :--- | :--- | :--- | :--- |
| **`sl-server`** | [`src/server/`](src/server/README.md) | Core Daemon | Reference Bitcoin Core companion mining daemon. Interfaces node IPC (`createNewBlock` / `submitSolution`), serves Direct Framed TCP on port `3332`, performs consensus pre-validation (`checkBlock`), and broadcasts UDP Multicast templates. |
| **`sl-router`** | [`src/router/`](src/router/README.md) | Traffic Management | Unified multi-upstream router. Selects an active upstream by priority or highest reward, or rotates one shared job stream by weight, with mid-session failover and virtual job IDs. |
| **`sl-pool`** | [`src/pool/`](src/pool/README.md) | Micro-Pool | Accountless on-chain PPLNS pool coordinator. Reserves an `unallocatedSats` finder slot so miners self-declare PoW-committed `scriptPubKey`s via `SubmitShare.minerVouts` from share #1 while keeping `MiningJob` broadcasts byte-identical. |
| **`sl-tag`** | [`src/tag/`](src/tag/README.md) | `OP_RETURN` Injector | Lightweight demonstration intermediary that prepends static or file-watched 0-satoshi `OP_RETURN` outputs to `templateVouts` (`V_miner \|\| V_tag \|\| T_up`) with zero Merkle recalculation. |
| **`sl-observer`** | [`src/observer/`](src/observer/README.md) | Web & Observability | Telemetry, Prometheus, and WebSocket gateway (formerly `ws-proxy`). Serves the embedded web dashboard (`/`, built from `web/index.html`), binary WebSockets (`/ws/capnp`), real-time JSON event streams (`/ws/json`), REST polling (`/job.json`), status telemetry (`/status`), and Prometheus metrics (`/metrics`). |
| **`sl-sv1-listener`** | [`src/sv1/`](src/sv1/README.md) | SV1 Listener | SV1 listener for legacy miners. Translates legacy SV1 miners (ASICs, Bitaxe, ESP32) into high-efficiency Stratum Local binary streams. |
| **`sl-sv1-upstream`** | [`src/sv1/`](src/sv1/README.md) | SV1 Upstream | SV1 upstream client for legacy pools. Connects native Stratum Local miners to external legacy SV1 mining pools. |
| **`sld`** | [`src/sld/`](src/sld/README.md) | Unified Topology Daemon | Optional single-process daemon that hosts any combination of the components above (`[server.*]`, `[router.*]`, `[pool.*]`, `[tag.*]`, `[observer.*]`, `[sv1-listener.*]`, `[sv1-upstream.*]`) from one INI file (`config/sld.conf.example`), wiring internal hops over zero-socket KJ in-memory pipes (`inproc://`). Supports `--check` for offline topology validation. |
| **`sl-miner-sim`** | [`tools/sl-miner-sim.cpp`](tools/sl-miner-sim.cpp) | Test Harness | Headless simulated miner client for benchmarking, automated testing, and network verification. It searches a real nonce range against the delivered target, so point it at an upstream with a low `mindiff` when a share would otherwise need more hashes than a CPU can do. |

### Ecosystem: Miner Firmware, Servers & Labs

**Native Miner Firmware & Daemons:**
* **Bitaxe / ESP32 (`ESP-Miner`):** <https://github.com/mutatrum/ESP-Miner/tree/stratum-local> ([upstream PR #2165](https://github.com/bitaxeorg/ESP-Miner/pull/2165))
* **Bitaxe / Rust (`esp-miner-rs`):** <https://github.com/bitaxeorg/esp-miner-rs>
* **Mujina / Rust (`mujina`):** <https://github.com/256foundation/mujina> (built on `stratum-local`, [PR #163](https://github.com/256foundation/mujina/pull/163))
* **NerdMiner / ESP32 (`NerdMiner_v2`):** <https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local>
* **Canaan Avalon (`canaan_sdk_for_linux`, experimental / untested on hardware):** <https://github.com/mutatrum/canaan_sdk_for_linux/tree/stratum-local>

**Other Implementations & Test Labs:**
* **`stratum-local` (Rust `#![no_std]` crate):** [crates.io](https://crates.io/crates/stratum-local), [docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs) ([GitHub mirror](https://github.com/mutatrum/stratum-local-rs))
* **`libbitcoin` (`bs`):** Native C++ Stratum Local server inside the [Libbitcoin](https://github.com/libbitcoin) full node.
* **`rbitcoin` (`rbitcoin-sl`):** Native Rust Stratum Local server for the [rbitcoin](https://github.com/rbitcoin-org/rbitcoin) full node (built on `stratum-local-rs`, [PR #2342](https://github.com/rbitcoin-org/rbitcoin/pull/2342)).
* **`sl-signet-lab`:** Docker Compose private `OP_TRUE` Signet test lab with `sl-server`, `sl-observer`, a lightweight block explorer, optional HAProxy TLS termination, and the `sl-swarm` / `libslclient` multi-miner CPU simulator: <https://github.com/Dolu89/sl-signet-lab>

---

## Key Features

* **Default Transport: Direct Framed TCP (`stratum-local://`):** Uses standard port `3332` with unpacked single-segment Cap'n Proto serialization starting directly at Word 0 (no extra outer length prefix). Inbound server endpoints are cleanly decoupled from TLS, allowing edge termination on port `4332` (`stratum-local+tls://`) via standard reverse proxies (HAProxy, Caddy, nginx).
* **Native Outbound TLS Client Support (`kj-tls`, opt-in):** Build with `-DENABLE_TLS=ON` to let outbound client and proxy connections (`sl-router`, `sl-pool`, `sl-sv1-listener`, `sl-sv1-upstream`) use native embedded TLS encryption (`stratum-local+tls://` on port `4332`, `stratum-local+wss://` on port `443`) via Cap'n Proto's async stream wrapper (`kj-tls`). Connects directly to TLS upstreams and pools with system CA trust store verification and custom CA pinning (`?ca=/path/to/ca.crt`), eliminating the need for external port-forwarding utilities like `stunnel` or `socat`.
* **Optional Multicast Job Distribution (`stratum-local+mcast://`):** UDP multicast job distribution fits an entire candidate block template into a single ~800–850 byte datagram, so one packet reaches every miner on the LAN.
* **Modular Companion Proxies:** Optional companions (`sl-observer`, SV1 bridges, `sl-router`, `sl-pool`) keep dashboards, legacy-ASIC translation, failover, and pooling out of the core mining loop.
* **Vendored Bitcoin Core SHA-256 & Zero Crypto Dependencies:** Incorporates Bitcoin Core's hardware-accelerated `CSHA256` (AVX2, SSE4.1, x86 SHA-NI, ARMv8 Crypto), eliminating external `libssl`/`libcrypto` runtime dependencies for PoW validation and mining routines.
* **Cap'n Proto Zero-Copy Serialization:** Embedded-friendly binary schema eliminating JSON heap fragmentation, ASCII string parsing, and hexadecimal decoding on microcontrollers.
* **Server-Managed & Miner-Managed Payouts:** Lock the whole reward to your cold storage on the node (`unallocatedSats = 0`, no wallet configuration on the miners), or let miners specify their own payout addresses and soft-fork version bits (`unallocatedSats > 0`).
* **Accountless On-Chain PPLNS Pooling (`sl-pool`):** Leaves a ≥ 546-sat `unallocatedSats` finder reservation on synthesized jobs so miners automatically include PoW-committed payout `scriptPubKey`s in `SubmitShare.minerVouts` on every share without misusing `RegisterRequest.userIdentity`, while preserving byte-identical `MiningJob` broadcasts and associative coinbase output composition (`V_miner || V_pool || T_up`).
* **Consensus Pre-Validation:** Leverages Bitcoin Core's `Mining.checkBlock(checkPow = false)` IPC interface to validate custom coinbase constructions, BIP 34 height commitments, and BIP 141 SegWit commitments on lower-difficulty shares before a block is solved.
* **Non-Custodial Fee & Output Injection:** Intermediary proxies and pools can inject mandatory fee payouts with O(1) computational complexity (0 SHA-256 hashes, 0 Merkle recalculations).
* **Associative Coinbase Graffiti Chaining:** Full end-to-end support for custom scriptSig graffiti across `sl-server`, `sl-router`, `sl-pool`, and `sl-sv1-listener` in Open Mode (`scriptSigHead || minerExtranonce || templateGraffiti || minerGraffiti || scriptSigTail`). Intermediaries transparently append downstream while prepending upstream, guaranteeing byte-identical block hashes without post-PoW mutation.
* **Decoupled Search-Space Partitioning (`sessionExtranonce`):** Self-describing High-Bit prefix slicing (`PrefixSlicer`) assigns disjoint worker partitions at registration (`RegisterResponse.sessionExtranonce`) while keeping `MiningJob` messages 100% broadcast-identical across multi-hop proxy trees, failover, and weighted job rotation.
* **Single MTU Efficiency:** All candidate mining jobs fit within ~800–850 bytes (≤ 58% of standard 1,448-byte TCP MSS), preventing network fragmentation and Wi-Fi packet assembly jitter.

---

## Protocol Comparison

| Metric / Feature | Stratum V1 | Stratum V2 (SV2) | Stratum Local |
| :--- | :--- | :--- | :--- |
| **Transport Protocol** | Raw TCP Stream | TCP with Noise encryption | Framed TCP (Default), UDP Multicast, Local IPC, or WebSocket ([BIP Appendix A](spec/bip-stratum-local.md#appendix-a-optional-transport-bindings--uri-schemes)) |
| **Ports for Open Templates** | N/A (Closed) | 3 ports (Mining, JDP, TDP) | 1 single port (TCP default; optional multicast on LAN) |
| **Serialization** | ASCII JSON-RPC | Binary frames | Cap'n Proto (Unpacked) |
| **Transaction List Overhead** | None (Closed) | Full `wtxid` list (~96 KB) | Merkle Path only (~384 bytes) |
| **Coinbase Output Autonomy** | Closed | Closed (Standard/Extended); Open (JDP) | Configurable via `unallocatedSats` |
| **Consensus Pre-Validation** | No | No | Yes (`Mining.checkBlock`) |
| **Non-Custodial Fee Injection** | No | Custom proxy logic | Native via `templateVouts` |
| **Embedded Client Footprint** | Dynamic JSON parsing | Complex multi-role state machine | Zero-allocation pointer offsets |

---

## Repository Structure

```
stratum-local/
├── spec/                      # Protocol specification (bip-stratum-local.md & diagrams)
├── proto/                     # Canonical wire schemas (stratum.capnp, Bitcoin IPC, MP)
├── docs/                      # Configuration, topologies, embedded profile, web bindings, release notes
├── config/                    # Unified sld topology template & sl-server systemd unit
├── web/                       # Embedded dashboard UI compiled into sl-observer
├── include/stratum-local/     # Public C++ headers
├── src/
│   ├── server/                # sl-server (core companion mining daemon)
│   ├── router/                # sl-router (multi-upstream failover & weighted job rotation)
│   ├── pool/                  # sl-pool (accountless PPLNS micro-pool coordinator)
│   ├── tag/                   # sl-tag (coinbase OP_RETURN output injector)
│   ├── observer/              # sl-observer (observability, Prometheus metrics, REST, WS)
│   ├── sv1/                   # sl-sv1-listener & sl-sv1-upstream (SV1 listener & upstream)
│   ├── sld/                   # sld (optional unified single-process topology daemon)
│   ├── protocol/              # Wire & validation logic (validator, prefix slicer, vardiff, codecs)
│   ├── net/                   # Direct Framed TCP server, endpoints, UDP multicast, HTTP/WS
│   ├── ipc/                   # Bitcoin Core multiprocess IPC client (interfaces::Mining)
│   ├── crypto/                # Vendored Bitcoin Core SIMD SHA-256 (AVX2, SSE4.1, SHA-NI)
│   ├── compat/                # Bitcoin address codecs (Base58, SegWit, script builder)
│   ├── config.cpp             # Core server config & Bitcoin payout policy engine
│   └── config_parser.cpp      # Unified INI / CLI loader for companion daemons
├── tools/                     # Miner simulator (sl-miner-sim), GBT helper, release packaging
└── tests/
    ├── unit/                  # Unit tests (Cap'n Proto wire, TCP, codecs, vardiff, prefix slicer)
    ├── integration/           # Asynchronous end-to-end multi-socket integration tests
    ├── regtest/               # Integration tests with Bitcoin Core multiprocess node
    └── fuzz/                  # libFuzzer harnesses, seed corpora, and ASan/UBSan suite
```

---

## Quickstart & Build Instructions

### Prerequisites
* CMake 3.20+
* Clang 14+ or GCC 11+ (C++20 support)
* Cap'n Proto compiler and C++ runtime (`capnproto`, `libcapnp-dev`)
* Optional: `kj-tls` and OpenSSL for native outbound TLS (`-DENABLE_TLS=ON`)

### Compiling & Testing
```bash
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j$(nproc)
ctest --output-on-failure
```

Pass `-DENABLE_TLS=ON` to `cmake` to enable native outbound TLS client support via `kj-tls` (default `OFF`, keeping the build free of OpenSSL and `kj-tls`).

### Bitcoin Core Requirements

Requires the multiprocess `bitcoin-node` binary (not the standard `bitcoind`) started with `-ipcbind=unix:/run/bitcoind/mining.sock`. Bitcoin Core v31.1 and v32.x are supported; `sl-server` selects the available submission method automatically, with no configuration.

Bitcoin Core 32+ validates Mining IPC template options instead of clamping them, and refuses to start when `-blockmaxweight < -blockreservedweight`. Ensure the node's `-blockmaxweight` covers `sl-server`'s `blockreservedweightmax` (default `8000` WU, range `2000`–`4000000`); the server starts at 8000 WU and sizes the reservation from the `coinbaseWeightNeed` values downstreams restate on their shares. Use `-debug=mining` for node-side template diagnostics.

### Running Regtest Integration Test
```bash
python3 tests/regtest/01_solo_mining_regtest.py
```

---

## Configuration

All components share a unified Bitcoin Core INI-style configuration file format (`key=value`) and command-line interface with hierarchical search order (`CLI args` > `-c <path>` > `./sl.conf` > `~/.sl/sl.conf` > `/etc/sl/sl.conf`).

```bash
# Minimal server (listens on tcp://0.0.0.0:3332, connects to /run/bitcoind/mining.sock;
# leaves full block reward in unallocatedSats for miners/pools, or pass --payout <addr> to lock server-side)
./build/sl-server
```

* **Comprehensive Configuration Guide:** [docs/configuration.md](docs/configuration.md)
* **Deployment Topologies & Architectures:** [docs/topologies.md](docs/topologies.md)
* **Unified Single-Process Topology Template (`sld`):** [config/sld.conf.example](config/sld.conf.example) (validate with `./build/sld --check --config config/sld.conf.example`)

---

## Extensible Companion Ecosystem & Future Extensions

Stratum Local's associative output composition (`TxOut_total = V_miner || V_proxy || T_up`) and Leaf 0 Merkle path invariance enable lightweight companion proxies to inject zero-satoshi `OP_RETURN` state commitments (AuxPoW, OpenTimestamps, BIP 301 BMM), value-bearing fee/syndicate splits, or soft-fork `versionRollingMask` policies with zero SHA-256 recalculation. For complete data-flow diagrams, invariants, and proxy classes, see [Topology 8: Auxiliary Commitments & Non-Custodial Output Injection](docs/topologies.md#topology-8-auxiliary-commitments--non-custodial-output-injection-rsk-ots-bmm-facility-fees).

### Embedded Accumulators & Non-IP Transports

These directions are exploratory and not implemented in this repository.

The static-buffer profile in [Minimal Embedded Profile](docs/embedded-profile.md) makes a **single-upstream MCU accumulator** practical on ESP32- or STM32-class hardware: it registers upstream with `nominalHashRate = 0`, allocates per-miner `sessionExtranonce` prefixes, runs downstream vardiff, and aggregates shares over one connection.

Broadcast-identical `MiningJob` messages also open non-IP fan-out options:

* **Thread / 802.15.4:** IPv6 multicast for one-to-many job delivery, with unicast registration and shares.
* **BLE 5:** extended or periodic advertising for job broadcast, with L2CAP CoC connections or PAwR response slots for shares.
* **ESP-NOW, CAN/CAN-FD, raw sub-GHz:** native broadcast job delivery plus a small reliable-unicast layer for shares.
* **LoRaWAN:** telemetry and status only; payload, duty-cycle, and latency limits rule out the mining data path.

Thread multicast removes per-miner job transfers outright. BLE broadcast scales the job downlink, while the share return path (connection slots or PAwR response slots) sets the practical miner count.

---

## Specification & Auxiliary References

* **Protocol Specification:** [spec/bip-stratum-local.md](spec/bip-stratum-local.md)
* **Minimal Embedded Profile & Buffer Sizing:** [docs/embedded-profile.md](docs/embedded-profile.md)
* **Protocol Glossary:** [docs/glossary.md](docs/glossary.md)
* **Protocol Translation Reference:** [docs/translation-reference.md](docs/translation-reference.md)
* **Web & Browser Bindings:** [docs/web-bindings.md](docs/web-bindings.md)
* **Fuzzing & Sanitizers:** [tests/fuzz/README.md](tests/fuzz/README.md) (ASan/UBSan builds and `libFuzzer` harnesses)
* **Upstream Bitcoin Core IPC:** [interfaces::Mining](https://github.com/bitcoin/bitcoin/blob/master/src/ipc/capnp/mining.capnp)

---

## Acknowledgments

* [Rearden](https://github.com/rearden) ([rbitcoin](https://github.com/rbitcoin-org/rbitcoin/)) for the relentless review process on the Stratum Local integration PR.
* [Eric Voskuil](https://github.com/evoskuil) ([Libbitcoin](https://github.com/libbitcoin)) for detailed protocol specification review and design feedback.
* [kravens](https://github.com/kravens) (first external contributor to `stratum-local`) for FD-exhaustion, SV1, and duplicate-filter hardening.
* [Georges760](https://github.com/Georges760) (first external contributor to `stratum-local-rs`) for generic hardware SHA-256 accelerator support.
* [Dolu89](https://github.com/Dolu89) for `sl-signet-lab` and the `NerdMiner_v2` Stratum Local firmware fork.
* [mweinberg](https://github.com/mweinberg), [skot9000](https://github.com/skot), [WantClue](https://github.com/WantClue), and [johnny9](https://github.com/johnny9) for early feedback and discussion.

---

## License

BSD-2-Clause OR CC0-1.0 (Conforming to BIP standards).
