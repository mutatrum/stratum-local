Hardening, routing, and ecosystem release for **Stratum Local**, strengthening server and intermediary resilience against FD exhaustion and share replay, adding off-chain job protection and decoupled intermediary vardiff, and marking the first wave of independent Rust and embedded implementations.

> **Wire Compatibility:** `v0.3.0` is wire-compatible with `v0.2.0` servers, intermediaries, and miner firmware (no breaking protocol or wire changes).

## Security & Stability Hardening

- **Duplicate share filtering:** Replaced per-component duplicate checks with a bounded two-generation `DuplicateShareFilter`.
- **Connection caps & FD resilience:** Added `RLIMIT_NOFILE`-aware connection caps, `accept()` retry backoff on `EMFILE`/`ENFILE`, rate-limited cap warnings, and `LimitNOFILE=65536` in `config/sl-server.service`.
- **Queue, cache, and parser hardening:** Added prior-tip job eviction, WebSocket/upstream outbound queue caps (evicting stalled WS clients), a `ws.close()` use-after-free fix, stricter hex/SV1 input validation, and prefix-slot quarantine fixes.
- **Sanitizers & fuzzing:** Added ASan/UBSan CMake options, `libFuzzer` harnesses seeded from the BIP test vectors, and a nightly fuzz workflow.

## Routing, Intermediaries & Specification

- **Off-chain job guard (`sl-router`):** Added `--chain-guard` (enabled by default) and `--min-network-diff` to reject lower-difficulty altcoin jobs from mixed-chain FPPS pools and fail over automatically.
- **Intermediary vardiff:** Decoupled `sl-router` and `sl-tag` downstream vardiff from upstream `SetTarget` clamping, and added share-difficulty floor ramping on upstream servers for `nominalHashRate = 0` intermediary sessions.
- **Intermediary safety guards:** Enforced downstream `scriptSig` (`<= 100` bytes) and `minerExtranonce` (`<= 16` bytes) bounds, fail-closed `sl-pool` weight budget checks, and hop-1 topology loop detection in `sl-router`.
- **SV1, specification & cleanup:** Added BIP 34 block height decoding in `sl-sv1-upstream`, clarified Operator vs. Public deployment models and intermediary guards in `spec/bip-stratum-local.md`.

## Ecosystem & Companion Releases

- **`stratum-local` Rust crate `v0.3.0`** ([crates.io](https://crates.io/crates/stratum-local), [docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs), [GitHub mirror](https://github.com/mutatrum/stratum-local-rs)): Accompanying release of the zero-allocation `#![no_std]` Rust protocol crate, verified against the BIP test vectors.
- **Stratum Local implementations:**
  - **[`ESP-Miner`](https://github.com/bitaxeorg/ESP-Miner) ([PR #2165](https://github.com/bitaxeorg/ESP-Miner/pull/2165)):** Upstream Bitaxe / ESP32 firmware PR adding native Stratum Local support.
  - **[`rbitcoin`](https://github.com/rbitcoin-org/rbitcoin) ([PR #2342](https://github.com/rbitcoin-org/rbitcoin/pull/2342)):** Rust Bitcoin full node implementing a native Stratum Local server (`rbitcoin-sl`) on `stratum-local`.
  - **[`esp-miner-rs`](https://github.com/bitaxeorg/esp-miner-rs):** Rust Bitaxe firmware implementing Stratum Local with hardware SHA-256 acceleration.
  - **[`NerdMiner_v2` (`stratum-local` branch)](https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local):** ESP32 NerdMiner firmware fork implementing Stratum Local.
- **[`sl-signet-lab`](https://github.com/Dolu89/sl-signet-lab):** Docker Compose test lab with a private open (`OP_TRUE`) Bitcoin Core 32.1 Signet node, `sl-server`, `sl-observer`, a lightweight block explorer, optional HAProxy TLS (`stratum-local+tls://`), and the `sl-swarm` / `libslclient` multi-miner CPU simulator.

## Release Assets & Requirements

- **`stratum-local-v0.3.0-x86_64-linux-gnu.tar.gz`** and **`stratum-local-v0.3.0-aarch64-linux-gnu.tar.gz`**
  - Statically linked against Cap'n Proto, KJ, OpenSSL, zlib, `libstdc++`, and `libgcc`.
  - Requires only **`glibc >= 2.38`** (Ubuntu 24.04+, Debian 13 / Raspberry Pi OS Trixie, Fedora 39+, Arch Linux, openSUSE Tumbleweed).
- **OCI Container Image:** `git.mutatrum.com/mutatrum/stratum-local:v0.3.0`
- **Bitcoin Core Requirement:** Bitcoin Core v31.1 / v32.x with multiprocess Mining IPC (`bitcoin-node -ipcbind=unix`).

Verify checksums after downloading:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

## Links

- **BIP Specification:** `spec/bip-stratum-local.md`
- **Wire Test Vectors:** `spec/bip-stratum-local/test-vectors.md`
- **Deployment Topologies:** `docs/topologies.md`
- **Rust Protocol Crate (`stratum-local`):** https://crates.io/crates/stratum-local ([docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs))
- **Bitaxe / ESP-Miner Client (PR #2165):** https://github.com/bitaxeorg/ESP-Miner/pull/2165
- **NerdMiner_v2 Client:** https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local
- **Canaan Avalon Client (`canaan_sdk_for_linux`, experimental / untested on hardware):** https://github.com/mutatrum/canaan_sdk_for_linux/tree/stratum-local
- **Signet Test Lab (`sl-signet-lab`):** https://github.com/Dolu89/sl-signet-lab

## Acknowledgments

* [kravens](https://github.com/kravens) as the first external contributor to `stratum-local`, for hardening multi-worker and SV1 listener FD exhaustion handling, connection capping, SV1 prefix quarantine and input validation, and `DuplicateShareFilter` keying.
* [Georges760](https://github.com/Georges760) as the first external contributor to `stratum-local-rs`, for adding generic `digest::Digest` SHA-256 support for hardware SHA accelerators.
* [Dolu89](https://github.com/Dolu89) for building `sl-signet-lab` and the `NerdMiner_v2` Stratum Local firmware fork.
