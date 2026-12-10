Hardening, routing, and ecosystem release for **Stratum Local**, strengthening server and intermediary resilience against FD exhaustion and share replay, adding off-chain job protection and decoupled intermediary vardiff, and marking the first wave of independent Rust and embedded implementations.

> **Wire Compatibility:** `v0.3.0` is wire-compatible with `v0.2.0` servers, intermediaries, and miner firmware (no breaking protocol or wire changes).

## Security & Stability Hardening

- **Two-generation `DuplicateShareFilter`:** Added a bounded two-generation duplicate share filter (keyed on the 32-byte block header hash with `std::array<uint8_t, 32>` to avoid heap allocations) across `StratumValidator`, `Sv1DownstreamGateway`, `sl-pool`, `sl-router`, `sl-tag`, and `sl-sv1-upstream`. Eliminates full-clear replay windows and prevents PPLNS replay on locally absorbed shares.
- **FD exhaustion & connection cap resilience:** Capped concurrent connections below `RLIMIT_NOFILE` across `sl-server` (split evenly across `--workers`), `sl-observer` WebSockets, `sl-sv1-listener`, and `sld` (split across components with external listeners); routed both synchronous and async `accept()` failures (`EMFILE`/`ENFILE`) into retry backoff; added 5-second rate-limited connection cap warnings; and set `LimitNOFILE=65536` in `config/sl-server.service`.
- **Queue, cache, and parser bounds:** Added per-group tip tracking to `BoundedJobCache` for immediate prior-tip eviction (`stale-prevhash`); bounded WebSocket outbound queues (64 frames, immediately aborting stalled clients) and binary receives (`MAX_FRAME_SIZE`); capped `UpstreamConnection` pending writes (256 frames); fixed a WebSocket `ws.close()` close-reason use-after-free; replaced `std::stoul` hex decoding with strict non-throwing parsing; validated SV1 `extranonce1`, `prevhash`, and merkle branches; guarded `PrefixSlicer` Tier 3 slot limits; and bypassed prefix quarantine for zero-share or unsubscribed disconnects.
- **ASan/UBSan & libFuzzer CI:** Added CMake ASan/UBSan build options, coverage-guided libFuzzer harnesses (wire validator, JSON codec, SV1 protocol, address/endpoint parsing) seeded from the BIP test vectors, and a scheduled nightly fuzz workflow.

## Routing, Intermediaries & Specification

- **Off-chain job guard in `sl-router`:** Rejects incoming `MiningJob`s from mixed-chain FPPS pools whose network difficulty (`nbits`) falls below an optional `--min-network-diff` floor or drops more than 4x below the observed reference difficulty (`--chain-guard`, enabled by default; Testnet4/Testnet5 BIP 94 minimum-difficulty blocks exempted). Drops the off-chain job while keeping the upstream connection open, fails the fleet over immediately, and recovers automatically once Bitcoin jobs resume.
- **Decoupled intermediary vardiff & Pareto floor ramp:** Decoupled `sl-router` and `sl-tag` downstream vardiff from upstream `SetTarget` clamping (retaining the local one-way `D_up` ceiling only on `sl-sv1-upstream` for legacy SV1 pools) and added an unbiased Pareto floor estimator (`((N - 1) / N) * min(H_i)`) gated on `nominalHashRate = 0` sessions so upstream servers ramp `D_up` to match a filtering intermediary's downstream difficulty.
- **Intermediary safety guards:** Enforced downstream `scriptSig` headroom (`<= 100` bytes) and chained `minerExtranonce` bounds (`<= 16` bytes) across `sl-router`, `sl-pool`, and `sl-tag`; added fail-closed `coinbaseWeightBudget` checks in `sl-pool`; and added hop-1 topology loop detection in `sl-router`.
- **SV1, specification & cleanup:** Decoded BIP 34 block heights in `CoinbaseSplitter` (`sl-sv1-upstream`); documented client policy-invariance, Operator vs. Public server deployment models, and intermediary guards in `spec/bip-stratum-local.md`; dropped the redundant `config/sl.conf.example`; and removed unused production helpers.

## Ecosystem & Companion Releases

- **`stratum-local-rs` `v0.3.0`:** Accompanying release of the zero-allocation `#![no_std]` Rust protocol crate ([`stratum-local-rs`](https://git.mutatrum.com/mutatrum/stratum-local-rs), [GitHub mirror](https://github.com/mutatrum/stratum-local-rs)), providing the wire codec, coinbase/Merkle/target math, High-Bit prefix slicing, and optional `miner`, `proxy`, `server`, `address`, `tokio`, `embedded-io-async`, and generic `digest` (hardware SHA-256 accelerator) modules verified against the BIP test vectors.
- **Independent Stratum Local implementations:**
  - **[`ESP-Miner`](https://github.com/bitaxeorg/ESP-Miner) ([PR #2165](https://github.com/bitaxeorg/ESP-Miner/pull/2165)):** Upstream Bitaxe / ESP32 firmware PR adding native Stratum Local support (TCP and TLS, open and closed `scriptSig` modes, dynamic miner payout outputs and graffiti).
  - **[`rbitcoin`](https://github.com/rbitcoin-org/rbitcoin) ([PR #2342](https://github.com/rbitcoin-org/rbitcoin/pull/2342)):** Rust Bitcoin full node implementing a native Stratum Local server (`rbitcoin-sl`) built on `stratum-local-rs`.
  - **[`esp-miner-rs`](https://github.com/bitaxeorg/esp-miner-rs):** Rust Bitaxe firmware implementing Stratum Local using `stratum-local-rs` (with hardware SHA-256 acceleration).
  - **[`NerdMiner_v2` (`stratum-local` branch)](https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local):** ESP32 NerdMiner firmware fork implementing Stratum Local for boards such as T-Display S3, CYD, and ESP32-C3.
- **[`sl-signet-lab`](https://github.com/Dolu89/sl-signet-lab):** Docker Compose Stratum Local test lab bundling a private open (`OP_TRUE`) Bitcoin Core 32.1 Signet node, `sl-server`, `sl-observer`, a lightweight block explorer, an optional HAProxy TLS termination profile (`stratum-local+tls://`), and `sl-swarm` (a C++17 multi-miner CPU simulator and portable `libslclient` client library tested against the spec vectors with ASan/UBSan and fuzzing).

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
- **Rust Protocol Crate (`stratum-local-rs`):** https://git.mutatrum.com/mutatrum/stratum-local-rs
- **Bitaxe / ESP-Miner Client (PR #2165):** https://github.com/bitaxeorg/ESP-Miner/pull/2165
- **NerdMiner_v2 Client:** https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local
- **Canaan Avalon Client (`canaan_sdk_for_linux`, experimental / untested on hardware):** https://github.com/mutatrum/canaan_sdk_for_linux/tree/stratum-local
- **Signet Test Lab (`sl-signet-lab`):** https://github.com/Dolu89/sl-signet-lab

## Acknowledgments

* [kravens](https://github.com/kravens) as the first external contributor to `stratum-local`, for hardening multi-worker and SV1 listener FD exhaustion handling, connection capping, SV1 prefix quarantine and input validation, and `DuplicateShareFilter` keying.
* [Georges760](https://github.com/Georges760) as the first external contributor to `stratum-local-rs`, for adding generic `digest::Digest` SHA-256 support for hardware SHA accelerators.
* [Dolu89](https://github.com/Dolu89) for building `sl-signet-lab` and the `NerdMiner_v2` Stratum Local firmware fork.
