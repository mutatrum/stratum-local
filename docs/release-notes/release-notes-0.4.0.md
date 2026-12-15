Protocol hardening and micro-pool safety release for **Stratum Local**, separating Bitcoin consensus rules from BIP 34/141 policy assumptions in the specification and wire validator, and tightening `sl-pool` defaults so coinbase reserve growth stays PoW-bounded.

> **Wire Compatibility:** `v0.4.0` is wire-compatible with `v0.3.0` servers, intermediaries, and miner firmware. On `sl-pool`, multi-output shares and unclamped downstream `coinbaseWeightNeed` now require `--allow-multi-output-shares` (default: `false`).

## Protocol, Specification & Consensus Bounds

- **Empty `templateVouts` & non-empty coinbase guard:** Allowed `templateVoutCount == 0` in `MiningJob` (e.g., pre-SegWit Open Mode templates) while requiring `templateVoutCount + minerVoutCount >= 1` on `SubmitShare` (rejecting 0-output coinbases with `empty-coinbase-vouts`).
- **Pre-BIP 34 `scriptSigHead`:** Allowed empty `scriptSigHead` on pre-BIP 34 networks while continuing to enforce Bitcoin's `2..100` byte coinbase `scriptSig` consensus bound.
- **Reward balance & spec clarifications:** Relaxed the `MiningJob` reward invariant to `unallocatedSats + sum(templateVouts) <= totalSats`, qualified BIP 141 `witnessCommitment` requirements in `spec/bip-stratum-local.md` (§3.3), clarified zero-length `scriptPubKey` as anyone-can-spend, and aligned `docs/glossary.md`, `docs/translation-reference.md`, and `docs/embedded-profile.md`.

## Micro-Pool (`sl-pool`), SV1 Listener & Tooling

- **`sl-pool` single-output default & PoW-bounded reserve (`--allow-multi-output-shares`):**
  - By default (`allow_multi_output_shares = false`), `sl-pool` now requires a single spendable output allocating all `unallocatedSats` (rejecting multi-output/`OP_RETURN` shares with `multi-output-prohibited` and partial/empty allocations with `unallocated-funds-prohibited`) and clamps downstream `coinbaseWeightNeed` to each share's actual assembled coinbase weight so only PoW-earned PPLNS payouts can grow upstream `blockReservedWeight`.
  - Pass `--allow-multi-output-shares` (INI: `allow_multi_output_shares = 1`) for trusted downstream setups using multi-output splits, `sl-tag`, or nested sub-pools.
  - Documented both `--allow-multi-output-shares` and `--allow-non-standard-payouts` in `sl-pool --help` and `docs/configuration.md`.
- **`sl-sv1-listener` 0-output & `scriptSig` guards:** Updated `CoinbaseSplitter::split_job_to_coinb` and `Sv1DownstreamGateway` to skip `mining.notify` and reject `mining.submit` whenever `templateVoutCount == 0 && minerVoutCount == 0` or the assembled `scriptSig` length is outside `2..100` bytes.
- **`sl-miner-sim` hardening:** Padded Open Mode `minerExtranonce` when `scriptSigHead` is empty so assembled `scriptSig` stays `>= 2` bytes, rejected `> 100` bytes, and staged `load_job()` atomically so rejected mid-solve jobs do not overwrite active session state.

## Ecosystem

- **Mujina (`mujina`):** Added [256foundation/mujina](https://github.com/256foundation/mujina) ([PR #163](https://github.com/256foundation/mujina/pull/163)), built on the `stratum-local` Rust crate, to the README ecosystem section.

## Release Assets & Requirements

- **`stratum-local-v0.4.0-x86_64-linux-gnu.tar.gz`** and **`stratum-local-v0.4.0-aarch64-linux-gnu.tar.gz`**
  - Statically linked against Cap'n Proto, KJ, OpenSSL, zlib, `libstdc++`, and `libgcc`.
  - Requires only **`glibc >= 2.38`** (Ubuntu 24.04+, Debian 13 / Raspberry Pi OS Trixie, Fedora 39+, Arch Linux, openSUSE Tumbleweed).
- **OCI Container Image:** `git.mutatrum.com/mutatrum/stratum-local:v0.4.0`
- **Bitcoin Core Requirement:** Bitcoin Core v31.1 / v32.x with multiprocess Mining IPC (`bitcoin-node -ipcbind=unix`).

Verify checksums after downloading:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

## Links

- **BIP Specification:** `spec/bip-stratum-local.md`
- **Wire Test Vectors:** `spec/bip-stratum-local/test-vectors.md`
- **Deployment Topologies:** `docs/topologies.md`
- **Configuration Guide:** `docs/configuration.md`
- **Rust Protocol Crate (`stratum-local`):** https://crates.io/crates/stratum-local ([docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs))

## Acknowledgments

* Thanks to [@rearden](https://github.com/rearden) and the extremely thorough `rbitcoin` automated review process for surfacing the pre-SegWit Open Mode edge case that prompted this policy cleanup.
