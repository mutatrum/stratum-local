Server hardening, micro-pool persistence, and specification clarification release for **Stratum Local**.

> **Wire Compatibility:** `v0.4.1` is 100% wire-compatible with `v0.4.0` servers, intermediaries, and miner firmware.

## Server & Transport Hardening (`sl-server`, `sld`)

- **Asynchronous `blockFound` resolution (#25):** `StratumServerDaemon` now resolves winning-block `ShareResponse.blockFound` asynchronously after Bitcoin Core's `submitSolution()` completes (without blocking `MiningJob` or `SetTarget` delivery), setting `blockFound = true` on `ACCEPTED` or retry-induced `DUPLICATE` (`attempts > 1`). Cached pre-validation rejections never suppress winning-block submissions.
- **Graceful shutdown drain & supersession-based job retention (#23):** On graceful shutdown, `runTemplateThread` waits for submission producers to stop and drains queued winning block solutions within a bounded 5-second window before disconnecting from Bitcoin Core. `StratumValidator` now measures same-tip job retention from the time a job is superseded rather than `created_at`.
- **Unix socket lifecycle & permissions (#20):** Applies `0660` permissions before `listen()`, probes existing Unix sockets before removing stale files (refusing active listeners and non-socket files), and guards shutdown `unlink()` by `(dev, ino)` so a replacement listener is never unlinked.
- **Keepalive cadence, graffiti headroom & startup template check (#24):** Caps in-tip watchdog refreshes at `25s` regardless of `--template-interval`, auto-computes default Open Mode `graffitiBudget` to the full remaining `scriptSig` headroom, and runs startup `checkBlock()` whenever `root_context` is present (catching signature-requiring Signet misconfigurations early).
- **Testnet 20-minute min-diff `ntime` safety (#26):** Skips lightweight `ntime`-bump template clones on testnet3/4/5 while `nbits != 0x1d00ffff` (preventing stale difficulty bits across the 20-minute boundary) and adds an optional `MiningJobData::max_ntime` ceiling enforced as `time-too-new` in `StratumValidator`.

## Micro-Pool (`sl-pool`)

- **Periodic state snapshots (#21):** `sl-pool` now flushes `state_file` every 60 seconds whenever new shares have been accepted, in addition to saving on block found and clean shutdown.

## Specification (`spec/bip-stratum-local.md`, `proto/stratum.capnp`)

- **Periodic in-tip refresh (#22):** Documented the recommended `25-30s` (`RECOMMENDED: 25s`) in-tip `MiningJob` refresh cadence and `2-3x` (`60-90s`) downstream read-silence watchdog guidance in Section 2.2.
- **Async `ShareResponse`, `blockFound`, pre-validation & `graffitiBudget` (#27):** Clarified out-of-order `ShareResponse` delivery with `(jobId, shareId)` correlation and interleaved `MiningJob`/`SetTarget` tolerance, refined `blockFound` to reflect node acceptance, prohibited cached pre-validation rejections from suppressing winning shares or caching header-only/transient errors, and updated default Open Mode `graffitiBudget` guidance to full remaining headroom.

## Release Assets & Requirements

- **`stratum-local-v0.4.1-x86_64-linux-gnu.tar.gz`** and **`stratum-local-v0.4.1-aarch64-linux-gnu.tar.gz`**
  - Statically linked against Cap'n Proto, KJ, OpenSSL, zlib, `libstdc++`, and `libgcc`.
  - Requires only **`glibc >= 2.38`** (Ubuntu 24.04+, Debian 13 / Raspberry Pi OS Trixie, Fedora 39+, Arch Linux, openSUSE Tumbleweed).
- **OCI Container Image:** `git.mutatrum.com/mutatrum/stratum-local:v0.4.1`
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
- **Rust Protocol Crate (`stratum-local` `v0.5.2`):** https://crates.io/crates/stratum-local ([docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs))
