# Stratum Local: Minimal Embedded Profile & Buffer Sizing (Informative)

This document provides non-normative implementation guidance for constrained microcontrollers (such as ESP32, ARM Cortex-M, and bare-metal ASIC control boards) with limited SRAM (≤ 64 KiB) and no dynamic heap allocator implementing the **Stratum Local** protocol ([BIP Stratum Local](../spec/bip-stratum-local.md)).

> **Audience:** Firmware and hardware developers implementing Stratum Local on microcontrollers or ASIC control boards. Home, pool, and farm node operators do not need this document.

---

## 1. Static Buffer & Streaming Sizing Guidelines

Because Stratum Local frames are self-delimiting and place `MiningJob` scalars and `scriptSig` slices ahead of `templateVouts` ([BIP Section 1.1](../spec/bip-stratum-local.md#11-framing-byte-order--null-semantics)), embedded firmware can eliminate dynamic memory allocation (`malloc`) entirely using compile-time static buffers:

| Buffer | Minimum | Recommended | Description |
| :--- | :--- | :--- | :--- |
| **Receive (RX)** | **1–2 KiB** (streaming) / **2 KiB** (whole-frame) | **4 KiB** (`4,096 bytes`) | A 2–4 KiB buffer holds whole `MiningJob` frames for typical solo/home templates (SegWit commitment, fee outputs, 12–14 Merkle branches), or acts as a chunked streaming window able to ingest `MiningJob` frames all the way up to `MAX_FRAME_SIZE` (`1 MiB`). |
| **Transmit (TX)** | **256 bytes** | **512 bytes** | Holds serialized `RegisterRequest` and `SubmitShare` payloads (miners never echo `templateVouts` back on share submission). |

### Single-Pass Streaming into Coinbase & Header Hash

Downstream miners always receive the complete `MiningJob`—including every payout output injected upstream—because the leaf miner hashes the candidate coinbase `txid`. Middleware cannot strip `templateVouts`. Even so, a microcontroller (e.g., ESP32 / `esp-miner`) never needs to retain `templateVouts` in SRAM:

1. **Fixed `minerExtranonce` per Job:** Rolling 32-bit `nonce` alongside `versionRollingMask` (`16` bits under BIP 320 = $2^{48} \approx 281.5\text{ TH}$, or `24` bits under BIP 323 = $2^{56} \approx 72\text{ PH}$ per `ntime` second) gives hours of search space at multi-TH/s ASIC speeds without ever mutating `minerExtranonce` mid-job. Firmware fixes `minerExtranonce = sessionExtranonce` (or zero-padded to `scriptSigLen` in Closed Mode) once when the job arrives.
2. **Prefix Read (`≤ 300 bytes`):** Bytes `0..143` of the frame carry the stream header, union envelope, all 64 bytes of `MiningJob` scalars, and all 6 blob pointers (offsets and lengths), followed immediately in Segment 0 by `scriptSigHead`, `templateGraffiti`, and `scriptSigTail` (`≤ 100` bytes combined). Firmware reads up to the start offset of `templateVouts` (or skips step 3 when `templateVouts` is a NULL pointer / `templateVoutCount == 0`), constructs its own `minerVouts` (if `unallocatedSats > 0`), and feeds `version || vin=1 || prevout || scriptSig || nSequence || voutCount || minerVouts` into an incremental `SHA-256` context.
3. **Chunked `templateVouts` Streaming (Zero Retention):** Firmware reads `templateVouts` off the TCP socket in small fixed chunks (e.g., `256–512` bytes), feeding each chunk directly into `SHA-256` while a tiny cursor sums each `TxOut`'s 8-byte `nValue` to verify `unallocatedSats + ∑ nValue ≤ totalSats` ([BIP Section 4.3](../spec/bip-stratum-local.md#43-resource-budgets)), and immediately discards each chunk.
4. **Finalize `txid` → `merkleRoot` → 80-Byte Header:** After `templateVouts`, firmware hashes the 4-byte `coinbaseLockTime` to finish `cb_txid = SHA256d`, reads the trailing `merklePath` (`≤ 512` bytes, foldable 32 bytes at a time) and `prevHash` (`32` bytes), and loads the resulting 80-byte block header into the ASIC. Only the 80-byte header, `minerExtranonce`, `minerGraffiti`, `minerVouts`, and `coinbaseWeightNeed` are kept in RAM—handling everything from an 800-byte solo template to a `1 MiB`, `32,250`-output full-block payout template in `< 2 KiB` of SRAM.

### Message Size Breakdown (`MiningJob`)
A canonical `MiningJob` with 12 to 14 Merkle branches and 1 to 3 required outputs serializes to approximately 790 to 850 bytes:
* **Cap'n Proto Framing & Envelope:** ~88 bytes
* **Scalar Header Fields & Job Metadata:** 64 bytes (8 words, including `coinbaseVersion`, `totalSats`, `unallocatedSats`, `coinbaseWeightBudget`, `txCount`, `templateVoutCount`, and `graffitiBudget`)
* **PrevHash:** 32 bytes
* **ScriptSigHead:** ~8 to 40 bytes (BIP 34 height push + optional banner)
* **ScriptSigTail:** 0 to ~12 bytes (optional trailing bytes, empty for typical deployments)
* **MerklePath (12-14 branches × 32 bytes, flat `Data` blob):** 384 to 448 bytes
* **TemplateVouts (SegWit commitment + fee outputs):** ~50 to 150 bytes

A 2,048-byte receive buffer provides over 1.5× headroom above typical production block templates. A 4,096-byte buffer provides a conservative ceiling for templates with dozens of auxiliary outputs.

---

## 2. Minimal Field Set for Server-Managed Payouts (Zero Customization)

When operating with server-managed payouts (`unallocatedSats == 0`, e.g. a home server locking the reward to cold storage; [BIP Section 4.3](../spec/bip-stratum-local.md#43-resource-budgets)), an embedded microcontroller only needs the consensus and coinbase assembly fields defined in [BIP Section 3.1](../spec/bip-stratum-local.md#31-candidate-legacy-coinbase-miner-hashing--merkle-root-derivation) and [BIP Section 3.5](../spec/bip-stratum-local.md#35-candidate-80-byte-block-header-assembly) (`jobId`, `versionRollingMask`, `coinbaseVersion`, `scriptSigHead`, `scriptSigTail`, `templateGraffiti`, `coinbaseSequence`, `templateVouts`, `templateVoutCount`, `coinbaseLockTime`, `merklePath`, `version`, `prevHash`, `ntime`, `nbits`, `unallocatedSats`, `coinbaseWeightBudget`, `graffitiBudget`, and `scriptSigLen`):
* **Opaque Output Pass-Through:** `templateVouts` is concatenated directly into the legacy coinbase `vout` section (`voutCount = templateVoutCount`, `minerVoutCount = 0`; [BIP Section 3.1](../spec/bip-stratum-local.md#31-candidate-legacy-coinbase-miner-hashing--merkle-root-derivation)) without parsing individual `TxOut` records or witness stacks. If `templateVoutCount == 0`, a pass-through miner that does not construct `minerVouts` MUST NOT hash the job (Bitcoin consensus requires `templateVoutCount + minerVoutCount ≥ 1`).
* **Ignorable Telemetry Fields:** Constrained headless clients without local displays or reward-splitting logic MAY skip `height` (already committed inside `scriptSigHead`), `totalSats`, and `txCount` without parsing.

---

## 3. Cap'n Proto Micro-Reader Outline (Informative)

> [!NOTE]
> This section is non-normative and provides an informative implementation outline for firmware developers reading unpacked messages without dynamic libraries. The authoritative wire layout is defined exclusively by the compiled schema ([`proto/stratum.capnp`](../proto/stratum.capnp)) and the official Cap'n Proto binary encoding specification.

On resource-constrained microcontrollers, an embedded client can decode unpacked `StratumMessage` frames using direct 64-bit word pointer arithmetic:

### 3.1 Frame Header, Stream Layout & Serialization Profile
Every Stratum Local message across all transports (TCP, TLS, Unix domain sockets, UDP multicast, and WebSocket) begins directly with the 8-byte Cap'n Proto single-segment stream header (total message length `L = 8 + 8 * W` bytes):
```
[4 bytes: Segment Count - 1 (UInt32 LE, 0x00000000 = 1 segment)]
[4 bytes: Segment 0 Word Count W (UInt32 LE)]
```
For single-segment messages (count = 1), Segment 0 starts immediately at byte offset 8, keeping every 64-bit word naturally aligned from offset 0.

* **Unpacked Flat Stream Format:** Messages are serialized as unpacked Cap'n Proto streams (single-segment stream format, e.g., `capnp::messageToFlatArray` in C++ or `msg.to_bytes()` in Python). Packed stream serialization (`capnp::writePackedMessage`) is prohibited on mining links ([BIP Section 1.1](../spec/bip-stratum-local.md#11-framing-byte-order--null-semantics)). Unpacked framing preserves 64-bit alignment and eliminates CPU-intensive bitmask compression passes.
* **Single-Segment Constraint:** Every serialized message resides in a single contiguous segment (Segment 0). Senders do not emit multi-segment stream tables. Word 0 of every serialized payload is the 8-byte Cap'n Proto stream header specifying a single segment (`seg0_words = (total_bytes / 8) - 1`).

### 3.2 Root Pointer Dereferencing
Word 0 of Segment 0 (byte offset 8) is the 64-bit root struct pointer:
* **Struct Pointer Format:**
  - Bits 0..1: `00b` (Struct pointer type)
  - Bits 2..31: Signed word offset `A`. For the root pointer, `A = 0`, pointing directly to Word 1.
  - Bits 32..47: Data section size `D` in 64-bit words.
  - Bits 48..63: Pointer section size `P` in 64-bit words.

### 3.3 Top-Level Multiplexing Envelope (`StratumMessage`)
The `StratumMessage` struct body begins at Word 1:
* **Union Tag:** The union discriminant tag is stored as a 16-bit unsigned integer at Word 1, bytes 0..1:
  - Tag `2`: `miningJob`
* **Payload Pointer:** Pointer 0 of `StratumMessage` is located at Word `1 + D` (Word 2) and references the `MiningJob` struct body.

### 3.4 Field Access and Struct Traversal
Implementers should consult the canonical schema and the normative test vectors ([BIP Test Vectors](../spec/bip-stratum-local.md#test-vectors)) as the authoritative reference for wire packing — specifically [Test Vector 2](../spec/bip-stratum-local/test-vectors.md#2-registerresponse) for `RegisterResponse` wire packing (`dataWordCount = 1`, `pointerCount = 4`) and [Test Vector 3](../spec/bip-stratum-local/test-vectors.md#3-miningjob) for `MiningJob` (`dataWordCount = 8`, `pointerCount = 6`).

An embedded decoder traverses unpacked structs using standard Cap'n Proto pointer arithmetic:
* **Scalar Fields:** Scalar fields reside in the struct's data section (e.g., `D = 8` data words / 64 bytes for `MiningJob`). Because `stratum.capnp` defines only zero defaults ([BIP Section 1.1](../spec/bip-stratum-local.md#11-framing-byte-order--null-semantics)), constrained C firmware can read little-endian integers directly from fixed byte offsets (e.g., `*(const uint32_t*)(data + offset)`) without XOR decoding passes or runtime libraries.
* **Pointer Section:** References to variable-length elements (`scriptSigHead`, `templateGraffiti`, `scriptSigTail`, `templateVouts`, `merklePath`, `prevHash`) reside in the pointer section immediately following the data words (`ptr_base = struct_word + D`). A struct pointer at word index `W` targeting offset `A` resolves to `target_word = W + 1 + A`.
* **Blob Data Lengths:** For 1-byte element list pointers (`Data`), bits 35..63 indicate the byte length `N`, enabling instant wire-level validation (such as asserting `N = 32` for `prevHash` or `N % 32 == 0` for `merklePath`) before dereferencing payload bytes.

---

## 4. Reference Embedded Libraries & Firmware

* **Rust (`#![no_std]`):** [`stratum-local`](https://crates.io/crates/stratum-local) ([docs.rs](https://docs.rs/stratum-local), [source](https://git.mutatrum.com/mutatrum/stratum-local-rs)) implements this profile with zero heap allocation (`#![forbid(unsafe_code)]`), including a cancellation-safe static `FrameBuffer<N>` (`embedded-io-async`), streaming coinbase hashing, and generic `digest::Digest` support for hardware SHA-256 accelerators.
* **Firmware Implementations:**
  * [`ESP-Miner` (`stratum-local` branch)](https://github.com/mutatrum/ESP-Miner/tree/stratum-local) ([upstream PR #2165](https://github.com/bitaxeorg/ESP-Miner/pull/2165), C / ESP-IDF for Bitaxe)
  * [`esp-miner-rs`](https://github.com/bitaxeorg/esp-miner-rs) (Rust for Bitaxe, using `stratum-local-rs`)
  * [`NerdMiner_v2` (`stratum-local` branch)](https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local) (C++ / PlatformIO for ESP32 boards)
  * [`libslclient` (in `sl-signet-lab`)](https://github.com/Dolu89/sl-signet-lab) (portable C++17 client library tested against the BIP wire vectors)


