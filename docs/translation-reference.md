# Stratum Local: Field Translation & Migration Reference (Informative)

This document provides a translation reference for developers implementing proxy bridges, protocol translators, and migration shims between **Stratum Local** ([BIP Stratum Local](../spec/bip-stratum-local.md)), legacy **Stratum V1** (JSON-RPC), and **Stratum V2** (SV2).

> **Audience:** Pool, proxy, and bridge software developers integrating Stratum Local with existing SV1/SV2 stacks. If you are deploying the built-in `sl-sv1-listener` or `sl-sv1-upstream` binaries, see [Topologies](topologies.md) and [Configuration](configuration.md) instead.

---

## 1. Architectural Model Comparison

| Protocol | Framing & Transport | Message Encoding | Template Autonomy | State Model |
| :--- | :--- | :--- | :--- | :--- |
| **Stratum V1 (SV1)** | Raw TCP stream (line-delimited `\n`) | ASCII JSON-RPC with hex strings | Closed (server controls outputs & payouts) | Stateful JSON session |
| **Stratum V2 (SV2)** | TCP with Noise protocol encryption | Custom binary frames | Modular (Standard/Extended/JDP channels) | Multi-role connection multiplexing |
| **Stratum Local** | Framed TCP (Default), UDP, or WebSockets | Cap'n Proto (Unpacked binary) | Autonomous or Delegated (governed by satoshi budget) | Single multiplexed peer session |

---

## 2. Message Mapping Overview

| Lifecycle Phase | Stratum Local Message | Stratum V1 Equivalent | Stratum V2 Equivalent |
| :--- | :--- | :--- | :--- |
| **Registration / Handshake** | `RegisterRequest` → `RegisterResponse` | `mining.subscribe` + `mining.authorize` | `SetupConnection` + `OpenStandardMiningChannel` |
| **Job Distribution** | `MiningJob` | `mining.notify` | `NewExtendedMiningJob` + `SetNewPrevHash` |
| **Difficulty Management** | `SetTarget` | `mining.set_difficulty` | `SetTarget` |
| **Share Submission** | `SubmitShare` | `mining.submit` | `SubmitSharesStandard` / `SubmitSharesExtended` |
| **Share Feedback** | `ShareResponse` | JSON-RPC result boolean / error object | `SubmitSharesSuccess` / `SubmitSharesError` |

---

## 3. Comprehensive Field Translation Reference

### 3.1 Registration & Handshake

#### `RegisterRequest` (Miner → Server)

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `userIdentity` | `Text` | `params[0]` in `mining.authorize` | `OpenStandardMiningChannel.user_identity` | Worker account name or local identifier (e.g. `"axe01"`). |
| `nominalHashRate` | `UInt64` | *None* (server estimates via vardiff) | `OpenStandardMiningChannel.nominal_hash_rate` | Device hashrate in Hashes/sec (`UInt64`). Translators bridging to SV1 consume this locally to set an appropriate initial diff. |
| `userAgent` | `Text` | `params[1]` in `mining.subscribe` | `SetupConnection.vendor` | Client, proxy, or server software/firmware/hardware banner formatted per BIP 14 (e.g. `"ESP-Miner/2.15.0 (Bitaxe Gamma 801; BM1370)"`, `"sl-router/0.1.0"`). |

#### `RegisterResponse` (Server → Miner)

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `status` | `RegisterStatus` | JSON-RPC error response | `OpenStandardMiningChannelSuccess` / `Error` | Handshake outcome (`accepted`, `unauthorized`, `rejected`). |
| `serverIdentity` | `Text` | *None* | *None* | Logical server, node, or proxy identifier (e.g. `"home-node"`, `"pool01"`). |
| `serverAgent` | `Text` | Server response string | `SetupConnectionSuccess.flags` | Server banner (e.g. `"sl-server/0.1.0"`). |
| `networkMagic` | `UInt32` | *None* (out-of-band network config) | *None* | 4-byte Bitcoin P2P message start in consensus wire order (`0xD9B4BEF9` = mainnet). |
| `sessionExtranonce` | `Data` | Base prefix in `extranonce1` | `extranonce_prefix` | Unique extranonce prefix assigned per session (e.g. 1 to 4 bytes in consensus order). |
| `rejectReason` | `Text` | JSON-RPC error `message` | `error_code` string | Diagnostic string explaining rejection when `status != accepted`. |

---

### 3.2 Work Distribution (`MiningJob`)

Work invalidation is governed by Bitcoin consensus (`prevHash`):
* **New Tip (`prevHash` changes):** When a new block is mined on the network, the companion daemon receives a new template with a different `prevHash`. The miner MUST drop its ASIC pipeline and switch immediately; older jobs referencing the prior tip are consensus-invalid and rejected with `ShareStatus.stale` (`"stale-prevhash"`).
* **Template Refresh (same `prevHash`):** When mempool transactions or fee distributions change within the same upstream session, the daemon broadcasts a refreshed template sharing the active `prevHash`. Existing jobs remain valid; miners may finish rolling nonces or transition smoothly without discarding valid work.

Translators between Stratum Local and Stratum V1 map these rules directly to the legacy `clean_jobs` flag: `clean_jobs = true` whenever `prevHash` changes, and `false` during in-tip template refreshes.

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `jobId` | `UInt32` | `params[0]` (`job_id` string) in `mining.notify` | `NewExtendedMiningJob.job_id` | Monotonic job sequence ID. Translators to SV1 convert between integer and hex string. |
| `versionRollingMask` | `UInt32` | `version-rolling.mask` in `mining.configure` | `version_rolling_allowed_bits` | Permitted version roll bits (default `0x1fffffe0` for BIP 323 version rolling). The SV1 gateway intersects this with the miner's requested mask and pushes `mining.set_version_mask` when a later job changes it. |
| `coinbaseVersion` | `UInt32` | Transaction version in `coinb1` (4 bytes LE) | Prefix version | Coinbase transaction version (default `2`). |
| `coinbaseSequence` | `UInt32` | Sequence in `coinb2` (4 bytes LE) | Suffix sequence | Consensus `nSequence` field of the coinbase input (default `0xFFFFFFFF`). |
| `coinbaseLockTime` | `UInt32` | Locktime in `coinb2` (4 bytes LE) | Suffix locktime | Consensus `nLockTime` field of the coinbase transaction (default `0`). |
| `scriptSigHead` | `Data` | Head of `coinb1` | Head of `coinbase_tx_prefix` | BIP 34 block height push (when BIP 34 is active) + optional upstream extranonce prefix; may be empty on pre-BIP 34 networks (see [Section 4.3](#43-coinbase-splitting--reconstruction)). |
| `scriptSigTail` | `Data` | Head of `coinb2` scriptSig suffix | Tail of `coinbase_tx_prefix` | Optional trailing `scriptSig` bytes following `minerExtranonce || templateGraffiti || minerGraffiti`. |
| `templateGraffiti` | `Data` | Static upstream tag | Static tag | Server, node, or upstream pool graffiti tag (e.g. `"/HomeNode/"`). |
| `templateVoutCount` | `UInt16` | Output count in `coinb2` | Output count | Number of outputs serialized in `templateVouts`. |
| `templateVouts` | `Data` | Serialized outputs in `coinb2` | Serialized outputs | Server-mandated outputs concatenated verbatim (e.g. SegWit commitment, server-configured payouts, or pool outputs; may be empty when `templateVoutCount == 0`). |
| `merklePath` | `Data` | `params[4]` (`merkle_branch` hex array) | `merkle_path` | Contiguous 32 × N byte buffer of intermediate transaction hashes in internal SHA256d order. |
| `version` | `UInt32` | `params[5]` (`version` hex) in `mining.notify` | `version` | Base block header version (4 bytes, little-endian). |
| `prevHash` | `Data` (32B LE) | `params[1]` (`prevhash` hex) in `mining.notify` | `prev_hash` (32 bytes) | Consensus wire order (LE). In SV1, pools transmit 8 32-bit big-endian words (see [Section 4.1](#41-byte-ordering--hash-reversal)). Governs consensus work invalidation. |
| `ntime` | `UInt32` | `params[7]` (`ntime` hex) in `mining.notify` | `min_ntime` / `ntime` | Candidate block header timestamp (unix epoch seconds). |
| `nbits` | `UInt32` | `params[6]` (`nbits` hex) in `mining.notify` | `nbits` | Network difficulty target in compact format (4 bytes, little-endian). |
| `height` | `UInt32` | *None* (embedded in `coinb1`) | *None* / out-of-band | Candidate block height being mined. |
| `totalSats` | `UInt64` | `coinbasevalue` in GBT RPC | `total_reward` | Total candidate block reward (subsidy + fees). |
| `unallocatedSats` | `UInt64` | *None* (SV1 templates are closed) | *None* (SV2 JDP allocates separately) | Satoshi budget available for miner's `minerVouts`. If `0`, server manages all payouts in `templateVouts`. |
| `txCount` | `UInt16` | *None* | `tx_count` (in JDP) | Total transaction count included in candidate block. |
| `coinbaseWeightBudget` | `UInt32` | *None* | *None* | Remaining BIP 141 Weight Units (WU) available for miner additions (`(len(minerExtranonce) + len(minerGraffiti) + len(minerVouts) + ΔCompactSize(voutCount)) * 4 <= coinbaseWeightBudget`). |
| `graffitiBudget` | `UInt8` | *None* | *None* | Byte headroom available for `SubmitShare.minerGraffiti` (`0` = disabled). |
| `scriptSigLen` | `UInt8` | Length of full scriptSig | *None* | Max/exact scriptSig byte length (`0` = dynamic Open Mode, `>0` = exact Closed Mode). |

---

### 3.3 Share Submission (`SubmitShare`)

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `shareId` | `UInt8` | JSON-RPC `id` | `sequence_number` | Correlation ID echoed in `ShareResponse.shareId`. |
| `jobId` | `UInt32` | `params[1]` (`job_id`) in `mining.submit` | `job_id` | References `MiningJob.jobId`. |
| `nonce` | `UInt32` | `params[4]` (`nonce` hex) in `mining.submit` | `nonce` | 32-bit golden nonce discovered by ASIC (little-endian). |
| `ntime` | `UInt32` | `params[3]` (`ntime` hex) in `mining.submit` | `ntime` | Block header timestamp used (little-endian). |
| `version` | `UInt32` | `params[5]` (`version_bits` hex) in `mining.submit` | `version` | Full 32-bit header version conforming to `versionRollingMask`. |
| `minerExtranonce` | `Data` | `extranonce1 || extranonce2` | `extranonce` | Complete extranonce byte sequence searched by miner (session prefix + rolled counter). |
| `minerGraffiti` | `Data` | `extranonce2` suffix bytes | *None* | Miner custom coinbase graffiti up to `graffitiBudget`. |
| `minerVoutCount` | `UInt16` | *None* | *None* | Number of outputs serialized in `minerVouts`. |
| `minerVouts` | `Data` | *None* (closed coinbase) | *None* | Serialized Bitcoin `TxOut`s paying the miner (empty or 0-sat `OP_RETURN` outputs if `unallocatedSats == 0`). |
| `coinbaseWeightNeed` | `UInt32` | *None* | *None* | Absolute coinbase weight needed by the submitter's full payout set. Bridges derive it from the assembled coinbase and always send a positive value; the receiver closes the connection on a share that reports `0`. |

---

### 3.4 Share Response (`ShareResponse`)

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `shareId` | `UInt8` | JSON-RPC `id` | `sequence_number` | Echoes `SubmitShare.shareId`. |
| `jobId` | `UInt32` | *Implicit* | `job_id` | Echoes `SubmitShare.jobId`. |
| `status` | `ShareStatus` | `result: true` or error code | `SubmitSharesSuccess` / `Error` | Status enum (`accepted`, `stale`, `rejected`; see [Section 4.4](#44-share-status-mapping)). |
| `blockFound` | `Bool` | *None* (inferred if share meets net target) | *None* | `true` if share met network `nBits` and was relayed as a valid block. |
| `reason` | `Text` | JSON-RPC error `message` | `error_code` string | Diagnostic string on `status != accepted` (empty on accept). |

---

### 3.5 Difficulty Setting (`SetTarget`)

| Stratum Local Field | Type | Stratum V1 Equivalent | Stratum V2 Equivalent | Conversion / Semantic Notes |
| :--- | :--- | :--- | :--- | :--- |
| `target` | `Data` (32B LE) | `params[0]` (float) in `mining.set_difficulty` | `SetTarget.max_target` | Exact 32-byte difficulty boundary in little-endian byte order. |

---

## 4. Key Conversion Mechanics

### 4.1 Byte Ordering & Hash Reversal

A frequent source of bugs in Stratum translation shims is mismatched hash byte ordering:

* **Consensus Wire Order (Little-Endian):** Stratum Local transmits all block hashes (`prevHash`, `networkMagic`) and difficulty targets in **consensus wire order** (the exact byte order serialized inside standard Bitcoin P2P block headers).
* **Display Order (Big-Endian):** Bitcoin block explorers and RPC commands display hashes reversed (leading zeros first).
* **Legacy Stratum V1 `prevhash` Encoding:** In SV1 `mining.notify`, the 32-byte previous block hash is traditionally formatted as 8 32-bit big-endian words. A shim translating between SV1 and Stratum Local must swap the endianness of each 4-byte chunk:
  ```python
  def sv1_prevhash_to_wire(sv1_hex: str) -> bytes:
      raw = bytes.fromhex(sv1_hex)
      # SV1 packs 8 32-bit words in big-endian order
      words = [raw[i:i+4] for i in range(0, 32, 4)]
      return b"".join(w[::-1] for w in words)
  ```

---

### 4.2 Difficulty Target Conversion

Legacy Stratum V1 specifies share difficulty as a floating-point multiplier relative to Bitcoin's historic difficulty 1 target (`target_1 = 0x00000000ffff0000000000000000000000000000000000000000000000000000`).

Stratum Local specifies difficulty directly as an exact **32-byte little-endian target boundary** (`SetTarget.target`, emitted upon registration when `nominalHashRate > 0` and on dynamic vardiff retargets), eliminating floating-point rounding divergence across hardware.

#### Converting SV1 Difficulty Float to Stratum Local 32-Byte Target:
`target_256 = floor(0x00000000ffff0000000000000000000000000000000000000000000000000000 / difficulty)`

```python
DIFF1_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000

def diff_to_stratum_local_target(difficulty: float) -> bytes:
    target_int = int(DIFF1_TARGET / difficulty)
    return target_int.to_bytes(32, byteorder="little")
```

#### Converting Stratum Local Target to SV1 Difficulty Float:
```python
def stratum_local_target_to_diff(target_bytes: bytes) -> float:
    target_int = int.from_bytes(target_bytes, byteorder="little")
    if target_int == 0:
        return float("inf")
    return DIFF1_TARGET / target_int
```

---

### 4.3 Coinbase Splitting & Reconstruction

#### Legacy Stratum V1 Split:
In Stratum V1, the pool splits the raw coinbase transaction into two hex pieces around the extranonce fields:
`coinbase = coinb1 || extranonce1 || extranonce2 || coinb2`

Where:
* `coinb1` contains the transaction version (`4 bytes`), input count (`1 byte`), null prevout (`36 bytes`), `scriptSig` varint length, and the initial `scriptSig` bytes (BIP 34 height push).
* `coinb2` contains the input sequence (`4 bytes`), output count varint, all transaction outputs (`templateVouts`), and the locktime (`4 bytes`).

#### Translating SV1 → Stratum Local (SV1 Upstream Bridge, Closed Mode):
When an intermediary bridge consumes an SV1 pool job and serves Stratum Local miners:
1. **`scriptSigHead` Extraction:** The bridge parses `coinb1`, extracting transaction version, scriptSig length, and initial scriptSig bytes. Combined with the pool's `extranonce1`, this forms `MiningJob.scriptSigHead`.
2. **Extranonce Allocation:** The bridge uses its upstream `extranonce2` budget to partition `sessionExtranonce` via `PrefixSlicer` to downstream workers, setting `scriptSigLen` to match the exact upstream scriptSig length.
3. **`scriptSigTail`:** Extracted from any trailing scriptSig bytes before the input sequence in `coinb2`.
4. **`templateVouts`:** The bridge parses serialized outputs from `coinb2` (reading the varint output count and concatenating output bytes) and places them into `MiningJob.templateVouts`.
5. **Autonomy Constraint:** Because SV1 pools fix all outputs, the bridge sets `unallocatedSats = 0`.

---

### 4.4 Share Status Mapping

| Stratum Local `ShareStatus` | Stratum V1 JSON-RPC | Stratum V2 Wire Code | Meaning |
| :--- | :--- | :--- | :--- |
| `accepted` (`0`) | `result: true` | `SubmitSharesSuccess` | Share satisfies worker difficulty; accepted for accounting. `reason` MUST be empty. |
| `stale` (`1`) | Error `21` (`"Job not found / Stale"`) | `"stale-share"` | Candidate block header `prevHash` is superseded by a newer block tip (`"stale-prevhash"`) or expired job (`"stale-job"`). |
| `rejected` (`2`) | Error code mapped from `reason` | Error code mapped from `reason` | Share rejected due to policy, consensus, or target violation (see mapping below). |

#### Rejection Reason Mapping to Legacy Protocols

| `reason` String | Stratum V1 JSON-RPC Error | Stratum V2 Error Code | Description |
| :--- | :--- | :--- | :--- |
| `"low-difficulty"` / `"pow-failure"` | Error `23` (`"Low difficulty share"`) | `"difficulty-too-low"` | Share PoW does not satisfy worker's target. |
| `"duplicate"` | Error `22` (`"Duplicate share"`) | `"duplicate-share"` | Exact nonce and rolled slice already recorded. |
| `"invalid-extranonce-prefix"` | Error `20` (`"Other/Unknown"`) | `"invalid-coinbase"` | Worker's minerExtranonce does not match assigned session prefix. |
| `"invalid-version-mask"` | Rejection (`"Invalid version bits"`) | `"invalid-version"` | Version roll modifies bits outside `versionRollingMask`. |
| `"time-too-old"` / `"time-too-new"` | Error `20` / Rejection | `"invalid-time"` | Header timestamp is older than template `ntime` or exceeds forward clock skew. |
| Other `reason` codes | Error `20` (`"Other/Unknown"`) | Generic error string | Unspecified daemon or upstream validation failure. |
