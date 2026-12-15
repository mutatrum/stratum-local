# Stratum Local: Protocol Glossary (Informative)

This glossary collects protocol-specific terms and field definitions introduced in [BIP Stratum Local](../spec/bip-stratum-local.md). Daemon configuration options (such as `sl-server`'s `blockreservedweightmax`) are documented in the [Configuration Guide](configuration.md).

---

## Protocol Terms

* **Closed Mode:** A job with `scriptSigLen > 0`, requiring an exact total `scriptSig` length. Used only by intermediaries bridging a legacy Stratum V1 pool that fixes the coinbase layout; `graffitiBudget` is 0 and miners cannot add graffiti. A server attached directly to Bitcoin Core always emits Open Mode.
* **Consensus Pre-Validation:** Validating candidate block consensus integrity (via Bitcoin Core's `checkBlock(checkPow = false)` interface) on the first share introducing a new coinbase shape before a block is solved.
* **Intermediary:** Any component that registers upstream as a Stratum Local client (`nominalHashRate = 0`) while serving its own downstream miners, for example a failover router (`sl-router`), a Stratum V1 bridge (`sl-sv1-listener`, `sl-sv1-upstream`), or a micro-pool (`sl-pool`). Miner firmware treats an intermediary exactly like a server. See [BIP Section 6](../spec/bip-stratum-local.md#6-intermediary-proxies--chaining).
* **Miner-Managed Payouts:** A job with `unallocatedSats > 0`. The miner adds its own payout outputs in `SubmitShare.minerVouts`, up to `unallocatedSats`. Examples: miners that carry their own payout address, or an accountless micro-pool (`sl-pool`) that learns contributor addresses from `minerVouts`.
* **Open Mode:** A job with `scriptSigLen == 0`. Total `scriptSig` length is dynamic (2..100 bytes) and miners MAY add `minerGraffiti` up to `graffitiBudget`.
* **Server-Managed Payouts:** A job with `unallocatedSats == 0`. The server pre-allocates every spendable output in `MiningJob.templateVouts`, and `SubmitShare.minerVouts` MUST be empty or contain only 0-sat `OP_RETURN` outputs within `coinbaseWeightBudget`. Examples: a home `sl-server` that locks the full reward to the operator's cold storage (no wallet configuration on the miner), or a bridge to a closed Stratum V1 pool.

## Message Fields

* **`coinbaseWeightBudget`:** The remaining BIP 141 Weight Units (WU) allocated by the server for miner-supplied coinbase additions (the rolling `minerExtranonce`, `minerGraffiti`, and optional `minerVouts`), computed as the coinbase ceiling minus the base coinbase weight consumed by the server. The ceiling is the node reservation minus the block header and transaction-count weight (332 WU worst case).
* **`coinbaseWeightNeed`:** Absolute BIP 141 coinbase weight in WU that a submitter needs to fit its full intended payout set, including the received base coinbase and every output added downstream or by itself. Restated on every `SubmitShare` and always positive; a share reporting 0 is invalid and the connection is closed. Intermediaries add the weight of the payout outputs they folded; servers size the node reservation from the largest live report.
* **`merklePath`:** Contiguous byte buffer of 32-byte intermediate SHA256d branch hashes in `MiningJob`, folded with candidate coinbase hash `hash_0` to derive the block header's `merkleRoot`.
* **`minerExtranonce`:** Miner's complete extranonce submission (`session.sessionExtranonce || asic_counter`) submitted in `SubmitShare.minerExtranonce`.
* **`minerGraffiti`:** Optional miner-supplied vanity or identification byte slice submitted in `SubmitShare.minerGraffiti`, inserted between `templateGraffiti` and `scriptSigTail` in the candidate coinbase `scriptSig`.
* **`minerVouts`:** Contiguous byte buffer of serialized Bitcoin `TxOut`s constructed by the miner in `SubmitShare` paying custom miner payout addresses from the `unallocatedSats` allocation.
* **`PrefixSlicer`:** The self-describing, prefix-free High-Bit extranonce partitioner allocating disjoint `sessionExtranonce` prefixes to downstream miners and intermediaries. Miners never decode the prefix.
* **`scriptSig`:** The candidate coinbase transaction input script, assembled strictly by deterministic concatenation: `scriptSigHead || minerExtranonce || templateGraffiti || minerGraffiti || scriptSigTail`. Total length MUST be 2..100 bytes (consensus limit).
* **`scriptSigHead`:** Server-controlled leading bytes of the candidate coinbase input `scriptSig`, containing the BIP 34 block height push (when BIP 34 is active) and optionally an upstream extranonce prefix added by an intermediary (may be empty on pre-BIP 34 networks).
* **`scriptSigLen`:** Required total scriptSig byte length (0 for Open Mode; 2..100 for Closed Mode).
* **`scriptSigTail`:** Optional trailing bytes of the candidate coinbase input `scriptSig` following graffiti (empty when omitted).
* **`sessionExtranonce`:** Opaque, unique extranonce prefix assigned to the worker in `RegisterResponse.sessionExtranonce`, prepended to the ASIC rolling counter in `SubmitShare.minerExtranonce`.
* **`templateGraffiti`:** Server or node graffiti tag provided in `MiningJob.templateGraffiti` (e.g. `"/HomeNode/"`); intermediaries MAY append their own tag.
* **`templateVouts`:** Contiguous byte buffer of serialized Bitcoin `TxOut`s provided by the server in `MiningJob` representing server-mandated candidate block outputs (such as the BIP 141 SegWit commitment, server-configured payouts, or intermediary fees; may be empty when `templateVoutCount == 0` and miners supply at least one output).
* **`totalSats`:** Total candidate block reward in satoshis (subsidy + transaction fees = `coinbasevalue`).
* **`unallocatedSats`:** The satoshis left unassigned in `MiningJob.templateVouts` and available for miner payout outputs in `SubmitShare.minerVouts`. `0` selects server-managed payouts; `> 0` selects miner-managed payouts.
* **`versionRollingMask`:** 32-bit mask in `MiningJob` designating which block header version bits the miner is permitted to roll in `SubmitShare.version` (BIP 323 extra-nonce bits and optional soft-fork signaling).
