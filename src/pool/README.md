# Stratum Pool (`sl-pool`)

> **Accountless On-Chain PPLNS Micro-Pool Coordinator for Stratum Local**

`sl-pool` is a standalone, non-custodial PPLNS (Pay-Per-Last-N-Shares) micro-pool coordinator that sits between an upstream Stratum Local template provider (`sl-server` or another intermediary) and downstream Stratum Local miners or proxies.

Unlike traditional mining pools that maintain custodial balances and require miners to register Bitcoin addresses inside their username (`userIdentity`), `sl-pool` operates **100% accountlessly** using native Stratum Local primitives (`MiningJob.unallocatedSats` and `SubmitShare.minerVouts`) and settles all contributor payouts directly in the candidate block's coinbase transaction (`MiningJob.templateVouts`).

---

## Core Architecture: Accountless PPLNS via `unallocatedSats`

A naive on-chain pool design might set `MiningJob.unallocatedSats = 0` so the pool controls 100% of the coinbase outputs in `templateVouts`. However, under Stratum Local rules, `unallocatedSats == 0` instructs downstream miners to submit empty `SubmitShare.minerVouts`—forcing the pool to fall back to Stratum V1-style account registration (`userIdentity = "bc1q....worker"`) just to learn each miner's payout address.

`sl-pool` eliminates account registration entirely by **always leaving a non-zero finder/active-share reservation in `MiningJob.unallocatedSats` at or above the dust threshold (default `546` sats)**:

1. **Byte-Identical `MiningJob` Broadcasts Preserved**:
   - Every worker connected to `sl-pool` receives the exact same serialized `MiningJob` frame (`templateVouts = V_pool || T_up`, `unallocatedSats = 546`), preserving zero-copy TCP fan-out and UDP multicast compatibility.
   - Disjoint extranonce search spaces are assigned per session via `RegisterResponse.sessionExtranonce` using `PrefixSlicer`.

2. **PoW-Committed `scriptPubKey` Discovery from Share #1**:
   - Because `MiningJob.unallocatedSats >= 546` on every job, standard autonomous Stratum Local miners automatically construct `SubmitShare.minerVouts` claiming `unallocatedSats` to their configured `scriptPubKey`(s) on **every single share**.
   - Even when a new miner joins the pool and its accumulated PPLNS weight is still well below the `546`-sat dust threshold, its very first `SubmitShare` carries its PoW-committed `scriptPubKey` inside `minerVouts`.
   - `PplnsLedger::recordShareFromVouts` extracts the raw `scriptPubKey`(s) directly from `SubmitShare.minerVouts` and accumulates difficulty in the sliding window from share #1. The moment a contributor's proportional slice crosses `546` sats, their `scriptPubKey` is automatically included in `MiningJob.templateVouts` for all miners.
   - With `--allow-multi-output-shares` enabled (trusted downstream networks), a miner can split its `SubmitShare.minerVouts` across multiple outputs (e.g., 70% cold storage, 30% hosting), attach `OP_RETURN` outputs, or chain a sub-pool; `PplnsLedger` credits each spendable `scriptPubKey` proportionally. By default (`allow_multi_output_shares = false`), `sl-pool` requires a single spendable output allocating all `unallocatedSats` and clamps downstream `coinbaseWeightNeed` to actual share weight so coinbase reserve growth is strictly PoW-bounded.

3. **Cold-Start Safety (Zero Unclaimed Funds)**:
   - When the PPLNS sliding window is empty (cold start) and no `fallback_address` is configured, `sl-pool` places only the configured pool fee output (if any) into `V_pool` and leaves the **entire remaining block reward** (e.g., 99% of `available_sats`) in `MiningJob.unallocatedSats`.
   - If the very first share submitted to the pool happens to solve a block on cold start, the miner who found it claims the full distributable block reward directly via its own `SubmitShare.minerVouts`.

4. **Associative Coinbase Output Composition (`V_miner || V_pool || T_up`)**:
   - In Stratum Local, candidate coinbase outputs are assembled in deterministic order:
     `TxOut_total = minerVouts || templateVouts`
   - When `sl-pool` synthesizes a downstream job from an upstream job with outputs `T_up` (which may contain an upstream server fee output followed by the mandatory 0-value BIP 141 SegWit witness commitment `OP_RETURN 0xaa21a9ed...`), `sl-pool` **prepends** its PPLNS contributor and pool-fee outputs `V_pool` ahead of `T_up`:
     `T_down = V_pool || T_up`
   - Downstream miners hash the candidate coinbase with outputs:
     `V_miner || T_down = V_miner || (V_pool || T_up)`
   - When a downstream share meets the upstream target, `sl-pool` forwards `SubmitShare` upstream with:
     `minerVouts_up = V_miner || V_pool`
   - By associativity of concatenation, `(V_miner || V_pool) || T_up == V_miner || (V_pool || T_up)`, allowing the upstream `sl-server` daemon to reconstruct the exact coinbase transaction hashed by the leaf ASIC without post-PoW mutation.

5. **Associative Coinbase Graffiti Chaining**:
   - For open templates (`scriptSigLen == 0`), candidate coinbase scriptSig is structured deterministically as:
     `scriptSig = scriptSigHead || minerExtranonce || templateGraffiti || minerGraffiti || scriptSigTail`
   - `sl-pool` appends its configured `--graffiti` to upstream `templateGraffiti` in synthesized downstream jobs (`templateGraffiti_down = templateGraffiti_up || poolGraffiti`) while adjusting remaining graffiti and weight budgets.
   - When forwarding shares upstream, `sl-pool` prepends `poolGraffiti` ahead of `downstream_share.minerGraffiti` (`minerGraffiti_up = poolGraffiti || minerGraffiti_down`).
   - By associativity of string concatenation, upstream `templateGraffiti_up || (poolGraffiti || minerGraffiti_down) == (templateGraffiti_up || poolGraffiti) || minerGraffiti_down`, ensuring that the candidate block template hashed by downstream miners is 100% hash-identical to the block solution validated by upstream Bitcoin Core.

6. **Coinbase Weight Budget Cutoff**:
   - Every job carries the remaining `coinbaseWeightBudget`. Each share reports an absolute `coinbaseWeightNeed` that already covers the miner's own claim output, extranonce and graffiti, so `sl-pool` sizes the upstream reservation for the full payout set plus that need and adds payout outputs while they fit in the granted budget.
   - Payouts are considered largest-first. Outputs that no longer fit are omitted, and their sats are folded into the largest included payout so the distributable reward stays allocated and `unallocatedSats` remains the finder reserve.
   - This degrades gracefully instead of exhausting the budget and rejecting every share with `coinbase-weight-exceeded`.

---

## Reward Accounting Methods

`sl-pool` supports three distinct reward accounting engines selectable via `--accounting=<mode>`:

### 1. `WORK_DECAY_EMA` (Continuous PPLNS - Default: `--accounting=ema`)

Modern auto-scaling work-decayed moving average that treats share difficulty as continuous energy:

- **Auto-Scaling Window Capacity ($N$)**:
  $$N = M \times \sum_{c \in \text{clients}} D_c$$
  where $M$ is the window depth multiplier (`--window-multiplier`, default `720.0`) and $\sum D_c$ is the sum of all currently connected clients' active VarDiff target difficulties. At a standard 10-second VarDiff share interval, $M = 720$ corresponds to an automatic 2-hour window depth that dynamically expands as hashrate joins and contracts as hashrate leaves.
- **Continuous Decay Formulation**:
  Upon receipt of a share of difficulty $d$:
  $$\lambda = \exp\left(-\frac{d}{N}\right)$$
  $$W_{\text{total}} \leftarrow (W_{\text{total}} \times \lambda) + d$$
  $$W_i \leftarrow (W_i \times \lambda) + d \quad (\text{for contributor } i)$$
- **Mathematical Invariance Across Mixed Hardware**:
  Because $\exp(-(d_1 + d_2)/N) = \exp(-d_1/N) \times \exp(-d_2/N)$, it makes zero difference whether work is submitted as a million tiny shares (e.g. 500 GH/s Bitaxes) or one massive share (e.g. 200 TH/s Antminer S21s).
- **Anti-Domination Guarantee**:
  Since VarDiff targets 1 share per worker per interval, the largest ASIC on the pool cannot submit a share exceeding approximately $\frac{1}{M}$ of the window, making it mathematically impossible for a single ASIC to wipe out smaller contributors.

### 2. `FIFO_WINDOW` (Discrete PPLNS: `--accounting=fifo`)

Classic discrete rectangular sliding window of last $N$ cumulative difficulty (`--window-diff`, default `10000.0`):

- Stores individual share records in a FIFO queue.
- Shares exceeding the cumulative difficulty ceiling are trimmed oldest-first.
- Contributor payouts are strictly proportional to the unexpired shares remaining inside the window.

### 3. `PROPORTIONAL` (Round-Based: `--accounting=prop`)

Round-based proportional accounting per block hunt:

- Accumulates contributor difficulty throughout the current round.
- Upon block discovery (`onBlockFound`), payouts are distributed in direct proportion to work submitted during the round:
  $$\text{Payout}_i = \text{Reward} \times \frac{D_i}{\sum D}$$
- The round counter increments, active round difficulties reset to zero, and a new round begins immediately.

---

## On-Disk State Backup & Restoration

To ensure zero loss of accumulated contributor shares across service restarts, upgrades, or node reboots, `sl-pool` provides persistent on-disk state synchronization via `--state-file <path>`:

1. **Atomic Write Guarantee**:
   State is serialized to `<path>.tmp` with explicit flush and sync before being atomically renamed to `<path>` via POSIX `rename()`, preventing file corruption during power outages or system crashes.
2. **Persistence Triggers**:
   - **On Block Found**: Triggered immediately upon finding a candidate block to permanently commit the found block record and updated round stats.
   - **On Clean Shutdown**: Triggered during `StratumPool::stop()` or SIGINT/SIGTERM daemon shutdown.
3. **Restored State**:
   - Schema version, the accounting mode it was written under, and its window settings. The mode and window values are recorded only; the config file always owns the live values.
   - Cumulative telemetry (`total_shares_accepted`, `total_shares_rejected`, `total_difficulty_accepted`).
   - Complete block discovery history (`blocks_found`: height, hash, finder address, total reward sats, pool fee sats, timestamp).
   - Historical contributor statistics (`contributors`: total difficulty, shares accepted, first/last seen timestamps).
   - The active mode's internal state only (`ema_state` weights, `fifo_state` shares queue, or `prop_state` round number and weights).
4. **Adoption rules**:
   - Same accounting mode: the file loads. A changed `window_multiplier` or `window_total_difficulty` is logged and the state is carried over; a lowered FIFO bound is trimmed immediately on load.
   - Different mode or an unreadable file: the pool refuses to start rather than interpreting one mode's numbers as another's. `--reset-state` moves the file to `<path>.pre-<mode>.<epoch>` and starts empty; renaming or deleting the file by hand works too.
   - The writer's mode can be changed by editing `"mode"` in the file, which adopts it as empty state for that mode.
   - File format version 2 (top level `mode`, `window_multiplier`, `window_total_difficulty`; no nested `config`). Version 1 files still load, taking the mode from `config.mode`.

---

## Reward Division & Payout Rules

Given an upstream `MiningJob` with `available_sats = base_job.unallocatedSats`:

1. **Upstream Fee Preservation & Sanity Check**:
   - Upstream value outputs in `T_up` (such as an upstream node operator fee) are preserved intact; `sl-pool` only divides `base_job.unallocatedSats`.
   - If the upstream server allocated 100% of the block reward (`unallocatedSats == 0` or `< dust_threshold_sats`), `sl-pool` rejects the upstream template and logs an error rather than broadcasting an unpayable job.
2. **Finder Reservation**:
   - Reserves `finder_reward_sats` (default `546` sats) in downstream `MiningJob.unallocatedSats`, leaving `pool_budget_sats = available_sats - finder_reward_sats` for the PPLNS ledger (`V_pool`).
3. **Pool Fee & Proportional Split**:
   - If `pool_fee_percent > 0` and a valid `pool_fee_address` is configured, deducts `pool_fee_sats = floor(pool_budget_sats * pool_fee_percent / 100.0)`.
   - Divides `distributable_sats = pool_budget_sats - pool_fee_sats` across active `scriptPubKey` contributors in proportion to their ledger weight:
     $$\text{share\_sats}_i = \left\lfloor \frac{\text{distributable\_sats} \times W_i}{\sum W} \right\rfloor$$
4. **Dust Pruning & Exact Remainder Conservation**:
   - Any contributor output below `dust_threshold_sats` (`546` sats) is suppressed from `V_pool` (while their shares remain in the ledger until they cross dust threshold).
   - Integer truncation remainders and suppressed sub-dust amounts are folded into the pool fee output if present, or awarded to the **top contributor** (`payouts[0]`) when `pool_fee_percent == 0`, guaranteeing `sum(V_pool) + out_unallocated_sats == available_sats` to the exact satoshi.
5. **Deterministic Output Ordering**:
   - Contributor outputs in `V_pool` are sorted descending by `amount_sats` (tie-broken lexicographically by `scriptPubKey`), followed by the pool fee output, followed by `T_up` (keeping the BIP 141 witness commitment at the highest output index).

### Topology Composition Notes
- **Requires an Open Mode upstream (`unallocatedSats > 0`):** `sl-pool` cannot sit downstream of `sl-sv1-upstream` (or a `sl-server` with `payout=...:100%`), because Closed Mode jobs leave `unallocatedSats == 0` and are rejected by `sl-pool`. If you want pool miners to fail over to an external SV1 pool when your local Bitcoin Core node is unavailable, place `sl-router` **below** `sl-pool` (`sl-server -> sl-pool -> sl-router <- sl-sv1-upstream`) rather than above it.
- **Supports `sl-sv1-listener` downstream:** Stock SV1 ASICs can mine on `sl-pool` through `sl-sv1-listener`. Leave `--payout` unset on `sl-sv1-listener` so each SV1 ASIC's `mining.authorize` address (`bc1q....rig1`) is encoded into `SubmitShare.minerVouts` and credited individually in the PPLNS ledger.

---

## Configuration & CLI Usage

For all `[pool]` INI keys and CLI flags, see [Comprehensive Configuration Guide: §3.3 PPLNS Micro-Pool (`sl-pool`)](../../docs/configuration.md#33-pplns-micro-pool-sl-pool).

```bash
sl-pool \
  --upstream tcp://127.0.0.1:3332 \
  --listen tcp://0.0.0.0:3333 \
  --accounting ema \
  --window-multiplier 720.0 \
  --state-file /var/lib/sl-pool/state.json \
  --fee 1.0 \
  --fee-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
```


