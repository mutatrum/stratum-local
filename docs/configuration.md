# Stratum Local: Comprehensive Configuration Guide

This document provides a complete reference for configuring **Stratum Local** (`sl-server`) and all companion daemons (`sl-router`, `sl-pool`, `sl-tag`, `sl-observer`, `sl-sv1-listener`, and `sl-sv1-upstream`). For end-to-end network diagrams and multi-daemon `sl.conf` examples, see [Deployment Topologies & Network Architectures](topologies.md).

> [!TIP]
> **Which sections do I need?**
> * **Home / Solo Miners:** Configure [`[server]`](#31-core-server-sl-server) (`ipcsocket` + optional `payout=...`), plus [`[observer]`](#35-observability-gateway-sl-observer) for web dashboards or [`[sv1-listener]`](#36-sv1-listener-sl-sv1-listener) for stock SV1 ASICs. You can ignore the rest.
> * **Micro-Pool Operators:** Configure [`[server]`](#31-core-server-sl-server) (omitting `payout`) + [`[pool]`](#33-pplns-micro-pool-sl-pool).
> * **Farm / Warehouse Operators:** Add [`[router]`](#32-multi-upstream-router-sl-router), [`[sv1-upstream]`](#37-sv1-upstream-sl-sv1-upstream), multi-thread `workers`, and [UDP multicast](#udp-multicast-job-distribution-bip-appendix-a1) as needed.

---

## Table of Contents
1. [Configuration Architecture](#1-configuration-architecture)
   - [Command-Line Invocation](#command-line-invocation)
   - [File Format & Syntax](#file-format--syntax)
   - [Search Hierarchy](#search-hierarchy)
   - [Unified vs. Dedicated Configuration Files](#unified-vs-dedicated-configuration-files)
2. [Shared Companion Settings (`[common]`)](#2-shared-companion-settings-common)
3. [Component Configuration Reference](#3-component-configuration-reference)
   - [Core Server (`sl-server`)](#31-core-server-sl-server)
   - [Multi-Upstream Router (`sl-router`)](#32-multi-upstream-router-sl-router)
   - [PPLNS Micro-Pool (`sl-pool`)](#33-pplns-micro-pool-sl-pool)
   - [Coinbase `OP_RETURN` Injector (`sl-tag`)](#34-coinbase-op_return-injector-sl-tag)
   - [Observability Gateway (`sl-observer`)](#35-observability-gateway-sl-observer)
   - [SV1 Listener (`sl-sv1-listener`)](#36-sv1-listener-sl-sv1-listener)
   - [SV1 Upstream (`sl-sv1-upstream`)](#37-sv1-upstream-sl-sv1-upstream)

---

## 1. Configuration Architecture

### Command-Line Invocation
Every daemon can be started directly from the command line without a configuration file:

`sl-server` without any parameters connects to `/run/bitcoind/mining.sock` and listens on `tcp://0.0.0.0:3332`. It leaves
the full block reward in `unallocatedSats` for miners or pools. Pass `--payout <addr[:spec]>` to partially or fully allocate funds in
the template.

### File Format & Syntax
Configuration files use **Bitcoin Core INI-style syntax**:
* Lines starting with `#` or `;` are comments.
* Directives are expressed as `key=value` (whitespace surrounding `=` is ignored).
* Directives placed before any section header belong to the default `[server]` section.
* **Boolean values** accept: `1` / `0`, `true` / `false`, `yes` / `no`, `y` / `n`, `on` / `off`, or bare key (`allowunallocated`) vs. negation (`noallowunallocated`).
* **Section headers** demarcate component configurations: `[server]`, `[common]`, `[observer]`, `[sv1-listener]`, `[sv1-upstream]`, `[router]`, `[pool]`, and `[tag]`.

### Search Hierarchy
When launched without an explicit path, each daemon searches for its dedicated configuration file across all locations before falling back to the unified `sl.conf` (first match wins):
1. **Command-Line Arguments**: Command-line flags always take the highest precedence.
2. **Explicit Flag**: `-c, --config <path>`.
3. **Dedicated Component Config** (for companion daemons): `./sl-<component>.conf`, `~/.sl/sl-<component>.conf`, `/etc/sl/sl-<component>.conf`, then `/etc/sl-<component>.conf`.
4. **Unified Config**: `./sl.conf`, `~/.sl/sl.conf`, `/etc/sl/sl.conf`, then `/etc/sl.conf`.

### Unified vs. Dedicated Configuration Files
* **Unified Mode**: You can manage all daemons inside a single master configuration file (see [docs/topologies.md](topologies.md) for complete examples). Each daemon parses options under its matching section header and inherits options defined in `[common]`.
* **Dedicated Mode**: Alternatively, each service can use its own isolated configuration file (e.g. `sl-observer.conf`). In dedicated files, options can be placed at the top level without a section header.

---

## 2. Shared Companion Settings (`[common]`)

Options specified under `[common]` apply as defaults across all companion services (`sl-router`, `sl-pool`, `sl-tag`, `sl-sv1-listener`, and `sl-sv1-upstream`) unless explicitly overridden in that service's specific section:

| INI Key | CLI Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `magic` | `--magic <name\|hex\|dec>` | Uint32 / Preset | `0xD9B4BEF9` | 4-byte Bitcoin P2P network magic or named preset (`mainnet`: `0xD9B4BEF9`, `testnet4`: `0x283F161C`, `testnet5`: `0x45564946`, `signet`: `0x40CF030A`, `regtest`: `0xDAB5BFFA`). |
| `target_interval` | `--target-interval <sec>` | Float | `10.0` | Target share submission cadence in seconds for dynamic vardiff adjustment. |
| `retarget_interval` | `--retarget-interval <sec>` | Float | `30.0` | Minimum interval (cooldown) between difficulty retargets. |
| `vardiff_trigger` | `--vardiff-trigger <sec>` | Float | `60.0` | Silence window before triggering a vardiff step-down. |
| `min_diff` | `--min-diff <diff>` | Float | `1.0` | Minimum allowed share difficulty floor and valid PoW cutoff. |
| `max_diff` | `--max-diff <diff>` | Float | `1e12` (or `1e15`) | Maximum allowed share difficulty ceiling. |
| `initial_diff` | `--initial-diff <diff>` | Float | `1.0` | Initial difficulty assigned to new workers without declared nominal hashrate. |
| `dampening` | *(INI only)* | Float | `0.50` | Vardiff adjustment dampening factor (limits sharp difficulty oscillations). |
| `timeout` | `--timeout <sec>` | Uint32 | `180` | Downstream client/miner inactivity timeout in seconds. |
| `upstream_timeout` | `--upstream-timeout <sec>` | Uint32 | `90` | Upstream read-silence watchdog timeout in seconds for upstream-connecting components (`0` disables). |
| `identity` | `--identity <str>` | String | *(service default)* | Logical node, pool, or proxy name (populates downstream `serverIdentity` and upstream `userIdentity`; e.g. `sl-server`, `home-node`). Aliases: `server_identity`, `--server-identity`. |
| `server_agent` | `--server-agent <str>` | String | *(service banner)* | Custom server software banner string (e.g. `sl-server/x.y.z`). |
| `user_agent` | `--user-agent <str>` | String | *(service banner)* | Custom upstream client User-Agent string. |
| `graffiti` | `--graffiti <text>` | String | *(none)* | Custom coinbase graffiti tag for open templates (`scriptSigLen == 0`, max `98` bytes). |
| `loglevel` | `--loglevel <level>` | String | `info` | Logging verbosity (`trace`, `debug`, `info`, `warn`, `error`, `off`). |
| `verbose` | `-v, --verbose` | Boolean | `false` | Verbose logging (alias for `--loglevel debug`). |
| `quiet` | `-q, --quiet` | Boolean | `false` | Quiet logging (alias for `--loglevel warn`). |

### Logging Format

Every component writes one timestamped line with a bracketed event tag:

```text
2026-10-29T10:14:48Z [TAG] message
```

Structured events use space-separated `key=value` fields, for example
`[CLIENT REGISTER] conn=4 slot=2 en=02 user=axe01 ...`. Prose messages such as
`[SHUTDOWN] Stopping sl-server...` remain plain text, and a few human-readable
values (hashrate, difficulty, reject reasons) contain spaces. Peer-supplied fields
(`user`, `agent`, `worker`) are escaped (`\n`, `\r`, `\xNN`) and truncated before logging.

`INFO` and `DEBUG` lines go to stdout; `WARN` and `ERROR` lines go to stderr. The bracketed tag names the event rather than the binary, so the same tag means the same thing across components:

| Tag | Meaning |
| :--- | :--- |
| `[STARTUP]` | Startup banner and resolved configuration. |
| `[CONFIG]` | Configuration parsing or validation failure. |
| `[PAYOUT]` | Server payout plan could not be applied to a job. |
| `[NET]` | Listeners, accepts, and transport errors. |
| `[UPSTREAM]` | Upstream connection, registration, target, and disconnect lifecycle. |
| `[CLIENT CONNECT]` / `[CLIENT DISCONNECT]` | Downstream session started or ended. |
| `[CLIENT REGISTER]` / `[CLIENT REGISTER REJECT]` | Downstream registration accepted or rejected. |
| `[CLIENT DISPATCH]` | Message dispatched within a downstream session. |
| `[ROUTE]` | Router upstream selection, session routing, and rebalancing. |
| `[JOB]` | Mining job received, synthesized, or broadcast. |
| `[MINING]` | Periodic miner count, hashrate, and share telemetry. |
| `[VARDIFF]`, `[SHARE ACCEPTED]`, `[SHARE REJECT]` | Difficulty and share events. |
| `[PRE-VALIDATION REJECT]` | Share rejected by consensus pre-validation. |
| `[IPC]`, `[CONSENSUS]`, `[MCAST]` | Bitcoin Core IPC, consensus validation, and multicast. |
| `[WINNING BLOCK]`, `[SOLUTION QUEUE]` | Block found and solution relay. |
| `[FATAL]`, `[SHUTDOWN]` | Unrecoverable failure and clean shutdown. |

Downstream registration shares one core field vocabulary across daemons:

```text
[CLIENT REGISTER] conn=4 slot=2 en=02 user=axe01 agent=ESP-Miner/2.15.0 initial_diff=1.00
```

`sl-server`, `sl-router`, and `sl-pool` also report `nominal=<hashrate>`
or `nominal=dynamic`. The SV1 listener reports the same core fields from
`mining.subscribe`/`mining.authorize`.

Upstream registration reports both the configured peer and the identity returned by it:

```text
[UPSTREAM] Registered: peer=tcp://127.0.0.1:3332 identity=sl-server agent=sl-server/x.y.z magic=0xd9b4bef9 extranonce=01
```

---

## 3. Component Configuration Reference

### 3.1 Core Server (`sl-server`)
Section header: `[server]` (or top-level directives).

`sl-server` is the primary companion daemon interfacing directly with Bitcoin Core's `interfaces::Mining` multiprocess IPC socket.

#### Network & Listeners
* `magic=<hex|dec>` (CLI: `--magic`): Bitcoin network magic. Downstream miners dynamically inherit this value at registration.
* `listen=<endpoint>` (CLI: `-l, --listen <endpoint>`): Listener endpoint, repeatable. Use `tcp://<ip>:<port>` or `unix://<path>`. Default: `tcp://0.0.0.0:3332`. A `tcp://` endpoint without a port uses `3332`; a bare `<ip>:<port>` is accepted as TCP. The first `listen` entry replaces the default.
* `ipcsocket=<path>` (CLI: `--ipcsocket`): Path to Bitcoin Core multiprocess IPC UNIX socket (default: `/run/bitcoind/mining.sock`).

#### Payout Destination Rules & Autonomy
* `payout=<address[:spec]>` (CLI: `--payout`): Payout destination rule, repeatable for multi-party splits. Payout rules totalling 100% select **server-managed payouts** (`unallocatedSats = 0`): the typical home solo setup, where the whole reward goes to your cold storage and miners need no wallet configuration. When `payout` is omitted entirely, `sl-server` uses **miner-managed payouts**, leaving 100% of the block reward in `MiningJob.unallocatedSats` so miners or a downstream micro-pool (`sl-pool`) claim it via `SubmitShare.minerVouts`.
  - `<spec>` omitted or `10000bps` / `100%`: 100% of the block reward to the specified address.
  - `<N>bps`: Basis points (`100bps` = 1.00%).
  - `<N>ppm`: Parts per million (`10000ppm` = 1.00%).
  - `<N>%`: Floating percentage (e.g. `1.5%` = 15000 ppm).
  - `<N>sat`: Fixed satoshi amount (e.g. `50000sat`).
  - *Supported formats*: SegWit v0 (`bc1q...`), Taproot v1 (`bc1p...`), Legacy P2PKH (`1...`), P2SH (`3...`), and Testnet/Regtest prefixes.
* `allowunallocated=<0|1>` (CLI: `--allow-unallocated`): Policy guard against burning block rewards. When `0` (default), `SubmitShare.minerVouts` must claim all of `MiningJob.unallocatedSats` (`claimed == unallocatedSats`). When `1`, shares claiming fewer satoshis than `MiningJob.unallocatedSats` are also accepted.
* `allownonstandardpayouts=<0|1>` (CLI: `--allow-non-standard-payouts`): Permit non-standard miner payout `scriptPubKey`s in `SubmitShare.minerVouts` (default: `0`, standard scripts only).
* `valcachesize=<count>` (CLI: `--val-cache-size`): Maximum number of consensus pre-validated `scriptPubKey`s to retain in the LRU cache (default: `1000`).
* `graffiti=<text>` (CLI: `--graffiti`): Operator graffiti appended to the candidate coinbase template graffiti, after the extranonce space (at most `98` bytes; longer values are rejected at startup). Applies on open templates (`scriptSigLen == 0`). The full tag is never silently truncated; `MiningJob.graffitiBudget` clamps to the remaining worst-case 100-byte `scriptSig` headroom, and shares exceeding the resulting budget or `scriptSig` limit are rejected.

#### Mining Performance & Concurrency
* `workers=<count>` (CLI: `--workers`): Number of worker reactor threads (default: `1`, `0` or `auto` auto-detects hardware concurrency).
* `blockreservedweightmax=<wu>` (CLI: `--block-reserved-weight-max`): Ceiling for the coinbase transaction weight reservation in Weight Units (default: `8000`, min: `2000`, max: `4000000`). Downstream components restate the absolute coinbase weight they need on each `SubmitShare` (`coinbaseWeightNeed`); the server reserves the largest live report plus the 332 WU block-header and transaction-count envelope, clamped to `[2000, blockreservedweightmax]`. A larger report rebuilds the template immediately and a smaller one is adopted at the next scheduled refresh. With no live report the reservation holds 8000 WU (or this ceiling when lower), so set this ceiling high enough for the largest payout set you expect; at the ceiling, excess payouts are folded and a warning is logged. The reservation covers the block header and transaction count as well as the coinbase, so the coinbase ceiling is 332 WU lower. Bitcoin Core 32+ validates Mining IPC template options and no longer clamps them, so the node rejects requests whose reserved weight exceeds its `-blockmaxweight`. The node also refuses to start when its own `-blockmaxweight` is smaller than the requested reservation. Run the node with `-debug=mining` to log template-construction details.
* `versionmask=<hex|dec>` (CLI: `--version-mask`): Allowed block header `nVersion` rolling bits (default: `0x1fffffe0`, BIP 323 bits 5..28). `0x1fffe000` selects the narrower BIP 320 range (bits 13..28). Bits 29..31 (BIP 9 top tag) are rejected. Setting bits 0..4 delegates soft-fork signalling to miners and is intended for solo/private deployments. The value is carried to native downstream components in `MiningJob.versionRollingMask`.
* `templateinterval=<sec>` (CLI: `--template-interval`): Template refresh cadence in seconds (default: `25.0s`, valid range: `5.0..60.0s`, same-tip expiry retention window is `max(120s, 3x)`). Quiet-mempool ticks use lightweight `Mining::getTip()` checks and only perform full `createNewBlock()` rebuilds on tip/reserve changes or every 3rd quiet tick.
* `feethreshold=<sats>` (CLI: `--fee-threshold`): Mempool fee increase in satoshis to trigger an immediate template refresh (default: `50000`, `0` to disable).
* `maxhashrate=<rate>` (CLI: `--max-hashrate <rate>`): Maximum allowed worker hashrate cap (e.g. `5TH`, `500GH`; default: `0` = unlimited).
* *File descriptor limits (`LimitNOFILE`):* Each Stratum Local server automatically caps concurrent connections safely below the process's soft `RLIMIT_NOFILE` limit (`rlim_cur - 128`, up to `65536`) to prevent `EMFILE` listener exhaustion. With `workers` above 1 the cap is split evenly across the workers, and in `sld` across components with external listeners. The cap keeps the daemon alive but does not stop one client from holding every slot with idle connections (each is dropped after the handshake timeout); put a per-source connection limit in front of a public endpoint. For large fleets or public endpoints (above ~900 connections), set `LimitNOFILE=65536` in your systemd unit (as in `config/sl-server.service`) or raise `ulimit -n`.

#### UDP Multicast Job Distribution (BIP Appendix A.1)
*Audience: Warehouse or large-LAN deployments fanning out templates to many miners on one subnet; home setups with a few miners can leave multicast disabled.*
* `mcast=<0|1>` (CLI: `--mcast`, `--no-mcast`): Enable UDP multicast job broadcasts (default: `0`).
* `mcastgroup=<ip[:port]>` (CLI: `--mcast-group`): Multicast group IP and port (default: `239.255.33.32:3332`).
* `mcastttl=<ttl>` (CLI: `--mcast-ttl`): Multicast time-to-live datagram hop count (default: `1`).

> [!NOTE]
> HTTP, REST polling (`/job.json`, `/status`), Prometheus metrics (`/metrics`), and WebSocket streaming (`/ws/capnp`, `/ws/json`) are handled exclusively by the companion gateway daemon [sl-observer](#35-observability-gateway-sl-observer), keeping `sl-server` free of web server dependencies.

---

### 3.2 Multi-Upstream Router (`sl-router`)
Section header: `[router]`. *Audience: Home miners adding backup-node or pool failover, and farm/warehouse operators running multi-node HA or weighted job-stream rotation.*

`sl-router` maintains connections to multiple upstreams (for example your home node, a backup node, and a pool bridge) and picks one active upstream for all connected miners according to a selectable mode.

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `listen` | `-l, --listen <uri>` | *(required)* | Downstream listener endpoint (`tcp://` or `unix://`), repeatable. Give a `tcp://` endpoint for miners and a `unix://` endpoint for local companions such as `sl-observer`. |
| `upstream` | `-u, --upstream <spec>` | *(required, repeatable)* | Upstream endpoint in priority order, optionally followed by `weight=<n>` (`tcp://`, `unix://`, or `stratum-local+tls://`). |
| *(inline on `upstream`)* | `--weight <n>` | `1.0` | Weight for the preceding CLI `--upstream` (must be `> 0`). In INI files, attach inline as `upstream=<uri> weight=<n>` (standalone `weight=` is rejected). |
| `select` | `-s, --select <mode>` | `priority` | Selection mode: `priority` or `reward`. |
| `min-network-diff` | `--min-network-diff <d>` | `0` *(disabled)* | Minimum job network difficulty floor (from `nbits`). Jobs below this floor are treated as off-chain and skipped, failing over to the next healthy upstream. Useful against mixed-chain FPPS pools on cold start. |
| `chain-guard` | `--chain-guard`, `--no-chain-guard` | `true` | Automatically reject jobs whose network difficulty drops more than 4x below the observed reference difficulty (Bitcoin's single-retarget consensus limit) and fail over to the next healthy upstream while keeping the connection open for automatic recovery. Exempts Testnet4 and Testnet5 (20-minute min-diff blocks). |
| `graffiti` | `--graffiti <text>` | *(none)* | Router-level tag appended to template graffiti on open templates (`scriptSigLen == 0`). |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity. |

**Modes:**
* `priority`: Maintains active connections with all upstreams. Routes to the highest-priority connected upstream and switches instantly on disconnect or higher-priority reconnect.
* `reward`: Concurrently watches all upstreams, follows whichever node announces a new block height first, and selects the highest fee reward (`totalSats`) among templates matching the active tip (`prevHash`).
* `weighted`: Selected automatically when any upstream carries a weight. Keeps all sessions on one active upstream and rotates the active job stream between connected upstreams as share work is delivered. A deficit ledger tracks how far each upstream is behind its weighted share of delivered work. The router switches right after an owed upstream delivers a new job, or when a share lands while an owed upstream holds a fresh job; there is no rotation timer. The long-run work ratio matches the weights, and every client always receives the same job, so job delivery stays multicast-identical. Deficits are capped at ten minutes of current mean work across all miners, so an upstream returning from a long outage catches up in bounded time instead of claiming hours of backlog.

`select=reward` cannot be combined with weights.

**Upstream Syntax:**
* `upstream=tcp://node-a.local:3332 weight=70`: Relative weight for weighted rotation.
* `upstream=unix:///run/sl/sl.sock`: Plain upstream with weight 1.0.
* `upstream=stratum-local+tls://remote.mining.example.com:4332`: Outbound TLS upstream (requires building with `-DENABLE_TLS=ON`; builds without it accept `tls://` endpoints at parse time and fail connection with an explicit `"TLS disabled in this build"` error).

When the active upstream disconnects, all connected miners move to a healthy upstream and receive its current job without reconnecting. The router's downstream vardiff owns each miner's target; targets are not forwarded when the miners move.

---

### 3.3 PPLNS Micro-Pool (`sl-pool`)
Section header: `[pool]`. *Audience: Community / micro-pool operators pooling hashrate across multiple contributors; solo miners do not need `sl-pool`.*

`sl-pool` is an accountless, non-custodial PPLNS micro-pool coordinator settling payouts directly on-chain within candidate block coinbase outputs.

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `upstream` | `-u, --upstream <uri>` | *(required)* | Upstream template provider endpoint (`tcp://` or `unix://`). |
| `listen` | `-l, --listen <uri>` | *(required)* | Downstream listener endpoint for miners and proxies. |
| `accounting` | `--accounting <mode>` | `ema` | Reward accounting engine: `ema` (continuous work-decay), `fifo` (discrete window), `prop` (round-based). |
| `window_multiplier` | `--window-multiplier <m>` | `720.0` | Auto-scaling EMA window depth in share intervals ($N = M \times \sum D_{\text{clients}}$). |
| `window_diff` | `--window-diff <diff>` | `10000.0` | Discrete FIFO sliding window cumulative difficulty capacity $N$. |
| `state_file` | `--state-file <path>` | *(none)* | Path for atomic on-disk JSON state persistence (saved every 60s when dirty, on block found, and on clean shutdown). Refused at startup when the file was written by another accounting mode or is unreadable. |
| *(CLI only)* | `--reset-state` | *(off)* | Command-line only. Move a mismatched or unreadable state file to `<path>.pre-<mode>.<epoch>` and start with an empty ledger. |
| `fee` | `--fee <percent>` | `0.0` | Pool fee percentage deducted from available unallocated satoshis. |
| `fee_address` | `--fee-address <addr>` | *(none)* | Bitcoin address for pool fee output (Bech32/Bech32m/Base58). |
| `fallback_address` | `--fallback-address <addr>`| *(none)* | Optional payout address for 100% coinbase reward on cold start. |
| `allow_non_standard_payouts` | `--allow-non-standard-payouts` | `false` | Permit non-standard miner payout `scriptPubKey`s in `SubmitShare.minerVouts`. |
| `allow_multi_output_shares` | `--allow-multi-output-shares` | `false` | Allow multiple/`OP_RETURN` outputs in `SubmitShare.minerVouts`, unallocated sats, and unclamped downstream `coinbaseWeightNeed` (for trusted multi-output splits, `sl-tag`, or nested sub-pools). When `false`, shares must contain a single spendable output allocating all `unallocatedSats` and `coinbaseWeightNeed` is clamped to actual share weight so coinbase reserve growth stays PoW-bounded. |
| `graffiti` | `--graffiti <text>` | *(none)* | Pool-level tag appended to template graffiti on open templates (`scriptSigLen == 0`). |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity. |

---

### 3.4 Coinbase `OP_RETURN` Injector (`sl-tag`)
Section header: `[tag]`.

`sl-tag` is a lightweight demonstration intermediary that prepends 0-satoshi `OP_RETURN` outputs to `templateVouts` (`V_miner || V_tag || T_up`) with zero Merkle recalculation.

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `upstream` | `-u, --upstream <uri>` | *(required)* | Upstream template provider endpoint (`tcp://` or `unix://`). |
| `listen` | `-l, --listen <uri>` | *(required)* | Downstream listener endpoint for miners and proxies. |
| `text` | `-t, --text <utf8>` | *(none)* | Static UTF-8 `OP_RETURN` payload (repeatable; ≤ 80 bytes standard). |
| `hex` | `-x, --hex <hex>` | *(none)* | Static raw hex `OP_RETURN` payload (repeatable; optional `0x` prefix). |
| `file` | `-f, --file <path>` | *(none)* | Watched file with dynamic payloads (one per line; prefix `hex:` for binary; `#` comments ignored). |
| `poll_interval_ms` | `--poll-interval-ms <ms>` | `1000` | Poll interval in milliseconds for `file` updates (`50`–`3600000`). |
| `allow_non_standard_payouts` | `--allow-non-standard-payouts` | `false` | Permit `OP_RETURN` scripts larger than 83 bytes. |
| `graffiti` | `--graffiti <text>` | *(none)* | Optional coinbase `scriptSig` graffiti tag on open templates (`scriptSigLen == 0`). |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity. |

---

### 3.5 Observability Gateway (`sl-observer`)
Section header: `[observer]`.

`sl-observer` exposes the embedded web dashboard (`/`), JSON and binary WebSocket (`/ws/capnp`, `/ws/json`), REST (`/job.json`), status (`/status`), and Prometheus metrics (`/metrics`).

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `upstream` | `-u, --upstream <endpoint>` | *(required)* | Upstream `sl-server` endpoint (TCP host:port or `unix:///...`). |
| `listen` | `--listen <endpoint>` | `tcp://0.0.0.0:8080` | HTTP / WebSocket listener endpoint (`tcp://` or `unix://`). |
| `acceptshares` | `--accept-shares` | `false` | Accept shares over WebSocket (default: broadcast-only). |
| `allowedorigins` | `--allowed-origins <list>` | *(empty)* | Comma-separated allowed HTTP origins for CSWSH protection. |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`). |

---

### 3.6 SV1 Listener (`sl-sv1-listener`)
Section header: `[sv1-listener]`.

`sl-sv1-listener` connects legacy Stratum V1 miners (ASICs, Bitaxe, ESP32) to an upstream `sl-server`.

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `upstream` | `--upstream <endpoint>` | *(required)* | Upstream `sl-server` endpoint (TCP or `unix:///...`). |
| `listen` | `--listen <endpoint>` | `tcp://0.0.0.0:3333` | Downstream listener for legacy SV1 ASIC hardware. |
| `payout` | `--payout <address>` | *(worker address)* | Lock all SV1 payouts to this address (default: derived from SV1 worker username when `unallocatedSats > 0`). |
| `extranonce2size` | `--extranonce2-size <bytes>` | `2` | Extranonce2 length in bytes allocated to SV1 miners (`2` or `4`). |
| `versionmask` | `--version-mask <mask>` | `0x1fffffe0` | Fallback rolling mask advertised in `mining.configure` before the first upstream job arrives. Once a job is known, its `versionRollingMask` takes precedence. If a later job changes the mask, the listener pushes `mining.set_version_mask`, intersected with the client's requested mask. |
| `initial_diff` | `--initial-diff <diff>` | `1024.0` | Initial share difficulty assigned to SV1 workers. |
| `graffiti` | `--graffiti <text>` | *(none)* | Custom operator/miner tag injected into candidate coinbase scriptSig on open templates (`scriptSigLen == 0`). It occupies the miner graffiti slot, after any template graffiti. |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity. |

---

### 3.7 SV1 Upstream (`sl-sv1-upstream`)
Section header: `[sv1-upstream]`.

`sl-sv1-upstream` connects native Stratum Local miners to legacy external Stratum V1 mining pools.

| INI Key | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `upstream` | `--upstream <uri>` | `127.0.0.1:3333` | Upstream legacy SV1 pool endpoint (e.g. `stratum+tcp://pool:3333`). |
| `listen` | `--listen <endpoint>` | *(required)* | Downstream listener for Stratum Local miners. |
| `user` | `--user <username>` | `proxy_worker` | Upstream pool username / worker identifier. |
| `pass` | `--pass <password>` | `x` | Upstream pool worker password. |
| `versionmask` | `--version-mask <mask>` | `0x1fffffe0` | Rolling mask requested during the upstream's `mining.configure` handshake. The pool's response is intersected with this value; if the pool does not negotiate, this value is used as-is. The result is set on downstream `MiningJob.versionRollingMask`. |
| `loglevel` | `--loglevel <level>` | `info` | Log verbosity. |

> [!NOTE]
> `sl-sv1-upstream` connects upstream to legacy SV1 mining pools that dictate rigid Closed Mode (`scriptSigLen > 0`) coinbase chunks (`coinb1`/`coinb2`). The legacy Stratum V1 protocol provides no mechanism for miner-supplied graffiti, and altering coinbase bytes would invalidate the upstream pool's Merkle root. Therefore, `sl-sv1-upstream` does not support custom `graffiti`.
