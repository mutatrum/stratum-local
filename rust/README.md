# `stratum-local` Rust Crate

Zero-allocation `#![no_std]` protocol library for **Stratum Local** ([BIP: Stratum Local](../spec/bip-stratum-local.md)), targeting embedded mining firmware (ESP32, ARM Cortex-M, bare-metal ASIC control boards) as well as host-side Rust clients and tools.

- `#![no_std]` with zero heap allocation (`alloc` is not required).
- `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used)]`.
- Zero mandatory dependencies with default features (`default = []`).
- Verified against the normative wire, coinbase, Merkle, block header, and High-Bit prefix-slicing vectors in [`spec/bip-stratum-local/test-vectors.md`](../spec/bip-stratum-local/test-vectors.md).

## Modules

| Module | Purpose |
| :--- | :--- |
| `wire::capnp` | Minimal bounds-checked single-segment unpacked Cap'n Proto reader and writer. |
| `wire::messages` | Typed `StratumMessage` codec (`RegisterRequest`, `RegisterResponse`, `MiningJob`, `SubmitShare`, `ShareResponse`, `SetTarget`), `parse_frame_len`, `decode_frame`, `encode_frame`, and Appendix B.1 / Section 1.1 validation. |
| `wire::frame_buffer` | Cancellation-safe static `FrameBuffer<N>` for `embedded-io-async` streams (behind the `embedded-io-async` feature). |
| `coinbase` | Streaming legacy coinbase serialization (`stream_legacy_coinbase`), `CompactSize` helpers, `TxOut` builder and `templateVouts` validator, BIP 141 `coinbaseWeightNeed` calculation, 80-byte block header assembly, little-endian PoW `check_target`, and optional `SHA256d` Merkle root folding (`sha2` feature). |
| `prefix_slicer` | Section 4.2 self-describing High-Bit extranonce prefix encoding and decoding (`encode_slot`, `decode_slot`, `prefix_len`, `is_valid_prefix`). |
| `address` | Zero-allocation Bitcoin address to `scriptPubKey` decoder supporting Base58Check (P2PKH, P2SH) and Bech32/Bech32m (P2WPKH, P2WSH, P2TR, and witness v2..=16) for mainnet, testnet/signet, and regtest (behind the `address` feature). |

## Cargo Features

| Feature | Dependencies | Adds |
| :--- | :--- | :--- |
| *(default)* | None | Wire codec, `coinbase` streaming & budget helpers, `check_target`, `prefix_slicer`, network magic constants (`MAINNET_MAGIC`, `TESTNET4_MAGIC`, `TESTNET5_MAGIC`, `SIGNET_MAGIC`, `REGTEST_MAGIC`). |
| `sha2` | `sha2` (`no_std`) | `double_sha256`, `header_hash`, `compute_merkle_root`, `MerkleResult`. |
| `address` | `bs58` (`no_std`), `sha2` | `decode_script_pubkey`, `AddressError`. |
| `embedded-io-async` | `embedded-io-async` | Cancellation-safe `FrameBuffer<N>` and `FrameError`. |
| `defmt` | `defmt` | `defmt::Format` derives on status and error enums. |

## Usage

Add the crate to `Cargo.toml` (enabling only the features you need):

```toml
[dependencies]
stratum-local = { path = "rust", features = ["sha2", "address", "embedded-io-async"] }
```

### Decoding a Frame & Streaming a Candidate Coinbase

```rust,no_run
use stratum_local::{
    CoinbaseParts, StratumMessage, build_block_header, check_target, coinbase_weight_need,
    compute_merkle_root, decode_frame, header_hash,
};

fn handle_frame(frame: &[u8], session_extranonce: &[u8], target: &[u8; 32]) {
    if let Ok(StratumMessage::MiningJob(job)) = decode_frame(frame) {
        let parts = CoinbaseParts {
            coinbase_version: job.coinbase_version,
            coinbase_sequence: job.coinbase_sequence,
            coinbase_lock_time: job.coinbase_lock_time,
            script_sig_head: job.script_sig_head,
            miner_extranonce: session_extranonce,
            template_graffiti: job.template_graffiti,
            miner_graffiti: &[],
            script_sig_tail: job.script_sig_tail,
            miner_vout_count: 0,
            miner_vouts: &[],
            template_vout_count: job.template_vout_count,
            template_vouts: job.template_vouts,
            merkle_path: job.merkle_path,
        };

        let merkle = compute_merkle_root(&parts);
        let _weight_need = coinbase_weight_need(merkle.legacy_tx_len);
        let header = build_block_header(
            job.version,
            job.prev_hash,
            &merkle.merkle_root,
            job.ntime,
            job.nbits,
            0,
        );
        let digest = header_hash(&header);
        let _meets_target = check_target(&digest, target);
    }
}
```

## Building & Testing

```bash
# Run all normative vector tests with every optional feature enabled
cargo test --manifest-path rust/Cargo.toml --all-features

# Verify zero-dependency no_std core build and tests
cargo test --manifest-path rust/Cargo.toml --no-default-features

# Lint with Clippy (pedantic + deny unwrap_used)
cargo clippy --manifest-path rust/Cargo.toml --all-targets --all-features -- -D warnings
```

## License

Dual-licensed under `BSD-2-Clause OR CC0-1.0`.
