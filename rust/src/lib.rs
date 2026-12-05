// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Zero-allocation `#![no_std]` protocol library for **Stratum Local**.
//!
//! Implements single-segment unpacked Cap'n Proto wire framing (`stratum.capnp`),
//! candidate legacy coinbase streaming and weight budget helpers, and Section 4.2
//! high-bit extranonce prefix slicing with zero dependencies by default.
//!
//! Optional Cargo features:
//! - `sha2`: `compute_merkle_root`, `header_hash`, `double_sha256`
//! - `address`: zero-allocation Bitcoin address to `scriptPubKey` decoding
//! - `embedded-io-async`: cancellation-safe [`FrameBuffer`]
//! - `defmt`: `defmt::Format` derives on status and error enums

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

#[cfg(feature = "address")]
pub mod address;
pub mod coinbase;
pub mod prefix_slicer;
pub mod wire;

/// Default Direct Framed TCP port for `stratum-local://`.
pub const DEFAULT_PORT: u16 = 3332;

/// Default TLS-encapsulated TCP port for `stratum-local+tls://`.
pub const DEFAULT_TLS_PORT: u16 = 4332;

/// Bitcoin mainnet P2P message start (wire `F9 BE B4 D9`, LE `u32`).
pub const MAINNET_MAGIC: u32 = 0xD9B4_BEF9;

/// Bitcoin testnet4 P2P message start (wire `1C 16 3F 28`, LE `u32`).
pub const TESTNET4_MAGIC: u32 = 0x283F_161C;

/// Bitcoin testnet5 P2P message start (BIP 95 `"FIVE"`, wire `46 49 56 45`, LE `u32`).
pub const TESTNET5_MAGIC: u32 = 0x4556_4946;

/// Bitcoin signet P2P message start (wire `0A 03 CF 40`, LE `u32`).
pub const SIGNET_MAGIC: u32 = 0x40CF_030A;

/// Bitcoin regtest P2P message start (wire `FA BF B5 DA`, LE `u32`).
pub const REGTEST_MAGIC: u32 = 0xDAB5_BFFA;

#[cfg(feature = "address")]
pub use crate::address::{AddressError, decode_script_pubkey};
#[cfg(feature = "sha2")]
pub use crate::coinbase::{MerkleResult, compute_merkle_root, double_sha256, header_hash};
pub use crate::coinbase::{
    CoinbaseParts, MAX_COINBASE_WEIGHT_NEED, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPT_PUBKEY_LEN,
    MAX_SCRIPTSIG_LEN, MAX_TXOUT_LEN, MIN_SCRIPTSIG_LEN, WITNESS_RESERVED_WEIGHT,
    WITNESS_SCALE_FACTOR, build_block_header, build_txout, check_target, coinbase_weight_need,
    compact_size_len, read_compact_size, stream_legacy_coinbase, validate_template_vouts,
    vout_compact_size_delta, write_compact_size,
};
pub use crate::prefix_slicer::{
    MAX_PREFIX_LEN, MAX_SLOT_ID, TIER0_LIMIT, TIER1_LIMIT, TIER2_LIMIT, decode_slot, encode_slot,
    is_valid_prefix, prefix_len, slot_encoded_len,
};
#[cfg(feature = "embedded-io-async")]
pub use crate::wire::{FrameBuffer, FrameError};
pub use crate::wire::{
    DISC_MINING_JOB, DISC_REGISTER_REQUEST, DISC_REGISTER_RESPONSE, DISC_SET_TARGET,
    DISC_SHARE_RESPONSE, DISC_SUBMIT_SHARE, DecodeError, EncodeError, MAX_FRAME_SIZE,
    MAX_MERKLE_PATH_LEN, MAX_MINER_GRAFFITI_LEN, MAX_REASON_LEN, MAX_SERVER_AGENT_LEN,
    MAX_SERVER_IDENTITY_LEN, MAX_SESSION_EXTRANONCE_LEN, MAX_USER_AGENT_LEN,
    MAX_USER_IDENTITY_LEN, MiningJob, RegisterRequest, RegisterResponse, RegisterStatus, SetTarget,
    ShareResponse, ShareStatus, StratumMessage, SubmitShare, WORD_BYTES, decode_frame,
    decode_payload, encode_frame, encode_payload, expected_merkle_depth, parse_frame_len,
};
