// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Zero-allocation Bitcoin address to `scriptPubKey` decoder.
//!
//! Supports `Base58Check` (P2PKH, P2SH) and `SegWit` Bech32 / Bech32m
//! (P2WPKH, P2WSH, P2TR, and future witness versions 2..=16) for
//! mainnet (`bc`), testnet/signet (`tb`), and regtest (`bcrt`).

use core::fmt;

use sha2::{Digest, Sha256};

use crate::coinbase::MAX_SCRIPT_PUBKEY_LEN;

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xA9;
const OP_CHECKSIG: u8 = 0xAC;

const P2PKH_MAINNET_VER: u8 = 0x00;
const P2PKH_TESTNET_VER: u8 = 0x6F;
const P2SH_MAINNET_VER: u8 = 0x05;
const P2SH_TESTNET_VER: u8 = 0xC4;

const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2BC8_30A3;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Why [`decode_script_pubkey`] rejected an address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AddressError {
    /// Address is empty, malformed, or not valid ASCII.
    InvalidFormat,
    /// `Base58Check` or Bech32/Bech32m checksum failed.
    BadChecksum,
    /// Unsupported version byte, HRP, or witness program length.
    Unsupported,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid Bitcoin address format"),
            Self::BadChecksum => f.write_str("invalid Bitcoin address checksum"),
            Self::Unsupported => f.write_str("unsupported Bitcoin address type"),
        }
    }
}

impl core::error::Error for AddressError {}

/// Decode a Bitcoin payout address into its raw `scriptPubKey` bytes, writing
/// them into `out[..len]` and returning `len`.
///
/// # Errors
///
/// Returns [`AddressError`] when the address syntax, checksum, version,
/// or witness program length is invalid.
pub fn decode_script_pubkey(
    address: &str,
    out: &mut [u8; MAX_SCRIPT_PUBKEY_LEN],
) -> Result<usize, AddressError> {
    let trimmed = address.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return Err(AddressError::InvalidFormat);
    }

    if is_segwit_prefix(trimmed) {
        decode_bech32_address(trimmed, out)
    } else {
        decode_base58_address(trimmed, out)
    }
}

fn is_segwit_prefix(addr: &str) -> bool {
    let b = addr.as_bytes();
    if b.len() >= 5
        && b[0].eq_ignore_ascii_case(&b'b')
        && b[1].eq_ignore_ascii_case(&b'c')
        && b[2].eq_ignore_ascii_case(&b'r')
        && b[3].eq_ignore_ascii_case(&b't')
        && b[4] == b'1'
    {
        return true;
    }
    b.len() >= 3
        && ((b[0].eq_ignore_ascii_case(&b'b') && b[1].eq_ignore_ascii_case(&b'c'))
            || (b[0].eq_ignore_ascii_case(&b't') && b[1].eq_ignore_ascii_case(&b'b')))
        && b[2] == b'1'
}

fn decode_base58_address(
    addr: &str,
    out: &mut [u8; MAX_SCRIPT_PUBKEY_LEN],
) -> Result<usize, AddressError> {
    let mut raw = [0u8; 32];
    let len = bs58::decode(addr)
        .onto(&mut raw[..])
        .map_err(|_| AddressError::InvalidFormat)?;
    if len != 25 {
        return Err(AddressError::InvalidFormat);
    }

    let first = Sha256::digest(&raw[..21]);
    let second = Sha256::digest(first);
    if second[..4] != raw[21..25] {
        return Err(AddressError::BadChecksum);
    }

    match raw[0] {
        P2PKH_MAINNET_VER | P2PKH_TESTNET_VER => {
            out[0] = OP_DUP;
            out[1] = OP_HASH160;
            out[2] = 20;
            out[3..23].copy_from_slice(&raw[1..21]);
            out[23] = OP_EQUALVERIFY;
            out[24] = OP_CHECKSIG;
            Ok(25)
        }
        P2SH_MAINNET_VER | P2SH_TESTNET_VER => {
            out[0] = OP_HASH160;
            out[1] = 20;
            out[2..22].copy_from_slice(&raw[1..21]);
            out[22] = OP_EQUAL;
            Ok(23)
        }
        _ => Err(AddressError::Unsupported),
    }
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3B6A_57B2,
        0x2650_8E6D,
        0x1EA1_19FA,
        0x3D42_33DD,
        0x2A14_62B3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01FF_FFFF) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn decode_bech32_char(c: u8) -> Option<u8> {
    let lower = c.to_ascii_lowercase();
    BECH32_CHARSET
        .iter()
        .position(|&ch| ch == lower)
        .and_then(|pos| u8::try_from(pos).ok())
}

fn convert_5bit_to_8bit(payload5: &[u8], program: &mut [u8; 40]) -> Result<usize, AddressError> {
    let mut prog_len = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &v in payload5 {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if prog_len >= program.len() {
                return Err(AddressError::Unsupported);
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                program[prog_len] = ((acc >> bits) & 0xFF) as u8;
            }
            prog_len += 1;
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xFF) != 0 {
        return Err(AddressError::InvalidFormat);
    }
    Ok(prog_len)
}

fn decode_bech32_address(
    addr: &str,
    out: &mut [u8; MAX_SCRIPT_PUBKEY_LEN],
) -> Result<usize, AddressError> {
    let bytes = addr.as_bytes();
    if bytes.len() > 90 {
        return Err(AddressError::InvalidFormat);
    }

    // BIP 173 forbids mixed case.
    let mut has_lower = false;
    let mut has_upper = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(AddressError::InvalidFormat);
    }

    let sep = bytes
        .iter()
        .rposition(|&b| b == b'1')
        .ok_or(AddressError::InvalidFormat)?;
    let hrp = &bytes[..sep];
    let data_part = &bytes[sep + 1..];
    let valid_hrp = hrp.eq_ignore_ascii_case(b"bc")
        || hrp.eq_ignore_ascii_case(b"tb")
        || hrp.eq_ignore_ascii_case(b"bcrt");
    if !valid_hrp || data_part.len() < 7 {
        return Err(AddressError::InvalidFormat);
    }

    // Expand HRP + decode 5-bit data values into static stack buffers.
    // Max polymod input length: 4*2 + 1 + 85 = 94 bytes (fits in 128).
    let mut polymod_input = [0u8; 128];
    let mut pm_len = 0usize;
    for &b in hrp {
        polymod_input[pm_len] = b.to_ascii_lowercase() >> 5;
        pm_len += 1;
    }
    polymod_input[pm_len] = 0;
    pm_len += 1;
    for &b in hrp {
        polymod_input[pm_len] = b.to_ascii_lowercase() & 0x1F;
        pm_len += 1;
    }

    let mut data5 = [0u8; 90];
    let mut d5_len = 0usize;
    for &b in data_part {
        let v = decode_bech32_char(b).ok_or(AddressError::InvalidFormat)?;
        data5[d5_len] = v;
        d5_len += 1;
        polymod_input[pm_len] = v;
        pm_len += 1;
    }

    let residue = bech32_polymod(&polymod_input[..pm_len]);
    let witness_version = data5[0];
    if witness_version > 16 {
        return Err(AddressError::Unsupported);
    }

    let expected_const = if witness_version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if residue != expected_const {
        return Err(AddressError::BadChecksum);
    }

    let mut program = [0u8; 40];
    let prog_len = convert_5bit_to_8bit(&data5[1..d5_len - 6], &mut program)?;

    // BIP 141 / BIP 341 witness program length rules.
    if !(2..=40).contains(&prog_len) {
        return Err(AddressError::Unsupported);
    }
    if witness_version == 0 && prog_len != 20 && prog_len != 32 {
        return Err(AddressError::Unsupported);
    }
    if witness_version == 1 && prog_len != 32 {
        return Err(AddressError::Unsupported);
    }

    let version_op = if witness_version == 0 {
        OP_0
    } else {
        OP_1 + (witness_version - 1)
    };
    let prog_len_u8 = u8::try_from(prog_len).map_err(|_| AddressError::Unsupported)?;
    out[0] = version_op;
    out[1] = prog_len_u8;
    out[2..2 + prog_len].copy_from_slice(&program[..prog_len]);
    Ok(2 + prog_len)
}
