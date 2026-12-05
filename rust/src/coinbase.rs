// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Candidate legacy coinbase assembly, budget checks, and Merkle root
//! derivation per Sections 3.1, 3.4, 3.5, and 4.3 of the Stratum Local
//! specification.

#[cfg(feature = "sha2")]
use sha2::{Digest, Sha256};

/// Maximum `scriptPubKey` length produced by standard Bitcoin payout addresses
/// (witness v0..=16 with a 40-byte program is 42 bytes).
pub const MAX_SCRIPT_PUBKEY_LEN: usize = 42;

/// Maximum serialized `TxOut` length for a standard single miner payout output:
/// 8-byte value + 1-byte `CompactSize` length + `scriptPubKey`.
pub const MAX_TXOUT_LEN: usize = 8 + 1 + MAX_SCRIPT_PUBKEY_LEN;

/// BIP 141 non-witness byte weight multiplier.
pub const WITNESS_SCALE_FACTOR: usize = 4;

/// Witness overhead added to a legacy coinbase transaction weight:
/// marker (1) + flag (1) + witness stack count (1) + item len (1) +
/// 32-byte witness reserved value = 36 WU.
pub const WITNESS_RESERVED_WEIGHT: usize = 36;

/// Consensus ceiling on coinbase `scriptSig` byte length.
pub const MAX_SCRIPTSIG_LEN: usize = 100;

/// Consensus floor on coinbase `scriptSig` byte length.
pub const MIN_SCRIPTSIG_LEN: usize = 2;

/// Maximum length of `SubmitShare.minerExtranonce` (Appendix B.1).
pub const MAX_MINER_EXTRANONCE_LEN: usize = 16;

/// Maximum `SubmitShare.coinbaseWeightNeed` (Appendix B.1).
pub const MAX_COINBASE_WEIGHT_NEED: u32 = 4_000_000;

/// Byte length of a Bitcoin `CompactSize` integer.
#[must_use]
pub const fn compact_size_len(value: u64) -> usize {
    if value < 253 {
        1
    } else if value <= 0xFFFF {
        3
    } else if value <= 0xFFFF_FFFF {
        5
    } else {
        9
    }
}

/// Encode `value` as Bitcoin `CompactSize` into `out`, returning bytes written.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn write_compact_size(value: u64, out: &mut [u8; 9]) -> usize {
    if value < 253 {
        out[0] = value as u8;
        1
    } else if value <= 0xFFFF {
        out[0] = 0xFD;
        let bytes = (value as u16).to_le_bytes();
        out[1..3].copy_from_slice(&bytes);
        3
    } else if value <= 0xFFFF_FFFF {
        out[0] = 0xFE;
        let bytes = (value as u32).to_le_bytes();
        out[1..5].copy_from_slice(&bytes);
        5
    } else {
        out[0] = 0xFF;
        let bytes = value.to_le_bytes();
        out[1..9].copy_from_slice(&bytes);
        9
    }
}

/// Decode a canonical Bitcoin `CompactSize` at `*offset`, advancing `*offset`.
///
/// Returns `None` on truncation or non-minimal encoding.
pub fn read_compact_size(buf: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *buf.get(*offset)?;
    *offset = offset.checked_add(1)?;
    match first {
        0..=252 => Some(u64::from(first)),
        0xFD => {
            let end = offset.checked_add(2)?;
            let slice: [u8; 2] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u16::from_le_bytes(slice);
            (val >= 253).then_some(u64::from(val))
        }
        0xFE => {
            let end = offset.checked_add(4)?;
            let slice: [u8; 4] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u32::from_le_bytes(slice);
            (val > 0xFFFF).then_some(u64::from(val))
        }
        0xFF => {
            let end = offset.checked_add(8)?;
            let slice: [u8; 8] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u64::from_le_bytes(slice);
            (val > 0xFFFF_FFFF).then_some(val)
        }
    }
}

/// Validate that `template_vouts` contains exactly `vout_count` well-formed
/// serialized `TxOut` records with no trailing bytes, returning the sum of
/// their `nValue` fields in satoshis.
///
/// Returns `None` on structural mismatch or satoshi overflow.
#[must_use]
pub fn validate_template_vouts(template_vouts: &[u8], vout_count: u16) -> Option<u64> {
    if template_vouts.is_empty() || vout_count == 0 {
        return None;
    }
    let mut offset = 0usize;
    let mut total = 0u64;
    for _ in 0..vout_count {
        let val_end = offset.checked_add(8)?;
        let value_bytes: [u8; 8] = template_vouts.get(offset..val_end)?.try_into().ok()?;
        offset = val_end;
        let value = u64::from_le_bytes(value_bytes);
        total = total.checked_add(value)?;

        let script_len = read_compact_size(template_vouts, &mut offset)?;
        let script_len = usize::try_from(script_len).ok()?;
        if template_vouts.len().checked_sub(offset)? < script_len {
            return None;
        }
        offset = offset.checked_add(script_len)?;
    }
    (offset == template_vouts.len()).then_some(total)
}

/// Serialize one Bitcoin `TxOut` paying `sats` to `script_pubkey` into `out`.
///
/// Returns the number of bytes written, or `None` if `script_pubkey` is empty
/// or `out` is too small.
#[must_use]
pub fn build_txout(sats: u64, script_pubkey: &[u8], out: &mut [u8]) -> Option<usize> {
    if script_pubkey.is_empty() {
        return None;
    }
    let mut cs_buf = [0u8; 9];
    let cs_len = write_compact_size(script_pubkey.len() as u64, &mut cs_buf);
    let total_len = 8usize.checked_add(cs_len)?.checked_add(script_pubkey.len())?;
    let dest = out.get_mut(..total_len)?;
    dest[0..8].copy_from_slice(&sats.to_le_bytes());
    dest[8..8 + cs_len].copy_from_slice(&cs_buf[..cs_len]);
    dest[8 + cs_len..total_len].copy_from_slice(script_pubkey);
    Some(total_len)
}

/// Compute `compactSizeLen(base + added) - compactSizeLen(base)` for coinbase
/// `vout` count per Section 4.3.
#[must_use]
pub const fn vout_compact_size_delta(template_vout_count: u16, miner_vout_count: u16) -> usize {
    let base = template_vout_count as u64;
    let total = base + (miner_vout_count as u64);
    compact_size_len(total) - compact_size_len(base)
}

/// Compute the BIP 141 extended witness coinbase weight (WU) for a legacy
/// coinbase transaction of `legacy_tx_len` bytes, including the 32-byte
/// BIP 141 witness reserved value (`legacy_tx_len * 4 + 36`).
#[must_use]
pub fn coinbase_weight_need(legacy_tx_len: usize) -> Option<u32> {
    let wu = legacy_tx_len
        .checked_mul(WITNESS_SCALE_FACTOR)?
        .checked_add(WITNESS_RESERVED_WEIGHT)?;
    let wu = u32::try_from(wu).ok()?;
    (1..=MAX_COINBASE_WEIGHT_NEED).contains(&wu).then_some(wu)
}

/// Inputs required to serialize or hash the candidate legacy coinbase
/// transaction and fold `merkle_path` into the 32-byte block header Merkle root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinbaseParts<'a> {
    /// Coinbase transaction `nVersion` (LE).
    pub coinbase_version: u32,
    /// Coinbase input `nSequence` (LE).
    pub coinbase_sequence: u32,
    /// Coinbase transaction `nLockTime` (LE).
    pub coinbase_lock_time: u32,
    /// Mandatory BIP 34 height push (+ upstream prefix).
    pub script_sig_head: &'a [u8],
    /// Miner's `minerExtranonce`.
    pub miner_extranonce: &'a [u8],
    /// Server/template graffiti slice.
    pub template_graffiti: &'a [u8],
    /// Miner's optional graffiti slice.
    pub miner_graffiti: &'a [u8],
    /// Optional trailing `scriptSig` bytes.
    pub script_sig_tail: &'a [u8],
    /// Number of serialized `TxOut`s in `miner_vouts`.
    pub miner_vout_count: u16,
    /// Serialized miner `TxOut`s placed before `template_vouts`.
    pub miner_vouts: &'a [u8],
    /// Number of serialized `TxOut`s in `template_vouts`.
    pub template_vout_count: u16,
    /// Serialized template `TxOut`s.
    pub template_vouts: &'a [u8],
    /// Contiguous concatenation of 32-byte Merkle branches.
    pub merkle_path: &'a [u8],
}

/// Stream the exact candidate legacy coinbase transaction bytes into `sink`
/// without materializing the transaction in a buffer, returning the total
/// serialized byte length (`legacy_tx_len`).
///
/// `sink` may feed a software SHA-256 hasher, a hardware SHA-256 peripheral,
/// or a caller-provided byte buffer.
pub fn stream_legacy_coinbase<F: FnMut(&[u8])>(parts: &CoinbaseParts<'_>, mut sink: F) -> usize {
    let script_sig_len = parts.script_sig_head.len()
        + parts.miner_extranonce.len()
        + parts.template_graffiti.len()
        + parts.miner_graffiti.len()
        + parts.script_sig_tail.len();

    let total_vout_count = u64::from(parts.miner_vout_count) + u64::from(parts.template_vout_count);

    let mut cs_buf = [0u8; 9];
    let mut legacy_tx_len = 0usize;

    let mut feed = |bytes: &[u8]| {
        if !bytes.is_empty() {
            sink(bytes);
            legacy_tx_len += bytes.len();
        }
    };

    // nVersion (4B LE) + vin count (1) + null prevout hash (32B) + prevout index (0xFFFFFFFF).
    feed(&parts.coinbase_version.to_le_bytes());
    feed(&[0x01]);
    feed(&[0x00; 32]);
    feed(&0xFFFF_FFFFu32.to_le_bytes());

    // CompactSize(scriptSig length) + 5-part scriptSig.
    let ss_cs_len = write_compact_size(script_sig_len as u64, &mut cs_buf);
    feed(&cs_buf[..ss_cs_len]);
    feed(parts.script_sig_head);
    feed(parts.miner_extranonce);
    feed(parts.template_graffiti);
    feed(parts.miner_graffiti);
    feed(parts.script_sig_tail);

    // nSequence (4B LE).
    feed(&parts.coinbase_sequence.to_le_bytes());

    // CompactSize(vout count) + minerVouts || templateVouts.
    let vout_cs_len = write_compact_size(total_vout_count, &mut cs_buf);
    feed(&cs_buf[..vout_cs_len]);
    feed(parts.miner_vouts);
    feed(parts.template_vouts);

    // nLockTime (4B LE).
    feed(&parts.coinbase_lock_time.to_le_bytes());

    legacy_tx_len
}

/// Assemble an 80-byte candidate Bitcoin block header per Section 3.5.
#[must_use]
pub fn build_block_header(
    version: u32,
    prev_hash: &[u8; 32],
    merkle_root: &[u8; 32],
    ntime: u32,
    nbits: u32,
    nonce: u32,
) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version.to_le_bytes());
    header[4..36].copy_from_slice(prev_hash);
    header[36..68].copy_from_slice(merkle_root);
    header[68..72].copy_from_slice(&ntime.to_le_bytes());
    header[72..76].copy_from_slice(&nbits.to_le_bytes());
    header[76..80].copy_from_slice(&nonce.to_le_bytes());
    header
}

/// Return `true` if `hash <= target`, evaluating both 32-byte arrays as
/// 256-bit little-endian unsigned integers (Section 1.1).
#[must_use]
pub const fn check_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    let mut i = 32usize;
    while i > 0 {
        i -= 1;
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true
}

/// Compute `SHA256(SHA256(data))`.
#[cfg(feature = "sha2")]
#[must_use]
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

/// Compute the 32-byte `PoW` digest `SHA256d(header)` in internal little-endian
/// byte order.
#[cfg(feature = "sha2")]
#[must_use]
pub fn header_hash(header: &[u8; 80]) -> [u8; 32] {
    double_sha256(header)
}

/// Output of [`compute_merkle_root`].
#[cfg(feature = "sha2")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleResult {
    /// Leaf 0 coinbase `txid` (`SHA256d(legacyCoinbaseTx)`).
    pub coinbase_txid: [u8; 32],
    /// Final 32-byte Merkle root in internal `SHA256d` byte order.
    pub merkle_root: [u8; 32],
    /// Exact byte length of the serialized legacy coinbase transaction.
    pub legacy_tx_len: usize,
}

/// Stream the candidate legacy coinbase transaction through `SHA256d` without
/// materializing it in a buffer, then fold `merkle_path` into the Merkle root.
///
/// `merkle_path.len()` must be a multiple of 32.
#[cfg(feature = "sha2")]
#[must_use]
pub fn compute_merkle_root(parts: &CoinbaseParts<'_>) -> MerkleResult {
    let mut hasher = Sha256::new();
    let legacy_tx_len = stream_legacy_coinbase(parts, |chunk| hasher.update(chunk));

    let first = hasher.finalize();
    let coinbase_txid: [u8; 32] = Sha256::digest(first).into();

    let mut node = coinbase_txid;
    let mut concat = [0u8; 64];
    for branch in parts.merkle_path.chunks_exact(32) {
        concat[..32].copy_from_slice(&node);
        concat[32..].copy_from_slice(branch);
        node = double_sha256(&concat);
    }

    MerkleResult {
        coinbase_txid,
        merkle_root: node,
        legacy_tx_len,
    }
}
