// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Self-describing variable-length high-bit prefix encoding for extranonce
//! search-space partitioning (Section 4.2 and Test Vector Section 9).

/// Maximum byte length of a single encoded prefix slot (Tier 3).
pub const MAX_PREFIX_LEN: usize = 4;

/// Exclusive upper bound of Tier 0 (1-byte slots: `0..128`).
pub const TIER0_LIMIT: u32 = 128;

/// Exclusive upper bound of Tier 1 (2-byte slots: `128..16_512`).
pub const TIER1_LIMIT: u32 = 16_512;

/// Exclusive upper bound of Tier 2 (3-byte slots: `16_512..2_113_664`).
pub const TIER2_LIMIT: u32 = 2_113_664;

/// Inclusive maximum valid slot ID (Tier 3 max: `270_549_119`).
pub const MAX_SLOT_ID: u32 = 270_549_119;

/// Return the encoded byte length (`1..=4`) for `slot`, or `None` if `slot`
/// exceeds [`MAX_SLOT_ID`].
#[must_use]
pub const fn slot_encoded_len(slot: u32) -> Option<usize> {
    if slot < TIER0_LIMIT {
        Some(1)
    } else if slot < TIER1_LIMIT {
        Some(2)
    } else if slot < TIER2_LIMIT {
        Some(3)
    } else if slot <= MAX_SLOT_ID {
        Some(4)
    } else {
        None
    }
}

/// Infer the prefix byte length (`1..=4`) from its leading byte, or `0` if
/// `lead_byte` uses a reserved bit pattern (`0xF0..=0xFF`).
#[must_use]
pub const fn prefix_len(lead_byte: u8) -> usize {
    if (lead_byte & 0x80) == 0x00 {
        1
    } else if (lead_byte & 0xC0) == 0x80 {
        2
    } else if (lead_byte & 0xE0) == 0xC0 {
        3
    } else if (lead_byte & 0xF0) == 0xE0 {
        4
    } else {
        0
    }
}

/// Encode a 0-based `slot` ID into `out[..len]`, returning the encoded byte
/// length (`1..=4`), or `None` if `slot > MAX_SLOT_ID`.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn encode_slot(slot: u32, out: &mut [u8; MAX_PREFIX_LEN]) -> Option<usize> {
    if slot < TIER0_LIMIT {
        out[0] = (slot & 0x7F) as u8;
        Some(1)
    } else if slot < TIER1_LIMIT {
        let s = slot - TIER0_LIMIT;
        out[0] = (0x80 | ((s >> 8) & 0x3F)) as u8;
        out[1] = (s & 0xFF) as u8;
        Some(2)
    } else if slot < TIER2_LIMIT {
        let s = slot - TIER1_LIMIT;
        out[0] = (0xC0 | ((s >> 16) & 0x1F)) as u8;
        out[1] = ((s >> 8) & 0xFF) as u8;
        out[2] = (s & 0xFF) as u8;
        Some(3)
    } else if slot <= MAX_SLOT_ID {
        let s = slot - TIER2_LIMIT;
        out[0] = (0xE0 | ((s >> 24) & 0x0F)) as u8;
        out[1] = ((s >> 16) & 0xFF) as u8;
        out[2] = ((s >> 8) & 0xFF) as u8;
        out[3] = (s & 0xFF) as u8;
        Some(4)
    } else {
        None
    }
}

/// Decode a self-describing high-bit prefix from the start of `bytes`,
/// returning the 0-based slot ID, or `None` if `bytes` is empty, truncated,
/// or starts with a reserved lead byte (`0xF0..=0xFF`).
#[must_use]
pub fn decode_slot(bytes: &[u8]) -> Option<u32> {
    let lead = *bytes.first()?;
    match prefix_len(lead) {
        1 => Some(u32::from(lead)),
        2 => {
            if bytes.len() < 2 {
                return None;
            }
            let s = (u32::from(lead & 0x3F) << 8) | u32::from(bytes[1]);
            Some(TIER0_LIMIT + s)
        }
        3 => {
            if bytes.len() < 3 {
                return None;
            }
            let s = (u32::from(lead & 0x1F) << 16)
                | (u32::from(bytes[1]) << 8)
                | u32::from(bytes[2]);
            Some(TIER1_LIMIT + s)
        }
        4 => {
            if bytes.len() < 4 {
                return None;
            }
            let s = (u32::from(lead & 0x0F) << 24)
                | (u32::from(bytes[1]) << 16)
                | (u32::from(bytes[2]) << 8)
                | u32::from(bytes[3]);
            Some(TIER2_LIMIT + s)
        }
        _ => None,
    }
}

/// Return `true` if `bytes` is a complete, non-reserved single-hop prefix
/// whose length matches [`prefix_len`].
#[must_use]
pub fn is_valid_prefix(bytes: &[u8]) -> bool {
    let Some(&lead) = bytes.first() else {
        return false;
    };
    let expected = prefix_len(lead);
    expected != 0 && bytes.len() == expected
}
