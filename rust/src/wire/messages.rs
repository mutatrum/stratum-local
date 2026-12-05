// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Typed Stratum Local wire messages (`stratum.capnp`) encoder and decoder.

use core::fmt;

use crate::coinbase::{
    MAX_COINBASE_WEIGHT_NEED, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPTSIG_LEN, validate_template_vouts,
};
use crate::wire::capnp::{
    MAX_FRAME_SIZE, WORD_BYTES, make_struct_pointer, parse_single_segment_header, read_u16_le,
    read_u32_le, read_u64_le, resolve_data, resolve_data_with_word, resolve_struct, resolve_text,
    struct_data, write_data_blob, write_text_blob, write_word,
};

/// `StratumMessage` union discriminant for `registerRequest`.
pub const DISC_REGISTER_REQUEST: u16 = 0;
/// `StratumMessage` union discriminant for `registerResponse`.
pub const DISC_REGISTER_RESPONSE: u16 = 1;
/// `StratumMessage` union discriminant for `miningJob`.
pub const DISC_MINING_JOB: u16 = 2;
/// `StratumMessage` union discriminant for `submitShare`.
pub const DISC_SUBMIT_SHARE: u16 = 3;
/// `StratumMessage` union discriminant for `shareResponse`.
pub const DISC_SHARE_RESPONSE: u16 = 4;
/// `StratumMessage` union discriminant for `setTarget`.
pub const DISC_SET_TARGET: u16 = 5;

/// Maximum `RegisterResponse.sessionExtranonce` byte length (Appendix B.1).
pub const MAX_SESSION_EXTRANONCE_LEN: usize = 8;

/// Maximum `MiningJob.merklePath` byte length (16 branches * 32 bytes, Appendix B.1).
pub const MAX_MERKLE_PATH_LEN: usize = 512;

/// Maximum byte length of `RegisterRequest.userIdentity` (Appendix B.1).
pub const MAX_USER_IDENTITY_LEN: usize = 64;

/// Maximum byte length of `RegisterRequest.userAgent` (Appendix B.1).
pub const MAX_USER_AGENT_LEN: usize = 128;

/// Maximum byte length of `RegisterResponse.serverIdentity` (Appendix B.1).
pub const MAX_SERVER_IDENTITY_LEN: usize = 64;

/// Maximum byte length of `RegisterResponse.serverAgent` (Appendix B.1).
pub const MAX_SERVER_AGENT_LEN: usize = 128;

/// Maximum byte length of `RegisterResponse.rejectReason` and `ShareResponse.reason` (Appendix B.1).
pub const MAX_REASON_LEN: usize = 128;

/// Maximum byte length of `SubmitShare.minerGraffiti` (Appendix B.1).
pub const MAX_MINER_GRAFFITI_LEN: usize = 255;

/// Registration outcome (`RegisterStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RegisterStatus {
    /// Handshake accepted; session active.
    Accepted,
    /// Authentication failed; client should not retry with the same credentials.
    Unauthorized,
    /// Generic or policy rejection; client inspects `reject_reason`.
    Rejected,
}

impl RegisterStatus {
    const fn to_u16(self) -> u16 {
        match self {
            Self::Accepted => 0,
            Self::Unauthorized => 1,
            Self::Rejected => 2,
        }
    }

    const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::Accepted),
            1 => Some(Self::Unauthorized),
            2 => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Share validation outcome (`ShareStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ShareStatus {
    /// Valid share accepted for accounting.
    Accepted,
    /// Share references a superseded chain tip or unknown/expired job.
    Stale,
    /// Share rejected; diagnostic code in `reason`.
    Rejected,
}

impl ShareStatus {
    const fn to_u16(self) -> u16 {
        match self {
            Self::Accepted => 0,
            Self::Stale => 1,
            Self::Rejected => 2,
        }
    }

    const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::Accepted),
            1 => Some(Self::Stale),
            2 => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Errors returned when decoding a Stratum Local frame or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DecodeError {
    /// Frame length prefix is zero, unaligned to 8 bytes, below the minimum
    /// header size, or exceeds the allowed maximum length.
    InvalidFrameLength,
    /// Input slice length does not match the self-framing Cap'n Proto Word 0
    /// stream header length (`(1 + seg0_words) * 8`).
    TruncatedFrame,
    /// Cap'n Proto stream header is invalid or uses multiple segments.
    InvalidStreamHeader,
    /// Cap'n Proto struct or list pointer is malformed or out of bounds.
    InvalidPointer,
    /// Enum value in a struct data word is out of range.
    InvalidEnum,
    /// A message field violates Appendix B.1 structural or length bounds.
    InvalidField,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLength => f.write_str("invalid frame length"),
            Self::TruncatedFrame => f.write_str("truncated frame"),
            Self::InvalidStreamHeader => f.write_str("invalid single-segment Cap'n Proto header"),
            Self::InvalidPointer => f.write_str("malformed or out-of-bounds Cap'n Proto pointer"),
            Self::InvalidEnum => f.write_str("unknown enum discriminant"),
            Self::InvalidField => f.write_str("message field violates protocol bounds"),
        }
    }
}

impl core::error::Error for DecodeError {}

/// Errors returned when encoding a Stratum Local frame or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EncodeError {
    /// Caller-provided output buffer is too small for the encoded message.
    BufferTooSmall,
    /// Encoded payload exceeds [`MAX_FRAME_SIZE`].
    FrameTooLarge,
    /// A message field violates Appendix B.1 structural or length bounds.
    InvalidField,
    /// Attempted to encode [`StratumMessage::Unknown`].
    UnsupportedMessage,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::FrameTooLarge => f.write_str("encoded frame exceeds MAX_FRAME_SIZE"),
            Self::InvalidField => f.write_str("message field violates protocol bounds"),
            Self::UnsupportedMessage => f.write_str("cannot encode unknown message variant"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// `RegisterRequest` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterRequest<'a> {
    /// Application-defined worker or account identifier.
    pub user_identity: &'a str,
    /// Client, proxy, or server software/firmware banner.
    pub user_agent: &'a str,
    /// Declared physical device hashrate in H/s (`0` for proxies/unspecified).
    pub nominal_hash_rate: u64,
}

/// `RegisterResponse` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterResponse<'a> {
    /// Registration status.
    pub status: RegisterStatus,
    /// 4-byte Bitcoin P2P message start in consensus wire order (LE).
    pub network_magic: u32,
    /// Logical server, node, or proxy identifier.
    pub server_identity: &'a str,
    /// Server software/version banner.
    pub server_agent: &'a str,
    /// Unique extranonce prefix assigned per session (1..=8 bytes on accept).
    pub session_extranonce: &'a [u8],
    /// Diagnostic explanation when `status != Accepted` (empty on accept).
    pub reject_reason: &'a str,
}

/// `MiningJob` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiningJob<'a> {
    /// Monotonic job sequence ID.
    pub job_id: u32,
    /// Allowed rollable version bits (BIP 323 / BIP 320).
    pub version_rolling_mask: u32,
    /// Coinbase transaction `nVersion` (LE).
    pub coinbase_version: u32,
    /// Coinbase input `nSequence` (LE).
    pub coinbase_sequence: u32,
    /// Coinbase transaction `nLockTime` (LE).
    pub coinbase_lock_time: u32,
    /// Mandatory BIP 34 block height push (+ upstream/session prefix).
    pub script_sig_head: &'a [u8],
    /// Server/node graffiti tag.
    pub template_graffiti: &'a [u8],
    /// Optional trailing `scriptSig` bytes.
    pub script_sig_tail: &'a [u8],
    /// Number of serialized `TxOut` records in `template_vouts`.
    pub template_vout_count: u16,
    /// Mandatory consensus outputs serialized verbatim as contiguous `TxOut`s.
    pub template_vouts: &'a [u8],
    /// Contiguous concatenation of 32-byte Merkle branch hashes in internal `SHA256d` order.
    pub merkle_path: &'a [u8],
    /// Base block header version (LE).
    pub version: u32,
    /// 32-byte previous block hash in consensus wire order (LE).
    pub prev_hash: &'a [u8; 32],
    /// Base block header timestamp in Unix epoch seconds (LE).
    pub ntime: u32,
    /// Network difficulty target in compact format (LE).
    pub nbits: u32,
    /// Block height being mined.
    pub height: u32,
    /// Total candidate block reward in satoshis (subsidy + fees).
    pub total_sats: u64,
    /// Remaining satoshis available for miner's `miner_vouts`.
    pub unallocated_sats: u64,
    /// Total transactions in the candidate block, including the coinbase.
    pub tx_count: u16,
    /// Remaining BIP 141 weight units (WU) available for miner additions.
    pub coinbase_weight_budget: u32,
    /// Global byte headroom for `SubmitShare.miner_graffiti` (`0` = disabled).
    pub graffiti_budget: u8,
    /// `0` = Open Mode (2..=100 bytes); `2..=100` = exact Closed Mode.
    pub script_sig_len: u8,
}

/// `SubmitShare` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmitShare<'a> {
    /// Client sequence ID for ACK correlation.
    pub share_id: u8,
    /// Echoes `SetTarget.target_id` this share was mined against (`0` = implicit initial target).
    pub target_id: u8,
    /// References `MiningJob.job_id` this solve was built upon.
    pub job_id: u32,
    /// Winning 32-bit nonce discovered by hardware.
    pub nonce: u32,
    /// Block timestamp in Unix epoch seconds (LE).
    pub ntime: u32,
    /// Full 32-bit candidate header version (LE).
    pub version: u32,
    /// Session prefix + rolled counter (1..=16 bytes).
    pub miner_extranonce: &'a [u8],
    /// Miner's optional vanity text (`len <= graffiti_budget`).
    pub miner_graffiti: &'a [u8],
    /// Number of serialized `TxOut`s in `miner_vouts`.
    pub miner_vout_count: u16,
    /// Serialized Bitcoin `TxOut`s (miner payouts and/or 0-sat `OP_RETURN`s).
    pub miner_vouts: &'a [u8],
    /// Total extended coinbase weight (WU) needed by this submitter (`1..=4_000_000`).
    pub coinbase_weight_need: u32,
}

/// `ShareResponse` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareResponse<'a> {
    /// Echoes `SubmitShare.share_id`.
    pub share_id: u8,
    /// Echoes `SubmitShare.job_id`.
    pub job_id: u32,
    /// Share validation outcome.
    pub status: ShareStatus,
    /// `true` if the share met network `nbits` and was relayed as a block.
    pub block_found: bool,
    /// Diagnostic code when `status != Accepted` (empty on accept).
    pub reason: &'a str,
}

/// `SetTarget` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetTarget<'a> {
    /// Exact 32-byte difficulty boundary in little-endian byte order.
    pub target: &'a [u8; 32],
    /// Session-scoped target identifier (`0` = implicit default; emitted `SetTarget` starts at `1`).
    pub target_id: u8,
}

/// Any `StratumMessage` decoded from or encoded into a single-segment Cap'n Proto frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StratumMessage<'a> {
    /// Client registration request (discriminant `0`).
    RegisterRequest(RegisterRequest<'a>),
    /// Server registration response (discriminant `1`).
    RegisterResponse(RegisterResponse<'a>),
    /// Candidate block template job (discriminant `2`).
    MiningJob(MiningJob<'a>),
    /// Proof-of-work share submission (discriminant `3`).
    SubmitShare(SubmitShare<'a>),
    /// Share validation feedback (discriminant `4`).
    ShareResponse(ShareResponse<'a>),
    /// Session difficulty target update (discriminant `5`).
    SetTarget(SetTarget<'a>),
    /// Unknown future union discriminant (`> 5`), ignored per Section 1.2.
    Unknown(u16),
}

/// Compute `ceil(log2(tx_count))` for `tx_count >= 1`.
#[must_use]
pub const fn expected_merkle_depth(tx_count: u16) -> usize {
    let mut depth = 0usize;
    let mut n = tx_count as u32;
    while n > 1 {
        n = n.div_ceil(2);
        depth += 1;
    }
    depth
}

/// Parse and validate an 8-byte single-segment Cap'n Proto stream header
/// (`Word 0 = [num_segs_minus_1 (u32 LE), seg0_words (u32 LE)]`), returning the
/// total frame byte length including the 8-byte header (`(1 + seg0_words) * 8`).
///
/// The effective upper bound is `max_frame_size.min(MAX_FRAME_SIZE)`.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidStreamHeader`] if `num_segs_minus_1 != 0`, or
/// [`DecodeError::InvalidFrameLength`] if the total frame length is below the
/// minimum 3-word Cap'n Proto frame (`24` bytes) or exceeds the effective
/// maximum frame size.
pub fn parse_frame_len(header: &[u8; 8], max_frame_size: usize) -> Result<usize, DecodeError> {
    let num_segs_minus_1 = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if num_segs_minus_1 != 0 {
        return Err(DecodeError::InvalidStreamHeader);
    }
    let seg0_words = usize::try_from(u32::from_le_bytes([
        header[4], header[5], header[6], header[7],
    ]))
    .map_err(|_| DecodeError::InvalidFrameLength)?;
    let total_words = seg0_words
        .checked_add(1)
        .ok_or(DecodeError::InvalidFrameLength)?;
    let len = total_words
        .checked_mul(WORD_BYTES)
        .ok_or(DecodeError::InvalidFrameLength)?;
    let cap = max_frame_size.min(MAX_FRAME_SIZE);
    if len < 3 * WORD_BYTES || len > cap {
        return Err(DecodeError::InvalidFrameLength);
    }
    Ok(len)
}

/// Decode a `StratumMessage` from an unpacked single-segment Cap'n Proto
/// stream starting at Word 0.
///
/// # Errors
///
/// Returns [`DecodeError`] on malformed Cap'n Proto framing, out-of-bounds
/// pointers, unknown enum values, or violated Appendix B.1 field bounds.
pub fn decode_payload(payload: &[u8]) -> Result<StratumMessage<'_>, DecodeError> {
    let total_words =
        parse_single_segment_header(payload).ok_or(DecodeError::InvalidStreamHeader)?;
    let root = resolve_struct(payload, total_words, 1, 1, 1).ok_or(DecodeError::InvalidPointer)?;
    let root_data = struct_data(payload, root).ok_or(DecodeError::InvalidPointer)?;
    let disc = read_u16_le(root_data, 0).ok_or(DecodeError::InvalidPointer)?;

    match disc {
        DISC_REGISTER_REQUEST => {
            decode_register_request(payload, total_words, root.ptr_word)
                .map(StratumMessage::RegisterRequest)
        }
        DISC_REGISTER_RESPONSE => {
            decode_register_response(payload, total_words, root.ptr_word)
                .map(StratumMessage::RegisterResponse)
        }
        DISC_MINING_JOB => {
            decode_mining_job(payload, total_words, root.ptr_word).map(StratumMessage::MiningJob)
        }
        DISC_SUBMIT_SHARE => {
            decode_submit_share(payload, total_words, root.ptr_word)
                .map(StratumMessage::SubmitShare)
        }
        DISC_SHARE_RESPONSE => {
            decode_share_response(payload, total_words, root.ptr_word)
                .map(StratumMessage::ShareResponse)
        }
        DISC_SET_TARGET => {
            decode_set_target(payload, total_words, root.ptr_word).map(StratumMessage::SetTarget)
        }
        other => Ok(StratumMessage::Unknown(other)),
    }
}

/// Decode a complete self-framing single-segment Cap'n Proto `frame`.
///
/// # Errors
///
/// Returns [`DecodeError`] if the frame is truncated, the stream header is
/// invalid, or payload decoding fails.
pub fn decode_frame(frame: &[u8]) -> Result<StratumMessage<'_>, DecodeError> {
    let header: [u8; 8] = frame
        .get(0..8)
        .ok_or(DecodeError::TruncatedFrame)?
        .try_into()
        .map_err(|_| DecodeError::TruncatedFrame)?;
    let expected_len = parse_frame_len(&header, MAX_FRAME_SIZE)?;
    if frame.len() != expected_len {
        return Err(DecodeError::TruncatedFrame);
    }
    decode_payload(frame)
}

fn decode_register_request(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<RegisterRequest<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 1, 2)
        .ok_or(DecodeError::InvalidPointer)?;
    let data = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;
    let nominal_hash_rate = read_u64_le(data, 0).ok_or(DecodeError::InvalidPointer)?;
    let user_identity =
        resolve_text(payload, total_words, s.ptr_word).ok_or(DecodeError::InvalidPointer)?;
    let user_agent =
        resolve_text(payload, total_words, s.ptr_word + 1).ok_or(DecodeError::InvalidPointer)?;

    Ok(RegisterRequest {
        user_identity,
        user_agent,
        nominal_hash_rate,
    })
}

fn decode_register_response(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<RegisterResponse<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 1, 4)
        .ok_or(DecodeError::InvalidPointer)?;
    let data = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;
    let status_raw = read_u16_le(data, 0).ok_or(DecodeError::InvalidPointer)?;
    let status = RegisterStatus::from_u16(status_raw).ok_or(DecodeError::InvalidEnum)?;
    let network_magic = read_u32_le(data, 4).ok_or(DecodeError::InvalidPointer)?;
    let server_identity =
        resolve_text(payload, total_words, s.ptr_word).ok_or(DecodeError::InvalidPointer)?;
    let server_agent =
        resolve_text(payload, total_words, s.ptr_word + 1).ok_or(DecodeError::InvalidPointer)?;
    let session_extranonce =
        resolve_data(payload, total_words, s.ptr_word + 2).ok_or(DecodeError::InvalidPointer)?;
    let reject_reason =
        resolve_text(payload, total_words, s.ptr_word + 3).ok_or(DecodeError::InvalidPointer)?;

    if session_extranonce.len() > MAX_SESSION_EXTRANONCE_LEN
        || (status == RegisterStatus::Accepted && session_extranonce.is_empty())
    {
        return Err(DecodeError::InvalidField);
    }

    Ok(RegisterResponse {
        status,
        network_magic,
        server_identity,
        server_agent,
        session_extranonce,
        reject_reason,
    })
}

fn decode_mining_job(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<MiningJob<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 8, 6)
        .ok_or(DecodeError::InvalidPointer)?;
    let d = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;

    let job_id = read_u32_le(d, 0).ok_or(DecodeError::InvalidPointer)?;
    let version_rolling_mask = read_u32_le(d, 4).ok_or(DecodeError::InvalidPointer)?;
    let coinbase_version = read_u32_le(d, 8).ok_or(DecodeError::InvalidPointer)?;
    let coinbase_sequence = read_u32_le(d, 12).ok_or(DecodeError::InvalidPointer)?;
    let coinbase_lock_time = read_u32_le(d, 16).ok_or(DecodeError::InvalidPointer)?;
    let template_vout_count = read_u16_le(d, 20).ok_or(DecodeError::InvalidPointer)?;
    let tx_count = read_u16_le(d, 22).ok_or(DecodeError::InvalidPointer)?;
    let version = read_u32_le(d, 24).ok_or(DecodeError::InvalidPointer)?;
    let ntime = read_u32_le(d, 28).ok_or(DecodeError::InvalidPointer)?;
    let nbits = read_u32_le(d, 32).ok_or(DecodeError::InvalidPointer)?;
    let height = read_u32_le(d, 36).ok_or(DecodeError::InvalidPointer)?;
    let total_sats = read_u64_le(d, 40).ok_or(DecodeError::InvalidPointer)?;
    let unallocated_sats = read_u64_le(d, 48).ok_or(DecodeError::InvalidPointer)?;
    let coinbase_weight_budget = read_u32_le(d, 56).ok_or(DecodeError::InvalidPointer)?;
    let graffiti_budget = *d.get(60).ok_or(DecodeError::InvalidPointer)?;
    let script_sig_len = *d.get(61).ok_or(DecodeError::InvalidPointer)?;

    let (script_sig_head, head_word) = resolve_data_with_word(payload, total_words, s.ptr_word)
        .ok_or(DecodeError::InvalidPointer)?;
    let (template_graffiti, graffiti_word) =
        resolve_data_with_word(payload, total_words, s.ptr_word + 1)
            .ok_or(DecodeError::InvalidPointer)?;
    let (script_sig_tail, tail_word) = resolve_data_with_word(payload, total_words, s.ptr_word + 2)
        .ok_or(DecodeError::InvalidPointer)?;
    let (template_vouts, vouts_word) = resolve_data_with_word(payload, total_words, s.ptr_word + 3)
        .ok_or(DecodeError::InvalidPointer)?;
    let merkle_path =
        resolve_data(payload, total_words, s.ptr_word + 4).ok_or(DecodeError::InvalidPointer)?;
    let prev_hash_slice =
        resolve_data(payload, total_words, s.ptr_word + 5).ok_or(DecodeError::InvalidPointer)?;

    // Section 1.1 Segment 0 streaming order: non-empty scriptSig slices MUST
    // precede templateVouts so constrained clients can stream templateVouts.
    if (!script_sig_head.is_empty() && head_word > vouts_word)
        || (!template_graffiti.is_empty() && graffiti_word > vouts_word)
        || (!script_sig_tail.is_empty() && tail_word > vouts_word)
    {
        return Err(DecodeError::InvalidField);
    }

    let prev_hash: &[u8; 32] = prev_hash_slice
        .try_into()
        .map_err(|_| DecodeError::InvalidField)?;

    let job = MiningJob {
        job_id,
        version_rolling_mask,
        coinbase_version,
        coinbase_sequence,
        coinbase_lock_time,
        script_sig_head,
        template_graffiti,
        script_sig_tail,
        template_vout_count,
        template_vouts,
        merkle_path,
        version,
        prev_hash,
        ntime,
        nbits,
        height,
        total_sats,
        unallocated_sats,
        tx_count,
        coinbase_weight_budget,
        graffiti_budget,
        script_sig_len,
    };

    if !validate_mining_job(&job) {
        return Err(DecodeError::InvalidField);
    }

    Ok(job)
}

fn validate_mining_job(job: &MiningJob<'_>) -> bool {
    if job.script_sig_head.is_empty()
        || job.template_vouts.is_empty()
        || job.template_vout_count == 0
        || job.tx_count == 0
    {
        return false;
    }
    if job.unallocated_sats > job.total_sats {
        return false;
    }
    let Some(template_sats) = validate_template_vouts(job.template_vouts, job.template_vout_count)
    else {
        return false;
    };
    if template_sats > job.total_sats - job.unallocated_sats {
        return false;
    }
    let static_script_sig_len =
        job.script_sig_head.len() + job.template_graffiti.len() + job.script_sig_tail.len();
    if static_script_sig_len > MAX_SCRIPTSIG_LEN {
        return false;
    }
    if job.script_sig_len > 0
        && (job.script_sig_len == 1
            || usize::from(job.script_sig_len) > MAX_SCRIPTSIG_LEN
            || job.graffiti_budget != 0
            || static_script_sig_len >= usize::from(job.script_sig_len))
    {
        return false;
    }
    if !job.merkle_path.len().is_multiple_of(32) || job.merkle_path.len() > MAX_MERKLE_PATH_LEN {
        return false;
    }
    let branches = job.merkle_path.len() / 32;
    branches == expected_merkle_depth(job.tx_count)
}

fn decode_submit_share(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<SubmitShare<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 3, 3)
        .ok_or(DecodeError::InvalidPointer)?;
    let d = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;

    let share_id = *d.first().ok_or(DecodeError::InvalidPointer)?;
    let target_id = *d.get(1).ok_or(DecodeError::InvalidPointer)?;
    let miner_vout_count = read_u16_le(d, 2).ok_or(DecodeError::InvalidPointer)?;
    let job_id = read_u32_le(d, 4).ok_or(DecodeError::InvalidPointer)?;
    let nonce = read_u32_le(d, 8).ok_or(DecodeError::InvalidPointer)?;
    let ntime = read_u32_le(d, 12).ok_or(DecodeError::InvalidPointer)?;
    let version = read_u32_le(d, 16).ok_or(DecodeError::InvalidPointer)?;
    let coinbase_weight_need = read_u32_le(d, 20).ok_or(DecodeError::InvalidPointer)?;

    let miner_extranonce =
        resolve_data(payload, total_words, s.ptr_word).ok_or(DecodeError::InvalidPointer)?;
    let miner_graffiti =
        resolve_data(payload, total_words, s.ptr_word + 1).ok_or(DecodeError::InvalidPointer)?;
    let miner_vouts =
        resolve_data(payload, total_words, s.ptr_word + 2).ok_or(DecodeError::InvalidPointer)?;

    if miner_extranonce.is_empty()
        || miner_extranonce.len() > MAX_MINER_EXTRANONCE_LEN
        || coinbase_weight_need == 0
        || coinbase_weight_need > MAX_COINBASE_WEIGHT_NEED
    {
        return Err(DecodeError::InvalidField);
    }

    Ok(SubmitShare {
        share_id,
        target_id,
        job_id,
        nonce,
        ntime,
        version,
        miner_extranonce,
        miner_graffiti,
        miner_vout_count,
        miner_vouts,
        coinbase_weight_need,
    })
}

fn decode_share_response(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<ShareResponse<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 1, 1)
        .ok_or(DecodeError::InvalidPointer)?;
    let d = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;
    let share_id = *d.first().ok_or(DecodeError::InvalidPointer)?;
    let block_found = (*d.get(1).ok_or(DecodeError::InvalidPointer)? & 1) != 0;
    let status_raw = read_u16_le(d, 2).ok_or(DecodeError::InvalidPointer)?;
    let status = ShareStatus::from_u16(status_raw).ok_or(DecodeError::InvalidEnum)?;
    let job_id = read_u32_le(d, 4).ok_or(DecodeError::InvalidPointer)?;
    let reason =
        resolve_text(payload, total_words, s.ptr_word).ok_or(DecodeError::InvalidPointer)?;

    Ok(ShareResponse {
        share_id,
        job_id,
        status,
        block_found,
        reason,
    })
}

fn decode_set_target(
    payload: &[u8],
    total_words: usize,
    payload_ptr_word: usize,
) -> Result<SetTarget<'_>, DecodeError> {
    let s = resolve_struct(payload, total_words, payload_ptr_word, 0, 1)
        .ok_or(DecodeError::InvalidPointer)?;
    let target_id = if s.data_words >= 1 {
        let d = struct_data(payload, s).ok_or(DecodeError::InvalidPointer)?;
        *d.first().ok_or(DecodeError::InvalidPointer)?
    } else {
        0
    };
    let target_slice =
        resolve_data(payload, total_words, s.ptr_word).ok_or(DecodeError::InvalidPointer)?;
    let target: &[u8; 32] = target_slice
        .try_into()
        .map_err(|_| DecodeError::InvalidField)?;
    Ok(SetTarget { target, target_id })
}

/// Write Word 0 (single-segment Cap'n Proto stream header) and return the
/// payload byte length.
fn finalize_payload(payload: &mut [u8], total_words: usize) -> Result<usize, EncodeError> {
    let payload_len = total_words
        .checked_mul(WORD_BYTES)
        .ok_or(EncodeError::FrameTooLarge)?;
    if payload_len > MAX_FRAME_SIZE {
        return Err(EncodeError::FrameTooLarge);
    }
    if payload.len() < payload_len {
        return Err(EncodeError::BufferTooSmall);
    }
    let seg0_words = u32::try_from(
        total_words
            .checked_sub(1)
            .ok_or(EncodeError::BufferTooSmall)?,
    )
    .map_err(|_| EncodeError::FrameTooLarge)?;
    payload[0..4].copy_from_slice(&0u32.to_le_bytes());
    payload[4..8].copy_from_slice(&seg0_words.to_le_bytes());
    Ok(payload_len)
}

/// Encode a `StratumMessage` as an unpacked single-segment Cap'n Proto stream
/// starting at Word 0 into `buf`.
///
/// Returns the number of payload bytes written.
///
/// # Errors
///
/// Returns [`EncodeError`] if `buf` is too small, the message exceeds
/// [`MAX_FRAME_SIZE`], a field violates Appendix B.1 bounds, or `msg` is
/// [`StratumMessage::Unknown`].
pub fn encode_payload(msg: &StratumMessage<'_>, buf: &mut [u8]) -> Result<usize, EncodeError> {
    match msg {
        StratumMessage::RegisterRequest(req) => encode_register_request_payload(req, buf),
        StratumMessage::RegisterResponse(resp) => encode_register_response_payload(resp, buf),
        StratumMessage::MiningJob(job) => encode_mining_job_payload(job, buf),
        StratumMessage::SubmitShare(share) => encode_submit_share_payload(share, buf),
        StratumMessage::ShareResponse(resp) => encode_share_response_payload(resp, buf),
        StratumMessage::SetTarget(target) => encode_set_target_payload(*target, buf),
        StratumMessage::Unknown(_) => Err(EncodeError::UnsupportedMessage),
    }
}

/// Encode a self-framing single-segment Cap'n Proto `StratumMessage` into `buf`.
///
/// Returns the total wire byte count.
///
/// # Errors
///
/// Returns [`EncodeError`] if `buf` is too small, the message exceeds
/// [`MAX_FRAME_SIZE`], a field violates Appendix B.1 bounds, or `msg` is
/// [`StratumMessage::Unknown`].
pub fn encode_frame(msg: &StratumMessage<'_>, buf: &mut [u8]) -> Result<usize, EncodeError> {
    encode_payload(msg, buf)
}

fn encode_register_request_payload(
    req: &RegisterRequest<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if req.user_identity.len() > MAX_USER_IDENTITY_LEN || req.user_agent.len() > MAX_USER_AGENT_LEN
    {
        return Err(EncodeError::InvalidField);
    }
    if payload.len() < 7 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_REGISTER_REQUEST)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 1, 2)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 4, req.nominal_hash_rate).ok_or(EncodeError::BufferTooSmall)?;

    let next = write_text_blob(payload, 5, 7, req.user_identity).ok_or(EncodeError::BufferTooSmall)?;
    let total_words =
        write_text_blob(payload, 6, next, req.user_agent).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}

fn encode_register_response_payload(
    resp: &RegisterResponse<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if resp.server_identity.len() > MAX_SERVER_IDENTITY_LEN
        || resp.server_agent.len() > MAX_SERVER_AGENT_LEN
        || resp.reject_reason.len() > MAX_REASON_LEN
        || resp.session_extranonce.len() > MAX_SESSION_EXTRANONCE_LEN
        || (resp.status == RegisterStatus::Accepted && resp.session_extranonce.is_empty())
    {
        return Err(EncodeError::InvalidField);
    }
    if payload.len() < 9 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_REGISTER_RESPONSE)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 1, 4)).ok_or(EncodeError::BufferTooSmall)?;

    let w4 = u64::from(resp.status.to_u16()) | (u64::from(resp.network_magic) << 32);
    write_word(payload, 4, w4).ok_or(EncodeError::BufferTooSmall)?;

    let next =
        write_text_blob(payload, 5, 9, resp.server_identity).ok_or(EncodeError::BufferTooSmall)?;
    let next =
        write_text_blob(payload, 6, next, resp.server_agent).ok_or(EncodeError::BufferTooSmall)?;
    let next = write_data_blob(payload, 7, next, resp.session_extranonce)
        .ok_or(EncodeError::BufferTooSmall)?;
    let total_words =
        write_text_blob(payload, 8, next, resp.reject_reason).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}

fn encode_mining_job_payload(
    job: &MiningJob<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if !validate_mining_job(job) {
        return Err(EncodeError::InvalidField);
    }
    // Words 0..=17: header (1), root ptr (1), disc (1), payload ptr (1), data (8), ptrs (6) = 18 words.
    if payload.len() < 18 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_MINING_JOB)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 8, 6)).ok_or(EncodeError::BufferTooSmall)?;

    let w4 = u64::from(job.job_id) | (u64::from(job.version_rolling_mask) << 32);
    let w5 = u64::from(job.coinbase_version) | (u64::from(job.coinbase_sequence) << 32);
    let w6 = u64::from(job.coinbase_lock_time)
        | (u64::from(job.template_vout_count) << 32)
        | (u64::from(job.tx_count) << 48);
    let w7 = u64::from(job.version) | (u64::from(job.ntime) << 32);
    let w8 = u64::from(job.nbits) | (u64::from(job.height) << 32);
    let w9 = job.total_sats;
    let w10 = job.unallocated_sats;
    let w11 = u64::from(job.coinbase_weight_budget)
        | (u64::from(job.graffiti_budget) << 32)
        | (u64::from(job.script_sig_len) << 40);

    write_word(payload, 4, w4).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 5, w5).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 6, w6).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 7, w7).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 8, w8).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 9, w9).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 10, w10).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 11, w11).ok_or(EncodeError::BufferTooSmall)?;

    // Segment 0 blob order per Section 1.1:
    // scriptSigHead -> templateGraffiti -> scriptSigTail -> templateVouts -> merklePath -> prevHash.
    let next =
        write_data_blob(payload, 12, 18, job.script_sig_head).ok_or(EncodeError::BufferTooSmall)?;
    let next = write_data_blob(payload, 13, next, job.template_graffiti)
        .ok_or(EncodeError::BufferTooSmall)?;
    let next = write_data_blob(payload, 14, next, job.script_sig_tail)
        .ok_or(EncodeError::BufferTooSmall)?;
    let next = write_data_blob(payload, 15, next, job.template_vouts)
        .ok_or(EncodeError::BufferTooSmall)?;
    let next =
        write_data_blob(payload, 16, next, job.merkle_path).ok_or(EncodeError::BufferTooSmall)?;
    let total_words =
        write_data_blob(payload, 17, next, job.prev_hash).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}

fn encode_submit_share_payload(
    share: &SubmitShare<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if share.miner_extranonce.is_empty()
        || share.miner_extranonce.len() > MAX_MINER_EXTRANONCE_LEN
        || share.miner_graffiti.len() > MAX_MINER_GRAFFITI_LEN
        || share.coinbase_weight_need == 0
        || share.coinbase_weight_need > MAX_COINBASE_WEIGHT_NEED
    {
        return Err(EncodeError::InvalidField);
    }
    if payload.len() < 10 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_SUBMIT_SHARE)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 3, 3)).ok_or(EncodeError::BufferTooSmall)?;

    let w4 = u64::from(share.share_id)
        | (u64::from(share.target_id) << 8)
        | (u64::from(share.miner_vout_count) << 16)
        | (u64::from(share.job_id) << 32);
    let w5 = u64::from(share.nonce) | (u64::from(share.ntime) << 32);
    let w6 = u64::from(share.version) | (u64::from(share.coinbase_weight_need) << 32);
    write_word(payload, 4, w4).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 5, w5).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 6, w6).ok_or(EncodeError::BufferTooSmall)?;

    let next = write_data_blob(payload, 7, 10, share.miner_extranonce)
        .ok_or(EncodeError::BufferTooSmall)?;
    let next = write_data_blob(payload, 8, next, share.miner_graffiti)
        .ok_or(EncodeError::BufferTooSmall)?;
    let total_words =
        write_data_blob(payload, 9, next, share.miner_vouts).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}

fn encode_share_response_payload(
    resp: &ShareResponse<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if resp.reason.len() > MAX_REASON_LEN {
        return Err(EncodeError::InvalidField);
    }
    if payload.len() < 6 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_SHARE_RESPONSE)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;

    let w4 = u64::from(resp.share_id)
        | (u64::from(u8::from(resp.block_found)) << 8)
        | (u64::from(resp.status.to_u16()) << 16)
        | (u64::from(resp.job_id) << 32);
    write_word(payload, 4, w4).ok_or(EncodeError::BufferTooSmall)?;

    let total_words =
        write_text_blob(payload, 5, 6, resp.reason).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}

fn encode_set_target_payload(
    target: SetTarget<'_>,
    payload: &mut [u8],
) -> Result<usize, EncodeError> {
    if payload.len() < 6 * WORD_BYTES {
        return Err(EncodeError::BufferTooSmall);
    }

    write_word(payload, 1, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 2, u64::from(DISC_SET_TARGET)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 3, make_struct_pointer(0, 1, 1)).ok_or(EncodeError::BufferTooSmall)?;
    write_word(payload, 4, u64::from(target.target_id)).ok_or(EncodeError::BufferTooSmall)?;

    let total_words =
        write_data_blob(payload, 5, 6, target.target).ok_or(EncodeError::BufferTooSmall)?;
    finalize_payload(payload, total_words)
}
