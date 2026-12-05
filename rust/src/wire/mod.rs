// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Single-segment unpacked Cap'n Proto wire codec and Direct Framed TCP helpers.

pub mod capnp;
#[cfg(feature = "embedded-io-async")]
pub mod frame_buffer;
pub mod messages;

pub use capnp::{MAX_FRAME_SIZE, WORD_BYTES};
#[cfg(feature = "embedded-io-async")]
pub use frame_buffer::{FrameBuffer, FrameError};
pub use messages::{
    DISC_MINING_JOB, DISC_REGISTER_REQUEST, DISC_REGISTER_RESPONSE, DISC_SET_TARGET,
    DISC_SHARE_RESPONSE, DISC_SUBMIT_SHARE, DecodeError, EncodeError, MAX_MERKLE_PATH_LEN,
    MAX_MINER_GRAFFITI_LEN, MAX_REASON_LEN, MAX_SERVER_AGENT_LEN, MAX_SERVER_IDENTITY_LEN,
    MAX_SESSION_EXTRANONCE_LEN, MAX_USER_AGENT_LEN, MAX_USER_IDENTITY_LEN, MiningJob,
    RegisterRequest, RegisterResponse, RegisterStatus, SetTarget, ShareResponse, ShareStatus,
    StratumMessage, SubmitShare, decode_frame, decode_payload, encode_frame, encode_payload,
    expected_merkle_depth, parse_frame_len,
};
