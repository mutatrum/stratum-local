// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Normative wire, coinbase, Merkle, block header, prefix slicing, address,
//! and framing tests derived from `spec/bip-stratum-local/test-vectors.md`.

use stratum_local::{
    CoinbaseParts, DecodeError, EncodeError, MAINNET_MAGIC, MAX_FRAME_SIZE, MAX_PREFIX_LEN,
    MAX_SLOT_ID, MiningJob, RegisterRequest, RegisterResponse, RegisterStatus, SetTarget,
    ShareResponse, ShareStatus, StratumMessage, SubmitShare, TESTNET5_MAGIC, build_txout,
    check_target, coinbase_weight_need, compact_size_len, decode_frame, decode_payload,
    decode_slot, encode_frame, encode_payload, encode_slot, expected_merkle_depth, is_valid_prefix,
    parse_frame_len, prefix_len, read_compact_size, slot_encoded_len, stream_legacy_coinbase,
    validate_template_vouts, vout_compact_size_delta, write_compact_size,
};

fn hex_decode(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    assert!(clean.len().is_multiple_of(2), "odd hex length");
    clean
        .chunks_exact(2)
        .map(|pair| {
            let s = core::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(s, 16).expect("valid hex byte")
        })
        .collect()
}

// --- Canonical Wire Test Vectors (test-vectors.md TV1..TV7) ---

const TV1_REGISTER_REQUEST: &str = "\
00000000090000000000000001000100000000000000000000000000\
010002000088526a740000000500000032000000050000006a00000061786530\
3100000042697461786520556c74726100000000";

const TV2_REGISTER_RESPONSE: &str = "\
000000000b0000000000000001000100010000000000000000000000\
0100040000000000f9beb4d90d0000003a0000000d000000320000000d000000\
220000000000000000000000706f6f6c30310000726561647900000001020304\
00000000";

const TV3_MINING_JOB: &str = "\
00000000240000000000000001000100020000000000000000000000\
0800060065000000e0ffff1f02000000ffffffff000000000100040000000020\
00f15365978a051740d10c00a04f9b1500000000a04f9b1500000000401f0000\
20000000150000003a000000000000000000000000000000000000000d000000\
7a01000021000000020200003d000000020100000320a107534cff0000000000\
00000000266a24aa21a9ed000000000000000000000000000000000000000000\
000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
bbbbbbbbbbbbbbbbbbbbbbbbab948491071265ad552351d0ad625745668da54b\
017201000000000000000000";

const TV4_SUBMIT_SHARE_SERVER_MANAGED: &str = "\
000000000a0000000000000001000100030000000000000000000000\
030003005301000065000000785634120af1536500200020e801000009000000\
42000000000000000000000000000000000000000102030400000201";

const TV5_SUBMIT_SHARE_MINER_MANAGED: &str = "\
00000000100000000000000001000100030000000000000000000000\
030003005401010065000000795634120af15365002000208402000009000000\
42000000090000002a0000000900000012010000010203040000020161786530\
31000000a04f9b15000000001976a91411111111111111111111111111111111\
1111111188ac000000000000";

const TV6_SHARE_RESPONSE: &str = "\
00000000050000000000000001000100040000000000000000000000\
0100010054000000650000000000000000000000";

const TV7_SET_TARGET: &str = "\
0000000009000000000000000100010005000000000000000000000001000100\
0100000000000000010000000201000000000000000000000000000000000000\
00000000000000000000000000000100";

const VECTOR_8_1_LEGACY_COINBASE: &str = "\
0200000001000000000000000000000000000000000000000000000000000000\
0000000000ffffffff0f0320a107534cff0102030400000201ffffffff010000\
000000000000266a24aa21a9ed00000000000000000000000000000000000000\
0000000000000000000000000000000000";

const VECTOR_8_2_LEGACY_COINBASE: &str = "\
0200000001000000000000000000000000000000000000000000000000000000\
0000000000ffffffff140320a107534cff01020304000002016178653031ffff\
ffff02a04f9b15000000001976a9141111111111111111111111111111111111\
11111188ac0000000000000000266a24aa21a9ed000000000000000000000000\
000000000000000000000000000000000000000000000000";

#[test]
fn tv1_register_request_roundtrip() {
    let raw = hex_decode(TV1_REGISTER_REQUEST);
    let msg = decode_frame(&raw).expect("TV1 must decode");
    let StratumMessage::RegisterRequest(req) = msg else {
        panic!("expected RegisterRequest, got {msg:?}");
    };
    assert_eq!(req.user_identity, "axe01");
    assert_eq!(req.user_agent.len(), 12);
    assert_eq!(req.nominal_hash_rate, 500_000_000_000);

    let mut buf = [0u8; 256];
    let len = encode_frame(&msg, &mut buf).expect("TV1 must re-encode");
    assert_eq!(&buf[..len], raw.as_slice());

    // Also verify encoding a fresh RegisterRequest with exact word layout.
    let fresh = StratumMessage::RegisterRequest(RegisterRequest {
        user_identity: "worker01",
        user_agent: "sl-client/0.1",
        nominal_hash_rate: 1_000_000_000_000,
    });
    let fresh_len = encode_frame(&fresh, &mut buf).expect("fresh RegisterRequest must encode");
    assert_eq!(decode_frame(&buf[..fresh_len]), Ok(fresh));
}

#[test]
fn tv2_register_response_roundtrip() {
    let raw = hex_decode(TV2_REGISTER_RESPONSE);
    let msg = decode_frame(&raw).expect("TV2 must decode");
    let StratumMessage::RegisterResponse(resp) = msg else {
        panic!("expected RegisterResponse, got {msg:?}");
    };
    assert_eq!(resp.status, RegisterStatus::Accepted);
    assert_eq!(resp.network_magic, MAINNET_MAGIC);
    assert_eq!(resp.server_identity, "pool01");
    assert_eq!(resp.server_agent, "ready");
    assert_eq!(resp.session_extranonce, &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(resp.reject_reason, "");

    let mut buf = [0u8; 256];
    let len = encode_frame(&msg, &mut buf).expect("TV2 must re-encode");
    assert_eq!(&buf[..len], raw.as_slice());
}

#[test]
fn tv3_mining_job_roundtrip() {
    let raw = hex_decode(TV3_MINING_JOB);
    let msg = decode_frame(&raw).expect("TV3 must decode");
    let StratumMessage::MiningJob(job) = msg else {
        panic!("expected MiningJob, got {msg:?}");
    };
    assert_eq!(job.job_id, 101);
    assert_eq!(job.version_rolling_mask, 0x1FFF_FFE0);
    assert_eq!(job.coinbase_version, 2);
    assert_eq!(job.coinbase_sequence, 0xFFFF_FFFF);
    assert_eq!(job.coinbase_lock_time, 0);
    assert_eq!(job.template_vout_count, 1);
    assert_eq!(job.tx_count, 4);
    assert_eq!(job.version, 0x2000_0000);
    assert_eq!(job.ntime, 1_700_000_000);
    assert_eq!(job.nbits, 0x1705_8A97);
    assert_eq!(job.height, 840_000);
    assert_eq!(job.total_sats, 362_500_000);
    assert_eq!(job.unallocated_sats, 362_500_000);
    assert_eq!(job.coinbase_weight_budget, 8_000);
    assert_eq!(job.graffiti_budget, 32);
    assert_eq!(job.script_sig_len, 0);
    assert_eq!(job.script_sig_head, hex_decode("0320a107534cff").as_slice());
    assert_eq!(job.template_graffiti, &[]);
    assert_eq!(job.script_sig_tail, &[]);
    assert_eq!(job.template_vouts.len(), 47);
    assert_eq!(job.merkle_path.len(), 64);
    assert_eq!(
        validate_template_vouts(job.template_vouts, job.template_vout_count),
        Some(0)
    );

    let mut buf = [0u8; 512];
    let len = encode_frame(&msg, &mut buf).expect("TV3 must re-encode");
    assert_eq!(&buf[..len], raw.as_slice());
}

#[test]
fn tv4_submit_share_server_managed_roundtrip() {
    let expected = hex_decode(TV4_SUBMIT_SHARE_SERVER_MANAGED);
    let share = SubmitShare {
        share_id: 83,
        target_id: 1,
        job_id: 101,
        nonce: 0x1234_5678,
        ntime: 1_700_000_010,
        version: 0x2000_2000,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        miner_graffiti: &[],
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: 488,
    };
    let msg = StratumMessage::SubmitShare(share);
    let mut buf = [0u8; 256];
    let len = encode_frame(&msg, &mut buf).expect("TV4 must encode");
    assert_eq!(&buf[..len], expected.as_slice());
    assert_eq!(decode_frame(&expected), Ok(msg));
}

#[test]
fn tv5_submit_share_miner_managed_roundtrip() {
    let expected = hex_decode(TV5_SUBMIT_SHARE_MINER_MANAGED);
    let miner_vouts = hex_decode(
        "a04f9b15000000001976a914111111111111111111111111111111111111111188ac",
    );
    let share = SubmitShare {
        share_id: 84,
        target_id: 1,
        job_id: 101,
        nonce: 0x1234_5679,
        ntime: 1_700_000_010,
        version: 0x2000_2000,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        miner_graffiti: b"axe01",
        miner_vout_count: 1,
        miner_vouts: &miner_vouts,
        coinbase_weight_need: 644,
    };
    let msg = StratumMessage::SubmitShare(share);
    let mut buf = [0u8; 256];
    let len = encode_frame(&msg, &mut buf).expect("TV5 must encode");
    assert_eq!(&buf[..len], expected.as_slice());
    assert_eq!(decode_frame(&expected), Ok(msg));
}

#[test]
fn tv6_share_response_roundtrip() {
    let raw = hex_decode(TV6_SHARE_RESPONSE);
    let msg = decode_frame(&raw).expect("TV6 must decode");
    let StratumMessage::ShareResponse(resp) = msg else {
        panic!("expected ShareResponse, got {msg:?}");
    };
    assert_eq!(resp.share_id, 84);
    assert_eq!(resp.job_id, 101);
    assert_eq!(resp.status, ShareStatus::Accepted);
    assert!(!resp.block_found);
    assert_eq!(resp.reason, "");

    let mut buf = [0u8; 128];
    let len = encode_frame(&msg, &mut buf).expect("TV6 must re-encode");
    assert_eq!(&buf[..len], raw.as_slice());
}

#[test]
fn tv7_set_target_roundtrip() {
    let raw = hex_decode(TV7_SET_TARGET);
    let msg = decode_frame(&raw).expect("TV7 must decode");
    let StratumMessage::SetTarget(t) = msg else {
        panic!("expected SetTarget, got {msg:?}");
    };
    let mut expected = [0u8; 32];
    expected[30] = 0x01;
    assert_eq!(t.target, &expected);
    assert_eq!(t.target_id, 1);

    let mut buf = [0u8; 128];
    let len = encode_frame(&msg, &mut buf).expect("TV7 must re-encode");
    assert_eq!(&buf[..len], raw.as_slice());
}

#[test]
fn wire_decode_error_cases() {
    // Unknown future discriminant (Section 1.2 forward compatibility).
    let mut unknown_payload = hex_decode(TV6_SHARE_RESPONSE);
    unknown_payload[16] = 9; // discriminant = 9
    assert_eq!(
        decode_payload(&unknown_payload),
        Ok(StratumMessage::Unknown(9))
    );

    // Self-framing Cap'n Proto Word 0 header validation.
    let hdr = |segs_m1: u32, seg0_words: u32| -> [u8; 8] {
        let mut h = [0u8; 8];
        h[0..4].copy_from_slice(&segs_m1.to_le_bytes());
        h[4..8].copy_from_slice(&seg0_words.to_le_bytes());
        h
    };
    assert_eq!(
        parse_frame_len(&hdr(0, 0), MAX_FRAME_SIZE),
        Err(DecodeError::InvalidFrameLength)
    );
    assert_eq!(
        parse_frame_len(&hdr(0, 1), MAX_FRAME_SIZE),
        Err(DecodeError::InvalidFrameLength)
    );
    assert_eq!(
        parse_frame_len(&hdr(1, 5), MAX_FRAME_SIZE),
        Err(DecodeError::InvalidStreamHeader)
    );
    assert_eq!(
        parse_frame_len(&hdr(0, 127), 512),
        Err(DecodeError::InvalidFrameLength)
    );
    assert_eq!(parse_frame_len(&hdr(0, 5), 512), Ok(48));

    // Truncated frame.
    let tv6 = hex_decode(TV6_SHARE_RESPONSE);
    assert_eq!(
        decode_frame(&tv6[..tv6.len() - 1]),
        Err(DecodeError::TruncatedFrame)
    );

    // Multi-segment stream header rejected.
    let mut multi_seg = tv6.clone();
    multi_seg[0] = 1; // seg_count_minus_one = 1 (2 segments)
    assert_eq!(
        decode_payload(&multi_seg),
        Err(DecodeError::InvalidStreamHeader)
    );

    // Out-of-bounds pointer rejected.
    let mut bad_ptr = hex_decode(TV7_SET_TARGET);
    // Corrupt target list pointer (Word 5 = bytes 40..47) offset to point past end of payload.
    bad_ptr[40] = 0xF1;
    assert_eq!(decode_payload(&bad_ptr), Err(DecodeError::InvalidPointer));

    // Invalid enum rejected.
    let mut bad_enum = tv6;
    bad_enum[34] = 99; // ShareStatus = 99
    assert_eq!(decode_payload(&bad_enum), Err(DecodeError::InvalidEnum));
}

#[test]
fn wire_encode_error_and_edge_cases() {
    let mut buf = [0u8; 64];
    assert_eq!(
        encode_payload(&StratumMessage::Unknown(9), &mut buf),
        Err(EncodeError::UnsupportedMessage)
    );

    // BufferTooSmall on encode.
    let target_arr = [0u8; 32];
    let st = StratumMessage::SetTarget(SetTarget {
        target: &target_arr,
        target_id: 1,
    });
    let mut tiny = [0u8; 16];
    assert_eq!(encode_frame(&st, &mut tiny), Err(EncodeError::BufferTooSmall));

    // InvalidField checks on encode.
    let bad_resp = StratumMessage::RegisterResponse(RegisterResponse {
        status: RegisterStatus::Accepted,
        network_magic: MAINNET_MAGIC,
        server_identity: "s",
        server_agent: "a",
        session_extranonce: &[],
        reject_reason: "",
    });
    assert_eq!(
        encode_frame(&bad_resp, &mut buf),
        Err(EncodeError::InvalidField)
    );

    let bad_share = StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        target_id: 1,
        job_id: 1,
        nonce: 0,
        ntime: 0,
        version: 0,
        miner_extranonce: &[1, 2, 3, 4],
        miner_graffiti: &[],
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: 0,
    });
    assert_eq!(
        encode_frame(&bad_share, &mut buf),
        Err(EncodeError::InvalidField)
    );

    // Rejected ShareResponse with non-empty reason round-trips.
    let rej = StratumMessage::ShareResponse(ShareResponse {
        share_id: 7,
        job_id: 42,
        status: ShareStatus::Rejected,
        block_found: false,
        reason: "low-difficulty",
    });
    let mut out = [0u8; 128];
    let n = encode_frame(&rej, &mut out).expect("rejected ShareResponse encodes");
    assert_eq!(decode_frame(&out[..n]), Ok(rej));

    // Coinbase-only MiningJob (tx_count == 1, empty merkle_path).
    let prev = [0xAA; 32];
    let cb_only = StratumMessage::MiningJob(MiningJob {
        job_id: 1,
        version_rolling_mask: 0x1FFF_FFE0,
        coinbase_version: 2,
        coinbase_sequence: 0xFFFF_FFFF,
        coinbase_lock_time: 0,
        script_sig_head: &[0x01, 0x01],
        template_graffiti: &[],
        script_sig_tail: &[],
        template_vout_count: 1,
        template_vouts: &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6a],
        merkle_path: &[],
        version: 0x2000_0000,
        prev_hash: &prev,
        ntime: 1_700_000_000,
        nbits: 0x207F_FFFF,
        height: 1,
        total_sats: 5_000_000_000,
        unallocated_sats: 5_000_000_000,
        tx_count: 1,
        coinbase_weight_budget: 8000,
        graffiti_budget: 32,
        script_sig_len: 0,
    });
    let mut job_buf = [0u8; 512];
    let jn = encode_frame(&cb_only, &mut job_buf).expect("coinbase-only job encodes");
    assert_eq!(decode_frame(&job_buf[..jn]), Ok(cb_only));

    assert_eq!(expected_merkle_depth(1), 0);
    assert_eq!(expected_merkle_depth(2), 1);
    assert_eq!(expected_merkle_depth(3), 2);
    assert_eq!(expected_merkle_depth(4), 2);
    assert_eq!(expected_merkle_depth(5), 3);
}

#[test]
fn mining_job_and_sender_validation_bounds() {
    let mut buf = [0u8; 64];
    let mut out = [0u8; 256];
    let mut job_buf = [0u8; 512];

    // Non-accepted RegisterResponse with oversized sessionExtranonce (> 8 bytes) rejected.
    let bad_rej_resp = StratumMessage::RegisterResponse(RegisterResponse {
        status: RegisterStatus::Rejected,
        network_magic: TESTNET5_MAGIC,
        server_identity: "s",
        server_agent: "a",
        session_extranonce: &[0u8; 9],
        reject_reason: "server-full",
    });
    assert_eq!(
        encode_frame(&bad_rej_resp, &mut buf),
        Err(EncodeError::InvalidField)
    );

    // Sender text length bounds enforced on encode (Appendix B.1).
    let long_id = "x".repeat(65);
    let bad_req = StratumMessage::RegisterRequest(RegisterRequest {
        user_identity: &long_id,
        user_agent: "ua",
        nominal_hash_rate: 0,
    });
    assert_eq!(
        encode_frame(&bad_req, &mut out),
        Err(EncodeError::InvalidField)
    );

    let long_reason = "r".repeat(129);
    let bad_sr = StratumMessage::ShareResponse(ShareResponse {
        share_id: 1,
        job_id: 1,
        status: ShareStatus::Rejected,
        block_found: false,
        reason: &long_reason,
    });
    assert_eq!(
        encode_frame(&bad_sr, &mut out),
        Err(EncodeError::InvalidField)
    );

    // MiningJob validation parity with MessageValidator::validateMiningJob.
    let prev = [0xAA; 32];
    let base_job = MiningJob {
        job_id: 1,
        version_rolling_mask: 0x1FFF_FFE0,
        coinbase_version: 2,
        coinbase_sequence: 0xFFFF_FFFF,
        coinbase_lock_time: 0,
        script_sig_head: &[0x01, 0x01],
        template_graffiti: &[],
        script_sig_tail: &[],
        template_vout_count: 1,
        template_vouts: &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6a],
        merkle_path: &[],
        version: 0x2000_0000,
        prev_hash: &prev,
        ntime: 1_700_000_000,
        nbits: 0x207F_FFFF,
        height: 1,
        total_sats: 5_000_000_000,
        unallocated_sats: 5_000_000_000,
        tx_count: 1,
        coinbase_weight_budget: 8000,
        graffiti_budget: 32,
        script_sig_len: 0,
    };

    let mut bad_job = base_job;
    bad_job.unallocated_sats = bad_job.total_sats + 1;
    assert_eq!(
        encode_frame(&StratumMessage::MiningJob(bad_job), &mut job_buf),
        Err(EncodeError::InvalidField)
    );

    // Closed mode with non-zero graffitiBudget must fail.
    let mut bad_closed = base_job;
    bad_closed.script_sig_len = 16;
    bad_closed.graffiti_budget = 1;
    assert_eq!(
        encode_frame(&StratumMessage::MiningJob(bad_closed), &mut job_buf),
        Err(EncodeError::InvalidField)
    );

    // Closed mode with no room for minerExtranonce must fail.
    let mut bad_closed_full = base_job;
    bad_closed_full.script_sig_len = 2;
    bad_closed_full.graffiti_budget = 0;
    assert_eq!(
        encode_frame(&StratumMessage::MiningJob(bad_closed_full), &mut job_buf),
        Err(EncodeError::InvalidField)
    );

    // Malformed templateVouts must fail.
    let mut bad_vouts = base_job;
    bad_vouts.template_vouts = &[0; 10];
    assert_eq!(
        encode_frame(&StratumMessage::MiningJob(bad_vouts), &mut job_buf),
        Err(EncodeError::InvalidField)
    );

    // Segment 0 blob ordering: scriptSigHead after templateVouts must be rejected on decode.
    let mut out_of_order = hex_decode(TV3_MINING_JOB);
    // Point scriptSigHead (Word 12, bytes 96..103) to Word 33 (offset = 33 - 13 = 20, len = 7).
    let bad_head_ptr: u64 = 1u64 | (20u64 << 2) | (2u64 << 32) | (7u64 << 35);
    out_of_order[96..104].copy_from_slice(&bad_head_ptr.to_le_bytes());
    assert_eq!(
        decode_payload(&out_of_order),
        Err(DecodeError::InvalidField)
    );
}

#[test]
fn check_target_little_endian_comparison() {
    let mut target = [0u8; 32];
    target[30] = 0x01;

    // Equal meets target.
    assert!(check_target(&target, &target));

    // Strictly lower in high byte meets target even if lower bytes are 0xFF.
    let mut lower = [0xFFu8; 32];
    lower[30] = 0x00;
    lower[31] = 0x00;
    assert!(check_target(&lower, &target));

    // Higher in lowest byte fails when upper bytes are equal.
    let mut higher_low = target;
    higher_low[0] = 0x01;
    assert!(!check_target(&higher_low, &target));

    // Higher in MSB fails.
    let mut higher_msb = [0u8; 32];
    higher_msb[31] = 0x01;
    assert!(!check_target(&higher_msb, &target));
}

// --- Section 8.1 & 8.2 Legacy Coinbase Streaming, Budgets, Merkle, Header ---

#[test]
fn vector_8_1_legacy_coinbase_stream_and_budgets() {
    let raw = hex_decode(TV3_MINING_JOB);
    let StratumMessage::MiningJob(job) = decode_frame(&raw).expect("TV3 decodes") else {
        panic!("expected MiningJob");
    };

    let parts = CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        template_graffiti: job.template_graffiti,
        miner_graffiti: &[],
        script_sig_tail: job.script_sig_tail,
        miner_vout_count: 0,
        miner_vouts: &[],
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    };

    let mut streamed = Vec::new();
    let len = stream_legacy_coinbase(&parts, |chunk| streamed.extend_from_slice(chunk));
    assert_eq!(len, 113);
    assert_eq!(streamed, hex_decode(VECTOR_8_1_LEGACY_COINBASE));
    assert_eq!(vout_compact_size_delta(1, 0), 0);
    assert_eq!(coinbase_weight_need(len), Some(488));
}

#[test]
fn vector_8_2_legacy_coinbase_stream_and_txout() {
    let raw = hex_decode(TV3_MINING_JOB);
    let StratumMessage::MiningJob(job) = decode_frame(&raw).expect("TV3 decodes") else {
        panic!("expected MiningJob");
    };

    let p2pkh_script = hex_decode("76a914111111111111111111111111111111111111111188ac");
    let mut txout_buf = [0u8; 64];
    let txout_len =
        build_txout(362_500_000, &p2pkh_script, &mut txout_buf).expect("build_txout must succeed");
    assert_eq!(txout_len, 34);
    assert_eq!(
        &txout_buf[..txout_len],
        hex_decode("a04f9b15000000001976a914111111111111111111111111111111111111111188ac")
            .as_slice()
    );

    let parts = CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        template_graffiti: job.template_graffiti,
        miner_graffiti: b"axe01",
        script_sig_tail: job.script_sig_tail,
        miner_vout_count: 1,
        miner_vouts: &txout_buf[..txout_len],
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    };

    let mut streamed = Vec::new();
    let len = stream_legacy_coinbase(&parts, |chunk| streamed.extend_from_slice(chunk));
    assert_eq!(len, 152);
    assert_eq!(streamed, hex_decode(VECTOR_8_2_LEGACY_COINBASE));
    assert_eq!(vout_compact_size_delta(1, 1), 0);
    assert_eq!(vout_compact_size_delta(252, 1), 2);
    assert_eq!(coinbase_weight_need(len), Some(644));
}

#[test]
fn compact_size_roundtrip_and_non_minimal_rejection() {
    let cases = [
        (0u64, 1usize),
        (252, 1),
        (253, 3),
        (0xFFFF, 3),
        (0x1_0000, 5),
        (0xFFFF_FFFF, 5),
        (0x1_0000_0000, 9),
    ];
    for (val, expected_len) in cases {
        assert_eq!(compact_size_len(val), expected_len);
        let mut buf = [0u8; 9];
        let written = write_compact_size(val, &mut buf);
        assert_eq!(written, expected_len);
        let mut off = 0;
        assert_eq!(read_compact_size(&buf[..written], &mut off), Some(val));
        assert_eq!(off, written);
    }

    // Non-minimal encodings must be rejected.
    let mut off = 0;
    assert_eq!(read_compact_size(&[0xFD, 0xFC, 0x00], &mut off), None);
    off = 0;
    assert_eq!(
        read_compact_size(&[0xFE, 0xFF, 0xFF, 0x00, 0x00], &mut off),
        None
    );
}

#[cfg(feature = "sha2")]
#[test]
fn vector_8_1_merkle_and_pow_hash() {
    use stratum_local::{build_block_header, compute_merkle_root, header_hash};

    let raw = hex_decode(TV3_MINING_JOB);
    let StratumMessage::MiningJob(job) = decode_frame(&raw).expect("TV3 decodes") else {
        panic!("expected MiningJob");
    };

    let result = compute_merkle_root(&CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        template_graffiti: job.template_graffiti,
        miner_graffiti: &[],
        script_sig_tail: job.script_sig_tail,
        miner_vout_count: 0,
        miner_vouts: &[],
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    });

    assert_eq!(result.legacy_tx_len, 113);
    assert_eq!(
        result.coinbase_txid.as_slice(),
        hex_decode("37316709c17a99fc354a2f4606b4ead5463fd80111112545f1ad7fff765bdcda").as_slice()
    );
    assert_eq!(
        result.merkle_root.as_slice(),
        hex_decode("97f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068884bda0d").as_slice()
    );

    let header = build_block_header(
        0x2000_2000,
        job.prev_hash,
        &result.merkle_root,
        1_700_000_010,
        job.nbits,
        0x1234_5678,
    );
    assert_eq!(
        header.as_slice(),
        hex_decode(
            "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000\
             0000000097f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068\
             884bda0d0af15365978a051778563412"
        )
        .as_slice()
    );
    assert_eq!(
        header_hash(&header).as_slice(),
        hex_decode("e769ea5d9145517d97eb0d2747babba246c67c3e13c1b3d60a10862d2bb588fb").as_slice()
    );
}

#[cfg(feature = "sha2")]
#[test]
fn vector_8_2_merkle_and_pow_hash() {
    use stratum_local::{build_block_header, compute_merkle_root, header_hash};

    let raw = hex_decode(TV3_MINING_JOB);
    let StratumMessage::MiningJob(job) = decode_frame(&raw).expect("TV3 decodes") else {
        panic!("expected MiningJob");
    };
    let miner_vouts = hex_decode(
        "a04f9b15000000001976a914111111111111111111111111111111111111111188ac",
    );

    let result = compute_merkle_root(&CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01],
        template_graffiti: job.template_graffiti,
        miner_graffiti: b"axe01",
        script_sig_tail: job.script_sig_tail,
        miner_vout_count: 1,
        miner_vouts: &miner_vouts,
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    });

    assert_eq!(result.legacy_tx_len, 152);
    assert_eq!(
        result.coinbase_txid.as_slice(),
        hex_decode("0526441abfef694f9d6b0d161948bbe6f09b3c98a62d78267984cd4cc5036cd0").as_slice()
    );
    assert_eq!(
        result.merkle_root.as_slice(),
        hex_decode("a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a4631b503724").as_slice()
    );

    let header = build_block_header(
        0x2000_2000,
        job.prev_hash,
        &result.merkle_root,
        1_700_000_010,
        job.nbits,
        0x1234_5679,
    );
    assert_eq!(
        header.as_slice(),
        hex_decode(
            "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000\
             00000000a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a463\
             1b5037240af15365978a051779563412"
        )
        .as_slice()
    );
    assert_eq!(
        header_hash(&header).as_slice(),
        hex_decode("20f9a0a5664ccc83d9498be69d46c1d4cc2235c43dff5541194156eab6e270fb").as_slice()
    );
}

// --- Section 9: High-Bit Extranonce Partitioning Vectors ---

#[test]
fn vector_9_1_prefix_slicer_encode_and_decode() {
    let cases: &[(u32, &[u8])] = &[
        (0, &[0x00]),
        (1, &[0x01]),
        (63, &[0x3F]),
        (127, &[0x7F]),
        (128, &[0x80, 0x00]),
        (129, &[0x80, 0x01]),
        (1000, &[0x83, 0x68]),
        (16_511, &[0xBF, 0xFF]),
        (16_512, &[0xC0, 0x00, 0x00]),
        (16_513, &[0xC0, 0x00, 0x01]),
        (100_000, &[0xC1, 0x46, 0x20]),
        (2_113_663, &[0xDF, 0xFF, 0xFF]),
        (2_113_664, &[0xE0, 0x00, 0x00, 0x00]),
        (2_113_665, &[0xE0, 0x00, 0x00, 0x01]),
        (270_549_119, &[0xEF, 0xFF, 0xFF, 0xFF]),
    ];

    for &(slot, expected) in cases {
        assert_eq!(slot_encoded_len(slot), Some(expected.len()));
        let mut out = [0u8; MAX_PREFIX_LEN];
        let len = encode_slot(slot, &mut out).expect("valid slot must encode");
        assert_eq!(&out[..len], expected, "mismatch for slot {slot}");
        assert_eq!(decode_slot(expected), Some(slot));
        assert!(is_valid_prefix(expected));
    }

    // Slot above Tier 3 max must fail.
    let mut out = [0u8; MAX_PREFIX_LEN];
    assert_eq!(slot_encoded_len(MAX_SLOT_ID + 1), None);
    assert_eq!(encode_slot(MAX_SLOT_ID + 1, &mut out), None);
}

#[test]
fn vector_9_3_prefix_validation_predicates() {
    let cases: &[(&[u8], usize, bool)] = &[
        (&[0x00], 1, true),
        (&[0x7F], 1, true),
        (&[0x80, 0x00], 2, true),
        (&[0xBF, 0xFF], 2, true),
        (&[0xC0, 0x00, 0x00], 3, true),
        (&[0xDF, 0xFF, 0xFF], 3, true),
        (&[0xE0, 0x00, 0x00, 0x00], 4, true),
        (&[0xEF, 0xFF, 0xFF, 0xFF], 4, true),
        (&[0x80], 2, false),
        (&[0xC0, 0x00], 3, false),
        (&[0xE0, 0x00, 0x00], 4, false),
        (&[0xF0, 0x00, 0x00, 0x00], 0, false),
        (&[0xFF, 0xFF, 0xFF, 0xFF], 0, false),
    ];

    for &(bytes, expected_len, valid) in cases {
        assert_eq!(prefix_len(bytes[0]), expected_len);
        assert_eq!(is_valid_prefix(bytes), valid);
        assert_eq!(decode_slot(bytes).is_some(), valid);
    }

    assert!(!is_valid_prefix(&[]));
    assert_eq!(decode_slot(&[]), None);
}

// --- Address Decoding Tests ---

#[cfg(feature = "address")]
#[test]
fn address_decoding_vectors() {
    use stratum_local::{AddressError, MAX_SCRIPT_PUBKEY_LEN, decode_script_pubkey};

    let mut out = [0u8; MAX_SCRIPT_PUBKEY_LEN];

    // Mainnet P2PKH (genesis coinbase).
    let n = decode_script_pubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", &mut out)
        .expect("valid mainnet P2PKH");
    assert_eq!(
        &out[..n],
        hex_decode("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").as_slice()
    );

    // Mainnet P2SH.
    let n = decode_script_pubkey("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", &mut out)
        .expect("valid mainnet P2SH");
    assert_eq!(
        &out[..n],
        hex_decode("a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87").as_slice()
    );

    // BIP 173 P2WPKH (mainnet).
    let n = decode_script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &mut out)
        .expect("valid mainnet P2WPKH");
    assert_eq!(
        &out[..n],
        hex_decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").as_slice()
    );

    // BIP 173 P2WSH (testnet, uppercase).
    let n = decode_script_pubkey(
        "TB1QRP33G0Q5C5TXSP9ARYSRX4K6ZDKFS4NCE4XJ0GDCCCEFVPYSXF3Q0SL5K7",
        &mut out,
    )
    .expect("valid uppercase testnet P2WSH");
    assert_eq!(
        &out[..n],
        hex_decode("00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")
            .as_slice()
    );

    // BIP 350 P2TR (mainnet, witness v1, bech32m).
    let n = decode_script_pubkey(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        &mut out,
    )
    .expect("valid mainnet P2TR");
    assert_eq!(
        &out[..n],
        hex_decode("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .as_slice()
    );

    // Regtest P2WPKH.
    let n = decode_script_pubkey("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", &mut out)
        .expect("valid regtest P2WPKH");
    assert_eq!(
        &out[..n],
        hex_decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").as_slice()
    );

    // Error cases.
    assert_eq!(
        decode_script_pubkey("", &mut out),
        Err(AddressError::InvalidFormat)
    );
    assert_eq!(
        decode_script_pubkey("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &mut out),
        Err(AddressError::InvalidFormat)
    );
    assert_eq!(
        decode_script_pubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", &mut out),
        Err(AddressError::BadChecksum)
    );
    assert_eq!(
        decode_script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", &mut out),
        Err(AddressError::BadChecksum)
    );
    // Double separator producing invalid HRP "bc1" must be rejected.
    assert_eq!(
        decode_script_pubkey("bc11qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &mut out),
        Err(AddressError::InvalidFormat)
    );
}

// --- Cancellation-Safe FrameBuffer Tests ---

#[cfg(feature = "embedded-io-async")]
mod frame_buffer_tests {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use embedded_io_async::{ErrorType, Read};
    use stratum_local::{FrameBuffer, FrameError, StratumMessage, decode_payload};

    use super::{TV2_REGISTER_RESPONSE, TV3_MINING_JOB, hex_decode};

    struct TrickleReader<'a> {
        data: &'a [u8],
        pos: usize,
        yield_every_read: bool,
        pending_next: bool,
    }

    impl ErrorType for TrickleReader<'_> {
        type Error = embedded_io_async::ErrorKind;
    }

    impl Read for TrickleReader<'_> {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            struct YieldOnce(bool);
            impl core::future::Future for YieldOnce {
                type Output = ();
                fn poll(
                    mut self: core::pin::Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<()> {
                    if self.0 {
                        self.0 = false;
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                }
            }

            if self.yield_every_read && self.pending_next {
                self.pending_next = false;
                YieldOnce(true).await;
            }
            self.pending_next = true;

            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn frame_buffer_cancellation_safe_reads() {
        let mut stream = hex_decode(TV2_REGISTER_RESPONSE);
        stream.extend_from_slice(&hex_decode(TV3_MINING_JOB));

        let mut reader = TrickleReader {
            data: &stream,
            pos: 0,
            yield_every_read: true,
            pending_next: true,
        };
        let mut fb: FrameBuffer<512> = FrameBuffer::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Poll once, drop the future (simulating cancellation mid-header/mid-payload),
        // and resume until TV2 is ready.
        while !fb.is_ready() {
            let mut fut = pin!(fb.read_frame(&mut reader));
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                res.expect("TV2 read_frame must succeed");
            }
        }
        let tv2_payload = fb.frame().expect("TV2 frame ready");
        assert!(matches!(
            decode_payload(tv2_payload),
            Ok(StratumMessage::RegisterResponse(_))
        ));
        fb.consume();

        // Now read TV3 from the same stream.
        while !fb.is_ready() {
            let mut fut = pin!(fb.read_frame(&mut reader));
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                res.expect("TV3 read_frame must succeed");
            }
        }
        let tv3_payload = fb.frame().expect("TV3 frame ready");
        assert!(matches!(
            decode_payload(tv3_payload),
            Ok(StratumMessage::MiningJob(_))
        ));
        fb.consume();

        // Invalid stream header (multi-segment) returns FrameError::InvalidLength.
        {
            let bad_len = [0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00];
            let mut bad_reader = TrickleReader {
                data: &bad_len,
                pos: 0,
                yield_every_read: false,
                pending_next: false,
            };
            let mut fut = pin!(fb.read_frame(&mut bad_reader));
            assert_eq!(
                fut.as_mut().poll(&mut cx),
                Poll::Ready(Err(FrameError::InvalidLength))
            );
        }

        // Unexpected EOF returns FrameError::Transport.
        {
            let eof_data: [u8; 2] = [0x00, 0x00];
            let mut eof_reader = TrickleReader {
                data: &eof_data,
                pos: 0,
                yield_every_read: false,
                pending_next: false,
            };
            let mut fut = pin!(fb.read_frame(&mut eof_reader));
            assert_eq!(
                fut.as_mut().poll(&mut cx),
                Poll::Ready(Err(FrameError::Transport))
            );
        }
    }
}
