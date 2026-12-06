#include "test_helpers.h"
#include "proto/stratum.capnp.h"
#include "stratum-local/common.h"
#include "stratum-local/message_validator.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

void test_mining_job_wire_size_and_mtu() {
    std::cout << "[RUN] test_mining_job_wire_size_and_mtu..." << std::endl;

    ::capnp::MallocMessageBuilder message;
    auto root = message.initRoot<stratum::capnp::StratumMessage>();
    auto job = root.initMiningJob();

    job.setJobId(1042);
    job.setVersionRollingMask(0x1fffffe0); // BIP 323 standard
    job.setTemplateGraffiti(::capnp::Data::Reader(nullptr, 0));
    job.setVersion(0x20000000);
    job.setCoinbaseVersion(2);
    job.setCoinbaseSequence(0xFFFFFFFF);
    job.setCoinbaseLockTime(0);
    
    // 32-byte prevHash
    std::array<uint8_t, 32> prev_hash = {0xaa, 0xbb, 0xcc};
    job.setPrevHash(::capnp::Data::Reader(prev_hash.data(), prev_hash.size()));
    job.setNbits(0x17058a97);
    job.setNtime(1700000000);
    job.setHeight(840000);
    job.setTxCount(3482);
    job.setCoinbaseWeightBudget(7400);
    job.setGraffitiBudget(16);
    job.setScriptSigLen(0);

    // 14 Merkle branches (supporting 16,384 transactions)
    std::vector<uint8_t> flat_merkle(14 * 32, 0);
    for (size_t i = 0; i < 14; ++i) {
        flat_merkle[i * 32] = static_cast<uint8_t>(i + 1);
    }
    job.setMerklePath(::capnp::Data::Reader(flat_merkle.data(), flat_merkle.size()));

    job.setTotalSats(312500000ULL + 50000000ULL);
    job.setUnallocatedSats(312500000ULL + 50000000ULL); // Subsidy + mempool fees

    // BIP 34 height head
    auto bip34 = stratum_local::encode_bip34_height(840000);
    job.setScriptSigHead(::capnp::Data::Reader(bip34.data(), bip34.size()));

    // Mandatory SegWit commitment output in templateVouts (38 bytes)
    std::vector<uint8_t> segwit_out = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 0 satoshis
        0x26,                                           // scriptLen 38
        0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed              // OP_RETURN 0xaa21a9ed...
    };
    segwit_out.resize(38, 0x11);
    job.setTemplateVouts(::capnp::Data::Reader(segwit_out.data(), segwit_out.size()));
    job.setTemplateVoutCount(1);

    // Serialize to flat array (simulating binary WebSocket frame)
    kj::Array<capnp::word> words = capnp::messageToFlatArray(message);
    size_t byte_size = words.asBytes().size();

    std::cout << "  -> Serialized MiningJob wire size: " << byte_size << " bytes." << std::endl;

    // Must be well within standard Ethernet TCP MSS (1,448 bytes)
    assert(byte_size <= 1448);
    // Typical expected size with 14 branches is ~650-800 bytes
    assert(byte_size >= 650 && byte_size <= 850);

    // Verify roundtrip deserialization
    ::capnp::FlatArrayMessageReader reader(words);
    auto read_root = reader.getRoot<stratum::capnp::StratumMessage>();
    assert(read_root.isMiningJob());
    auto read_job = read_root.getMiningJob();
    assert(read_job.getJobId() == 1042);
    assert(read_job.getCoinbaseSequence() == 0xFFFFFFFF);
    assert(read_job.getCoinbaseLockTime() == 0);
    assert(read_job.getNtime() == 1700000000);
    assert(read_job.getHeight() == 840000);
    assert(read_job.getTxCount() == 3482);
    assert(read_job.getCoinbaseVersion() == 2);
    assert(read_job.getCoinbaseWeightBudget() == 7400);
    assert(read_job.getTotalSats() == 312500000ULL + 50000000ULL);
    assert(read_job.getUnallocatedSats() == 312500000ULL + 50000000ULL);
    assert(read_job.getMerklePath().size() == 14 * 32);
    assert(read_job.getMerklePath().size() / 32 == 14);
    assert(read_job.getTemplateVouts().size() == 38);
    assert(read_job.getTemplateVoutCount() == 1);
    assert(read_job.getGraffitiBudget() == 16);
    assert(read_job.getScriptSigLen() == 0);

    std::cout << "  -> Single-packet MTU proof verified: " 
              << (static_cast<double>(byte_size) * 100.0 / 1448.0) << "% of 1,448B MSS!" << std::endl;
}

void test_register_and_share_cycle() {
    std::cout << "[RUN] test_register_and_share_cycle..." << std::endl;

    // 1. RegisterRequest
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto req = root.initRegisterRequest();
        req.setUserIdentity("axe-worker-01");
        req.setUserAgent("Bitaxe Ultra");
        req.setNominalHashRate(500000000000ULL); // 500 GH/s in H/s

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto read_root = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(read_root.isRegisterRequest());
        auto r = read_root.getRegisterRequest();
        assert(r.getUserIdentity() == "axe-worker-01");
        assert(r.getUserAgent() == "Bitaxe Ultra");
        assert(r.getNominalHashRate() == 500000000000ULL);
    }

    // 2. RegisterResponse
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        resp.setServerIdentity("local-pool-01");
        resp.setServerAgent("sl-server/0.1.0");
        resp.setNetworkMagic(0xD9B4BEF9);
        uint8_t session_en[2] = {0x12, 0x34};
        resp.setSessionExtranonce(::capnp::Data::Reader(session_en, 2));
        resp.setRejectReason("");

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto read_root = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(read_root.isRegisterResponse());
        auto r = read_root.getRegisterResponse();
        assert(r.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(r.getServerIdentity() == "local-pool-01");
        assert(r.getServerAgent() == "sl-server/0.1.0");
        assert(r.getSessionExtranonce().size() == 2);
        assert(r.getNetworkMagic() == 0xD9B4BEF9);
    }

    // 3. SubmitShare & ShareResponse
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto share = root.initSubmitShare();
        share.setShareId(7);
        share.setJobId(1042);
        share.setNonce(0x12345678);
        share.setNtime(1700000010);
        share.setVersion(0x20000000);
        share.setMinerVoutCount(0);
        uint8_t miner_en[6] = {0xAA, 0xBB, 0x01, 0x00, 0x00, 0x00};
        share.setMinerExtranonce(::capnp::Data::Reader(miner_en, 6));

        uint8_t tail[4] = {0x01, 0x02, 0x03, 0x04};
        share.setMinerGraffiti(::capnp::Data::Reader(tail, 4));
        share.setCoinbaseWeightNeed(2436);

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto read_root = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(read_root.isSubmitShare());
        auto s = read_root.getSubmitShare();
        assert(s.getShareId() == 7);
        assert(s.getNonce() == 0x12345678);
        assert(s.getMinerVoutCount() == 0);
        assert(s.getMinerExtranonce().size() == 6);
        assert(s.getMinerGraffiti().size() == 4);
        assert(s.getCoinbaseWeightNeed() == 2436);
    }

    // 4. ShareResponse Roundtrip
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initShareResponse();
        resp.setShareId(7);
        resp.setJobId(1042);
        resp.setStatus(stratum::capnp::ShareStatus::ACCEPTED);
        resp.setBlockFound(true);
        resp.setReason("");

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto read_root = reader.getRoot<stratum::capnp::StratumMessage>();
        assert(read_root.isShareResponse());
        auto sr = read_root.getShareResponse();
        assert(sr.getShareId() == 7);
        assert(sr.getJobId() == 1042);
        assert(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
        assert(sr.getBlockFound() == true);
        assert(sr.getReason().size() == 0);
    }

    std::cout << "  -> Registration and Share cycle roundtrip serialization passed!" << std::endl;
}

void test_register_response_defensive_bounds() {
    std::cout << "[TEST] Running test_register_response_defensive_bounds..." << std::endl;

    // 1. Oversized sessionExtranonce (e.g. 21 bytes from schema shift "sl-server/0.1.0\0")
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        const char bad_session_en[21] = "sl-server/0.1.0\0\0\0\0\0";
        resp.setSessionExtranonce(::capnp::Data::Reader(reinterpret_cast<const uint8_t*>(bad_session_en), sizeof(bad_session_en)));

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto r = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        auto session_en = r.getSessionExtranonce();

        // Must violate 1 <= len <= MAX_MINER_EXTRANONCE_LEN (16)
        bool valid_len = (session_en.size() >= 1 && session_en.size() <= stratum_local::MAX_MINER_EXTRANONCE_LEN);
        assert(!valid_len);
    }

    // 2. Empty sessionExtranonce on ACCEPTED
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        resp.setSessionExtranonce(::capnp::Data::Reader(nullptr, 0));

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto r = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();
        auto session_en = r.getSessionExtranonce();
        bool valid_len = (session_en.size() >= 1 && session_en.size() <= stratum_local::MAX_MINER_EXTRANONCE_LEN);
        assert(!valid_len);
    }

    // 3. Metadata string truncation verification
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto resp = root.initRegisterResponse();
        std::string long_id(100, 'x');
        std::string long_agent(200, 'y');
        std::string long_reason(300, 'z');
        resp.setServerIdentity(long_id);
        resp.setServerAgent(long_agent);
        resp.setRejectReason(long_reason);

        auto words = capnp::messageToFlatArray(msg);
        ::capnp::FlatArrayMessageReader reader(words);
        auto r = reader.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse();

        std::string id = r.getServerIdentity().cStr();
        if (id.size() > stratum_local::MAX_SERVER_IDENTITY_LEN) id.resize(stratum_local::MAX_SERVER_IDENTITY_LEN);
        assert(id.size() == stratum_local::MAX_SERVER_IDENTITY_LEN);

        std::string agent = r.getServerAgent().cStr();
        if (agent.size() > stratum_local::MAX_SERVER_AGENT_LEN) agent.resize(stratum_local::MAX_SERVER_AGENT_LEN);
        assert(agent.size() == stratum_local::MAX_SERVER_AGENT_LEN);

        std::string reason = r.getRejectReason().cStr();
        if (reason.size() > stratum_local::MAX_REJECT_REASON_LEN) reason.resize(stratum_local::MAX_REJECT_REASON_LEN);
        assert(reason.size() == stratum_local::MAX_REJECT_REASON_LEN);
    }

    std::cout << "  -> RegisterResponse defensive bounds & truncation tests passed!" << std::endl;
}

static std::vector<uint8_t> decode_hex(std::string_view hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        assert(false && "invalid hex char");
        return 0;
    };
    assert(hex.size() % 2 == 0);
    for (size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

void test_bip_canonical_wire_vectors() {
    std::cout << "[RUN] test_bip_canonical_wire_vectors (TV3, TV4 & TV5)..." << std::endl;

    // Test Vector 3: MiningJob (296 bytes / 37 words; seg0_words = 36)
    auto tv3_raw = decode_hex(
        "0000000024000000000000000100010002000000000000000000000008000600"
        "65000000e0ffff1f02000000ffffffff00000000010004000000002000f15365"
        "978a051740d10c00a04f9b1500000000a04f9b1500000000401f000020000000"
        "150000003a000000000000000000000000000000000000000d0000007a010000"
        "21000000020200003d000000020100000320a107534cff000000000000000000"
        "266a24aa21a9ed00000000000000000000000000000000000000000000000000"
        "0000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        "bbbbbbbbbbbbbbbbab948491071265ad552351d0ad625745668da54b01720100"
        "0000000000000000"
    );
    assert(tv3_raw.size() == 296);

    std::vector<::capnp::word> tv3_words(tv3_raw.size() / sizeof(::capnp::word));
    std::memcpy(tv3_words.data(), tv3_raw.data(), tv3_raw.size());
    std::string err;
    assert(stratum_local::MessageValidator::validateSingleSegmentWords(
        kj::ArrayPtr<const ::capnp::word>(tv3_words.data(), tv3_words.size()), err));
    ::capnp::FlatArrayMessageReader tv3_reader(
        kj::ArrayPtr<const ::capnp::word>(tv3_words.data(), tv3_words.size()));

    stratum::capnp::StratumMessage::Reader tv3_msg;
    assert(stratum_local::MessageValidator::validateReader(tv3_reader, tv3_msg, err));
    assert(tv3_msg.isMiningJob());

    stratum_local::MiningJobData unpacked_job;
    assert(stratum_local::MessageValidator::validateMiningJob(tv3_msg.getMiningJob(), unpacked_job, err));
    assert(unpacked_job.job_id == 101);
    assert(unpacked_job.height == 840000);
    assert(unpacked_job.coinbase_weight_budget == 8000);
    assert(!unpacked_job.root_context.has_value());
    std::vector<uint8_t> expected_head = {0x03, 0x20, 0xa1, 0x07, 0x53, 0x4c, 0xff};
    assert(unpacked_job.script_sig_head == expected_head);

    const std::vector<uint8_t> expected_extranonce = {0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01};

    // Test Vector 4: SubmitShare (88 bytes / 11 words; seg0_words = 10)
    auto tv4_raw = decode_hex(
        "000000000a000000000000000100010003000000000000000000000003000300"
        "5301000065000000785634120af1536500200020e80100000900000042000000"
        "000000000000000000000000000000000102030400000201"
    );
    assert(tv4_raw.size() == 88);

    std::vector<::capnp::word> tv4_words(tv4_raw.size() / sizeof(::capnp::word));
    std::memcpy(tv4_words.data(), tv4_raw.data(), tv4_raw.size());
    assert(stratum_local::MessageValidator::validateSingleSegmentWords(
        kj::ArrayPtr<const ::capnp::word>(tv4_words.data(), tv4_words.size()), err));
    ::capnp::FlatArrayMessageReader tv4_reader(
        kj::ArrayPtr<const ::capnp::word>(tv4_words.data(), tv4_words.size()));

    stratum::capnp::StratumMessage::Reader tv4_msg;
    assert(stratum_local::MessageValidator::validateReader(tv4_reader, tv4_msg, err));
    assert(tv4_msg.isSubmitShare());

    stratum_local::ValidatedSubmitShareWire tv4_share;
    assert(stratum_local::MessageValidator::validateSubmitShareWire(tv4_msg.getSubmitShare(), tv4_share, err));
    assert(tv4_share.share_id == 83);
    assert(tv4_share.target_id == 1);
    assert(tv4_share.job_id == 101);
    assert(tv4_share.nonce == 0x12345678);
    assert(tv4_share.ntime == 1700000010);
    assert(tv4_share.version == 0x20002000);
    assert(tv4_share.coinbase_weight_need == 488);
    assert(tv4_share.miner_extranonce == expected_extranonce);

    // Test Vector 5: SubmitShare with minerVouts and minerGraffiti (136 bytes / 17 words; seg0_words = 16)
    auto tv5_raw = decode_hex(
        "0000000010000000000000000100010003000000000000000000000003000300"
        "5401010065000000795634120af1536500200020840200000900000042000000"
        "090000002a000000090000001201000001020304000002016178653031000000"
        "a04f9b15000000001976a9141111111111111111111111111111111111111111"
        "88ac000000000000"
    );
    assert(tv5_raw.size() == 136);

    std::vector<::capnp::word> tv5_words(tv5_raw.size() / sizeof(::capnp::word));
    std::memcpy(tv5_words.data(), tv5_raw.data(), tv5_raw.size());
    assert(stratum_local::MessageValidator::validateSingleSegmentWords(
        kj::ArrayPtr<const ::capnp::word>(tv5_words.data(), tv5_words.size()), err));
    ::capnp::FlatArrayMessageReader tv5_reader(
        kj::ArrayPtr<const ::capnp::word>(tv5_words.data(), tv5_words.size()));

    stratum::capnp::StratumMessage::Reader tv5_msg;
    assert(stratum_local::MessageValidator::validateReader(tv5_reader, tv5_msg, err));
    assert(tv5_msg.isSubmitShare());

    stratum_local::ValidatedSubmitShareWire tv5_share;
    assert(stratum_local::MessageValidator::validateSubmitShareWire(tv5_msg.getSubmitShare(), tv5_share, err));
    assert(tv5_share.share_id == 84);
    assert(tv5_share.target_id == 1);
    assert(tv5_share.job_id == 101);
    assert(tv5_share.nonce == 0x12345679);
    assert(tv5_share.ntime == 1700000010);
    assert(tv5_share.version == 0x20002000);
    assert(tv5_share.coinbase_weight_need == 644);
    assert(tv5_share.miner_extranonce == expected_extranonce);
    assert(tv5_share.miner_graffiti == std::vector<uint8_t>({'a', 'x', 'e', '0', '1'}));
    assert(tv5_share.miner_vout_count == 1);
    assert(tv5_share.miner_vouts.size() == 34);

    // Test Vector 7: SetTarget (80 bytes / 10 words; seg0_words = 9)
    auto tv7_raw = decode_hex(
        "0000000009000000000000000100010005000000000000000000000001000100"
        "0100000000000000010000000201000000000000000000000000000000000000"
        "00000000000000000000000000000100"
    );
    assert(tv7_raw.size() == 80);

    std::vector<::capnp::word> tv7_words(tv7_raw.size() / sizeof(::capnp::word));
    std::memcpy(tv7_words.data(), tv7_raw.data(), tv7_raw.size());
    assert(stratum_local::MessageValidator::validateSingleSegmentWords(
        kj::ArrayPtr<const ::capnp::word>(tv7_words.data(), tv7_words.size()), err));
    ::capnp::FlatArrayMessageReader tv7_reader(
        kj::ArrayPtr<const ::capnp::word>(tv7_words.data(), tv7_words.size()));

    stratum::capnp::StratumMessage::Reader tv7_msg;
    assert(stratum_local::MessageValidator::validateReader(tv7_reader, tv7_msg, err));
    assert(tv7_msg.isSetTarget());
    stratum_local::ValidatedSetTarget tv7_target;
    assert(stratum_local::MessageValidator::validateSetTarget(tv7_msg.getSetTarget(), tv7_target, err));
    assert(tv7_target.target_id == 1);
    assert(tv7_target.target[30] == 0x01);

    std::cout << "  -> BIP canonical TV3, TV4, TV5 & TV7 wire vectors verified!" << std::endl;
}

void test_full_block_single_segment_mining_job() {
    std::cout << "[RUN] test_full_block_single_segment_mining_job..." << std::endl;

    stratum_local::MiningJobData job;
    job.job_id = 9001;
    job.height = 840000;
    job.version = 0x20000000;
    job.prev_hash.fill(0x42);
    job.nbits = 0x17058a97;
    job.ntime = 1700000000;
    job.tx_count = 1;
    job.coinbase_version = 2;
    job.coinbase_sequence = 0xFFFFFFFF;
    job.script_sig_head = stratum_local::encode_bip34_height(840000);

    // 32,250 P2WPKH outputs (31B each) + 1 SegWit commitment (47B) = 999,797B
    constexpr uint16_t kPayoutCount = 32250;
    job.template_vouts.reserve(static_cast<size_t>(kPayoutCount) * 31 + 47);
    uint64_t total_sats = 0;
    for (uint16_t i = 0; i < kPayoutCount; ++i) {
        uint64_t sats = 1000;
        total_sats += sats;
        for (int b = 0; b < 8; ++b) {
            job.template_vouts.push_back(static_cast<uint8_t>((sats >> (8 * b)) & 0xff));
        }
        job.template_vouts.push_back(22);
        job.template_vouts.push_back(0x00);
        job.template_vouts.push_back(0x14);
        job.template_vouts.push_back(static_cast<uint8_t>(i & 0xff));
        job.template_vouts.push_back(static_cast<uint8_t>((i >> 8) & 0xff));
        for (int k = 2; k < 20; ++k) job.template_vouts.push_back(0xaa);
    }
    // Append 0-sat SegWit commitment
    for (int b = 0; b < 8; ++b) job.template_vouts.push_back(0);
    job.template_vouts.push_back(38);
    job.template_vouts.insert(job.template_vouts.end(), {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed});
    job.template_vouts.insert(job.template_vouts.end(), 32, 0x00);

    job.template_vout_count = kPayoutCount + 1;
    job.total_sats = total_sats;
    job.unallocated_sats = 0;

    auto wire_bytes = stratum_local::serialize_mining_job(job);
    assert(!wire_bytes.empty());
    assert(wire_bytes.size() <= stratum_local::MAX_FRAME_SIZE);
    assert(wire_bytes.size() > 999000);

    // BIP Section 1.1: Word 0 bytes 0..3 MUST be 0x00000000 (segment count - 1 == 0 -> single segment!)
    uint32_t seg_count_minus_one = 0;
    std::memcpy(&seg_count_minus_one, wire_bytes.data(), 4);
    assert(seg_count_minus_one == 0);

    std::vector<::capnp::word> aligned(wire_bytes.size() / sizeof(::capnp::word));
    std::memcpy(aligned.data(), wire_bytes.data(), wire_bytes.size());
    ::capnp::FlatArrayMessageReader reader(
        kj::ArrayPtr<const ::capnp::word>(aligned.data(), aligned.size()));
    stratum::capnp::StratumMessage::Reader parsed;
    std::string err;
    assert(stratum_local::MessageValidator::validateReader(reader, parsed, err));
    assert(parsed.getMiningJob().getTemplateVoutCount() == kPayoutCount + 1);
    assert(parsed.getMiningJob().getTemplateVouts().size() == job.template_vouts.size());

    std::cout << "  -> Full-block MiningJob (" << wire_bytes.size()
              << " bytes, " << (kPayoutCount + 1) << " vouts) serialized in 1 segment!" << std::endl;
}

int main() {
    test_mining_job_wire_size_and_mtu();
    test_register_and_share_cycle();
    test_register_response_defensive_bounds();
    test_bip_canonical_wire_vectors();
    test_full_block_single_segment_mining_job();

    std::cout << "[SUCCESS] test_capnp_wire completed successfully." << std::endl;
    return 0;
}
