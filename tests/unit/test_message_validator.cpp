#include "stratum-local/message_validator.h"
#include <iostream>
#include <cassert>
#include <capnp/message.h>
#include <capnp/serialize.h>

using namespace stratum_local;

void test_validate_register_request() {
    std::cout << "[TEST] Running test_validate_register_request..." << std::endl;

    // Normal valid request
    {
        ::capnp::MallocMessageBuilder msg;
        auto req = msg.initRoot<stratum::capnp::RegisterRequest>();
        req.setUserIdentity("miner_worker_1");
        req.setUserAgent("Bitaxe/2.15.0");
        req.setNominalHashRate(500000000000ULL);

        ValidatedRegisterRequest out;
        std::string err;
        assert(MessageValidator::validateRegisterRequest(req, out, err));
        assert(out.user_identity == "miner_worker_1");
        assert(out.user_agent == "Bitaxe/2.15.0");
        assert(out.nominal_hash_rate == 500000000000ULL);
    }

    // Oversized userIdentity (> 64 bytes) is rejected (BIP Appendix B.1)
    {
        ::capnp::MallocMessageBuilder msg;
        auto req = msg.initRoot<stratum::capnp::RegisterRequest>();
        std::string long_id(MAX_USER_IDENTITY_LEN + 1, 'u');
        req.setUserIdentity(long_id);
        req.setUserAgent("Bitaxe/2.15.0");

        ValidatedRegisterRequest out;
        std::string err;
        assert(!MessageValidator::validateRegisterRequest(req, out, err));
        assert(err.find("userIdentity") != std::string::npos);
    }

    // Exact 64-byte userIdentity is accepted; oversized userAgent is truncated
    {
        ::capnp::MallocMessageBuilder msg;
        auto req = msg.initRoot<stratum::capnp::RegisterRequest>();
        std::string exact_id(MAX_USER_IDENTITY_LEN, 'u');
        std::string long_agent(200, 'a');
        req.setUserIdentity(exact_id);
        req.setUserAgent(long_agent);

        ValidatedRegisterRequest out;
        std::string err;
        assert(MessageValidator::validateRegisterRequest(req, out, err));
        assert(out.user_identity == exact_id);
        assert(out.user_agent.size() == MAX_USER_AGENT_LEN);
    }

    std::cout << "  -> test_validate_register_request passed!" << std::endl;
}

void test_validate_register_response() {
    std::cout << "[TEST] Running test_validate_register_response..." << std::endl;

    // 1. Valid accepted response
    {
        ::capnp::MallocMessageBuilder msg;
        auto resp = msg.initRoot<stratum::capnp::RegisterResponse>();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        resp.setServerIdentity("ocean-primary");
        resp.setServerAgent("sl-server/0.1.0");
        resp.setNetworkMagic(0xD9B4BEF9);
        uint8_t session_en_bytes[4] = {0x01, 0x02, 0x03, 0x04};
        resp.setSessionExtranonce(::capnp::Data::Reader(session_en_bytes, 4));

        ValidatedRegisterResponse out;
        std::string err;
        assert(MessageValidator::validateRegisterResponse(resp, out, err));
        assert(out.status == stratum::capnp::RegisterStatus::ACCEPTED);
        assert(out.server_identity == "ocean-primary");
        assert(out.server_agent == "sl-server/0.1.0");
        assert(out.network_magic == 0xD9B4BEF9);
        assert(out.session_extranonce.size() == 4);
    }

    // 2. Empty sessionExtranonce on ACCEPTED -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto resp = msg.initRoot<stratum::capnp::RegisterResponse>();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);

        ValidatedRegisterResponse out;
        std::string err;
        assert(!MessageValidator::validateRegisterResponse(resp, out, err));
        assert(!err.empty());
    }

    // 3. Oversized sessionExtranonce (> 8 bytes per BIP §4.2 / Appendix B.1) -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto resp = msg.initRoot<stratum::capnp::RegisterResponse>();
        resp.setStatus(stratum::capnp::RegisterStatus::ACCEPTED);
        uint8_t nine_bytes[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
        resp.setSessionExtranonce(::capnp::Data::Reader(nine_bytes, sizeof(nine_bytes)));

        ValidatedRegisterResponse out;
        std::string err;
        assert(!MessageValidator::validateRegisterResponse(resp, out, err));
        assert(!err.empty());
    }

    // 4. Rejected status with empty sessionExtranonce -> valid
    {
        ::capnp::MallocMessageBuilder msg;
        auto resp = msg.initRoot<stratum::capnp::RegisterResponse>();
        resp.setStatus(stratum::capnp::RegisterStatus::REJECTED);
        resp.setRejectReason("banned-worker");

        ValidatedRegisterResponse out;
        std::string err;
        assert(MessageValidator::validateRegisterResponse(resp, out, err));
        assert(out.status == stratum::capnp::RegisterStatus::REJECTED);
        assert(out.reject_reason == "banned-worker");
        assert(out.session_extranonce.empty());
    }

    // 5. String truncation on metadata fields
    {
        ::capnp::MallocMessageBuilder msg;
        auto resp = msg.initRoot<stratum::capnp::RegisterResponse>();
        resp.setStatus(stratum::capnp::RegisterStatus::REJECTED);
        resp.setServerIdentity(std::string(100, 's'));
        resp.setServerAgent(std::string(200, 'a'));
        resp.setRejectReason(std::string(300, 'r'));

        ValidatedRegisterResponse out;
        std::string err;
        assert(MessageValidator::validateRegisterResponse(resp, out, err));
        assert(out.server_identity.size() == MAX_SERVER_IDENTITY_LEN);
        assert(out.server_agent.size() == MAX_SERVER_AGENT_LEN);
        assert(out.reject_reason.size() == MAX_REJECT_REASON_LEN);
    }

    std::cout << "  -> test_validate_register_response passed!" << std::endl;
}

void test_validate_set_target() {
    std::cout << "[TEST] Running test_validate_set_target..." << std::endl;

    // Valid 32-byte target
    {
        ::capnp::MallocMessageBuilder msg;
        auto st = msg.initRoot<stratum::capnp::SetTarget>();
        std::array<uint8_t, 32> tgt{};
        tgt.fill(0x77);
        st.setTarget(::capnp::Data::Reader(tgt.data(), tgt.size()));
        st.setTargetId(7);

        ValidatedSetTarget out;
        std::string err;
        assert(MessageValidator::validateSetTarget(st, out, err));
        assert(out.target == tgt);
        assert(out.target_id == 7);
    }

    // Invalid length (empty or != 32 bytes)
    {
        ::capnp::MallocMessageBuilder msg;
        auto st = msg.initRoot<stratum::capnp::SetTarget>();

        ValidatedSetTarget out;
        std::string err;
        assert(!MessageValidator::validateSetTarget(st, out, err));

        uint8_t short_tgt[16] = {0};
        st.setTarget(::capnp::Data::Reader(short_tgt, 16));
        assert(!MessageValidator::validateSetTarget(st, out, err));

        uint8_t long_tgt[33] = {0};
        st.setTarget(::capnp::Data::Reader(long_tgt, 33));
        assert(!MessageValidator::validateSetTarget(st, out, err));
    }

    std::cout << "  -> test_validate_set_target passed!" << std::endl;
}

void test_validate_mining_job() {
    std::cout << "[TEST] Running test_validate_mining_job..." << std::endl;

    std::array<uint8_t, 32> valid_hash{};
    valid_hash.fill(0x12);
    uint8_t dummy_head[] = {0x03, 0x01, 0x02, 0x03};
    uint8_t dummy_vouts[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // 1. Valid MiningJob
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setJobId(1);
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTemplateVoutCount(1);
        job.setTxCount(2);
        std::array<uint8_t, 32> mp_branch{};
        mp_branch.fill(0xaa);
        job.setMerklePath(::capnp::Data::Reader(mp_branch.data(), mp_branch.size()));
        job.setTotalSats(312500000ULL);
        job.setUnallocatedSats(100000ULL);

        MiningJobData jd;
        std::string err;
        assert(MessageValidator::validateMiningJob(job, jd, err));
        assert(jd.job_id == 1);
        assert(jd.prev_hash == valid_hash);
        assert(jd.script_sig_head.size() == sizeof(dummy_head));
        assert(jd.template_vouts.size() == sizeof(dummy_vouts));
        assert(jd.merkle_path.size() == 1);
        assert(jd.merkle_path[0] == mp_branch);
        assert(jd.unallocated_sats == 100000ULL);
    }

    // 2. Invalid prevHash length (!= 32)
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        uint8_t bad_hash[20] = {0};
        job.setPrevHash(::capnp::Data::Reader(bad_hash, 20));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 3. Empty scriptSigHead -> accepted (pre-BIP 34 networks) and roundtrips as NULL pointer
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTemplateVoutCount(1);
        job.setTxCount(1);

        std::string err;
        MiningJobData jd;
        assert(MessageValidator::validateMiningJob(job, jd, err));
        assert(jd.script_sig_head.empty());

        auto wire = serialize_mining_job(jd);
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(wire.data()),
            wire.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto roundtrip = reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob();
        assert(!roundtrip.hasScriptSigHead());
        assert(MessageValidator::validateMiningJob(roundtrip, err));

        // Explicit zero-length non-NULL scriptSigHead pointer is equivalent to NULL (BIP §1.1)
        job.initScriptSigHead(0);
        assert(job.hasScriptSigHead());
        assert(job.getScriptSigHead().size() == 0);
        MiningJobData jd_nonnull;
        assert(MessageValidator::validateMiningJob(job, jd_nonnull, err));
        assert(jd_nonnull.script_sig_head.empty());
    }

    // 4. Empty templateVouts with templateVoutCount == 0 -> accepted (pre-SegWit Open Mode),
    //    including with scriptSigTail present and via serialize_mining_job roundtrip;
    //    empty templateVouts with templateVoutCount > 0 -> rejected.
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        const uint8_t tail_bytes[2] = {0xaa, 0xbb};
        job.setScriptSigTail(::capnp::Data::Reader(tail_bytes, sizeof(tail_bytes)));
        job.setTxCount(1);
        job.setTemplateVoutCount(0);
        job.setTotalSats(5000000000ULL);
        job.setUnallocatedSats(5000000000ULL);

        std::string err;
        MiningJobData jd;
        assert(MessageValidator::validateMiningJob(job, jd, err));
        assert(jd.template_vout_count == 0);
        assert(jd.template_vouts.empty());

        auto wire = serialize_mining_job(jd);
        kj::ArrayPtr<const capnp::word> words(
            reinterpret_cast<const capnp::word*>(wire.data()),
            wire.size() / sizeof(capnp::word));
        capnp::FlatArrayMessageReader reader(words);
        auto roundtrip = reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob();
        assert(!roundtrip.hasTemplateVouts());
        assert(MessageValidator::validateMiningJob(roundtrip, err));

        job.setTemplateVoutCount(1);
        assert(!MessageValidator::validateMiningJob(job, err));

        // Explicit zero-length non-NULL templateVouts pointer allocated before scriptSigTail
        // must be treated as equivalent to NULL and ignored by the Segment 0 ordering guard.
        {
            ::capnp::MallocMessageBuilder msg2;
            auto job2 = msg2.initRoot<stratum::capnp::MiningJob>();
            job2.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
            job2.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
            job2.initTemplateVouts(0);
            job2.setScriptSigTail(::capnp::Data::Reader(tail_bytes, sizeof(tail_bytes)));
            job2.setTxCount(1);
            job2.setTemplateVoutCount(0);
            job2.setTotalSats(5000000000ULL);
            job2.setUnallocatedSats(5000000000ULL);
            assert(job2.hasTemplateVouts());
            assert(job2.getTemplateVouts().size() == 0);

            MiningJobData jd2;
            assert(MessageValidator::validateMiningJob(job2, jd2, err));
            assert(jd2.template_vout_count == 0);
            assert(jd2.template_vouts.empty());
        }
    }

    // 5. Merkle path not multiple of 32 -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        uint8_t bad_mp[35] = {0};
        job.setMerklePath(::capnp::Data::Reader(bad_mp, 35));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 6. txCount == 1 with non-empty merklePath -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTxCount(1);
        std::array<uint8_t, 32> mp_branch{};
        job.setMerklePath(::capnp::Data::Reader(mp_branch.data(), mp_branch.size()));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 7. unallocatedSats > totalSats -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTxCount(2);
        job.setTotalSats(100);
        job.setUnallocatedSats(101);

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 8. Static scriptSig > 100 bytes -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        std::vector<uint8_t> huge_head(101, 0x01);
        job.setScriptSigHead(::capnp::Data::Reader(huge_head.data(), huge_head.size()));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 9. Out-of-order Segment 0 allocation (templateVouts before scriptSigTail) -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setTxCount(1);
        job.setTemplateVoutCount(1);
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        const uint8_t tail_bytes[2] = {0xaa, 0xbb};
        job.setScriptSigTail(::capnp::Data::Reader(tail_bytes, sizeof(tail_bytes)));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
        assert(err.find("precede templateVouts") != std::string::npos);
    }

    // 10. merklePath > 512 bytes or branch count mismatch with txCount -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTemplateVoutCount(1);
        job.setTxCount(5); // ceil(log2(5)) == 3 branches, but we provide 1
        std::array<uint8_t, 32> mp_branch{};
        job.setMerklePath(::capnp::Data::Reader(mp_branch.data(), mp_branch.size()));

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
        assert(err.find("inconsistent with txCount") != std::string::npos);

        std::vector<uint8_t> huge_mp(544, 0x11); // 17 * 32 > 512
        job.setMerklePath(::capnp::Data::Reader(huge_mp.data(), huge_mp.size()));
        assert(!MessageValidator::validateMiningJob(job, err));
        assert(err.find("512") != std::string::npos);
    }

    // 11. templateVoutCount mismatch with templateVouts bytes / value sum -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTxCount(1);
        job.setTemplateVoutCount(0); // non-empty templateVouts with count 0

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
        assert(err.find("templateVoutCount") != std::string::npos);

        job.setTemplateVoutCount(2); // only 1 TxOut in buffer
        assert(!MessageValidator::validateMiningJob(job, err));
    }

    // 12. Closed Mode with graffitiBudget > 0 -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto job = msg.initRoot<stratum::capnp::MiningJob>();
        job.setPrevHash(::capnp::Data::Reader(valid_hash.data(), valid_hash.size()));
        job.setScriptSigHead(::capnp::Data::Reader(dummy_head, sizeof(dummy_head)));
        job.setTemplateVouts(::capnp::Data::Reader(dummy_vouts, sizeof(dummy_vouts)));
        job.setTemplateVoutCount(1);
        job.setTxCount(1);
        job.setScriptSigLen(12);
        job.setGraffitiBudget(4);

        std::string err;
        assert(!MessageValidator::validateMiningJob(job, err));
        assert(err.find("graffitiBudget must be 0") != std::string::npos);
    }

    std::cout << "  -> test_validate_mining_job passed!" << std::endl;
}

void test_validate_share_response() {
    std::cout << "[TEST] Running test_validate_share_response..." << std::endl;

    {
        ::capnp::MallocMessageBuilder msg;
        auto sr = msg.initRoot<stratum::capnp::ShareResponse>();
        sr.setShareId(42);
        sr.setJobId(101);
        sr.setStatus(stratum::capnp::ShareStatus::ACCEPTED);
        sr.setBlockFound(true);

        ValidatedShareResponse out;
        std::string err;
        assert(MessageValidator::validateShareResponse(sr, out, err));
        assert(out.share_id == 42);
        assert(out.job_id == 101);
        assert(out.status == stratum::capnp::ShareStatus::ACCEPTED);
        assert(out.block_found == true);
        assert(out.reason.empty());
    }

    // Truncation on reason
    {
        ::capnp::MallocMessageBuilder msg;
        auto sr = msg.initRoot<stratum::capnp::ShareResponse>();
        sr.setStatus(stratum::capnp::ShareStatus::REJECTED);
        sr.setReason(std::string(300, 'x'));

        ValidatedShareResponse out;
        std::string err;
        assert(MessageValidator::validateShareResponse(sr, out, err));
        assert(out.reason.size() == MAX_REJECT_REASON_LEN);
    }

    std::cout << "  -> test_validate_share_response passed!" << std::endl;
}

void test_validate_submit_share_wire() {
    std::cout << "[TEST] Running test_validate_submit_share_wire..." << std::endl;

    // Valid share wire
    {
        ::capnp::MallocMessageBuilder msg;
        auto share = msg.initRoot<stratum::capnp::SubmitShare>();
        share.setShareId(1);
        share.setJobId(100);
        share.setNonce(0x12345678);
        uint8_t en[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        share.setMinerExtranonce(::capnp::Data::Reader(en, 8));
        share.setCoinbaseWeightNeed(2436);
        share.setTargetId(3);

        ValidatedSubmitShareWire out;
        std::string err;
        assert(MessageValidator::validateSubmitShareWire(share, out, err));
        assert(out.share_id == 1);
        assert(out.job_id == 100);
        assert(out.nonce == 0x12345678);
        assert(out.miner_extranonce.size() == 8);
        assert(out.coinbase_weight_need == 2436);
        assert(out.target_id == 3);
    }

    // Empty extranonce -> valid (miner does not roll coinbase extranonce)
    {
        ::capnp::MallocMessageBuilder msg;
        auto share = msg.initRoot<stratum::capnp::SubmitShare>();
        share.setCoinbaseWeightNeed(2000);

        ValidatedSubmitShareWire out;
        std::string err;
        assert(MessageValidator::validateSubmitShareWire(share, out, err));
        assert(out.miner_extranonce.empty());
    }

    // Zero coinbase weight need -> rejected (the field is mandatory)
    {
        ::capnp::MallocMessageBuilder msg;
        auto share = msg.initRoot<stratum::capnp::SubmitShare>();

        ValidatedSubmitShareWire out;
        std::string err;
        assert(!MessageValidator::validateSubmitShareWire(share, out, err));
    }

    // Oversized extranonce (>16 bytes) with valid coinbaseWeightNeed passes wire decode
    // so share validation can return ShareResponse(REJECTED, "invalid-extranonce-prefix") (BIP Appendix B.1).
    {
        ::capnp::MallocMessageBuilder msg;
        auto share = msg.initRoot<stratum::capnp::SubmitShare>();
        share.setCoinbaseWeightNeed(2000);
        uint8_t huge_en[20] = {0};
        share.setMinerExtranonce(::capnp::Data::Reader(huge_en, 20));

        ValidatedSubmitShareWire out;
        std::string err;
        assert(MessageValidator::validateSubmitShareWire(share, out, err));
        assert(out.miner_extranonce.size() == 20);
    }

    // Oversized coinbase weight need (> block reserve maximum) -> rejected
    {
        ::capnp::MallocMessageBuilder msg;
        auto share = msg.initRoot<stratum::capnp::SubmitShare>();
        share.setCoinbaseWeightNeed(MAX_BLOCK_RESERVED_WEIGHT + 1);

        ValidatedSubmitShareWire out;
        std::string err;
        assert(!MessageValidator::validateSubmitShareWire(share, out, err));
    }

    std::cout << "  -> test_validate_submit_share_wire passed!" << std::endl;
}

void test_validate_message_envelope() {
    std::cout << "[TEST] Running test_validate_message_envelope..." << std::endl;

    ::capnp::MallocMessageBuilder msg;
    auto root = msg.initRoot<stratum::capnp::StratumMessage>();
    auto st = root.initSetTarget();
    std::array<uint8_t, 32> tgt{};
    st.setTarget(::capnp::Data::Reader(tgt.data(), tgt.size()));

    std::string err;
    assert(MessageValidator::validateMessage(root.asReader(), err));

    std::cout << "  -> test_validate_message_envelope passed!" << std::endl;
}

void test_validate_reader_hook() {
    std::cout << "[TEST] Running test_validate_reader_hook..." << std::endl;

    // 1. Valid message through FlatArrayMessageReader
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto st = root.initSetTarget();
        std::array<uint8_t, 32> tgt{};
        tgt.fill(0x55);
        st.setTarget(::capnp::Data::Reader(tgt.data(), tgt.size()));

        auto words = capnp::messageToFlatArray(msg);
        capnp::FlatArrayMessageReader reader(words);

        stratum::capnp::StratumMessage::Reader out_msg;
        std::string err;
        assert(MessageValidator::validateReader(reader, out_msg, err));
        assert(out_msg.isSetTarget());
        assert(out_msg.getSetTarget().getTarget().size() == 32);
        assert(out_msg.getSetTarget().getTarget()[0] == 0x55);
    }

    // 2. Structurally invalid message (target size != 32) rejected at post-deserialization hook
    {
        ::capnp::MallocMessageBuilder msg;
        auto root = msg.initRoot<stratum::capnp::StratumMessage>();
        auto st = root.initSetTarget();
        std::array<uint8_t, 16> short_tgt{};
        st.setTarget(::capnp::Data::Reader(short_tgt.data(), short_tgt.size()));

        auto words = capnp::messageToFlatArray(msg);
        capnp::FlatArrayMessageReader reader(words);

        stratum::capnp::StratumMessage::Reader out_msg;
        std::string err;
        assert(!MessageValidator::validateReader(reader, out_msg, err));
        assert(err.find("exactly 32 bytes (got 16)") != std::string::npos);
    }

    // 3. Unknown union tag: rejected by servers (default), ignored by clients (BIP §1.2)
    {
        ::capnp::MallocMessageBuilder msg;
        msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        auto words = capnp::messageToFlatArray(msg);
        auto raw = words.asBytes();
        assert(raw.size() >= 18);
        auto tampered = kj::heapArray<capnp::word>(words.size());
        std::memcpy(tampered.asBytes().begin(), raw.begin(), raw.size());
        uint16_t unknown_tag = 99;
        std::memcpy(tampered.asBytes().begin() + 16, &unknown_tag, sizeof(unknown_tag));

        capnp::FlatArrayMessageReader reader(tampered.asPtr());
        stratum::capnp::StratumMessage::Reader out_msg;
        std::string err;
        assert(!MessageValidator::validateReader(reader, out_msg, err));
        assert(err.find("Unknown StratumMessage union discriminant") != std::string::npos);

        err.clear();
        assert(MessageValidator::validateReader(reader, out_msg, err, /*allow_unknown_union_tag=*/true));
    }

    std::cout << "  -> test_validate_reader_hook passed!" << std::endl;
}

void test_validate_single_segment_words() {
    std::cout << "[TEST] test_validate_single_segment_words..." << std::endl;
    std::string err;

    // 1. Valid single-segment frame passes
    {
        ::capnp::MallocMessageBuilder msg;
        auto req = msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("miner1");
        auto words = capnp::messageToFlatArray(msg);
        assert(MessageValidator::validateSingleSegmentWords(words.asPtr(), err));
    }

    // 2. Multi-segment Cap'n Proto frame (forced with tiny FIXED_SIZE segment) is rejected
    {
        ::capnp::MallocMessageBuilder msg(2, ::capnp::AllocationStrategy::FIXED_SIZE);
        auto req = msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        req.setUserIdentity("multi-segment-miner-identity-exceeding-two-words");
        req.setUserAgent("multi-segment-agent-string-exceeding-two-words");
        assert(msg.getSegmentsForOutput().size() > 1);
        auto words = capnp::messageToFlatArray(msg);
        assert(!MessageValidator::validateSingleSegmentWords(words.asPtr(), err));
        assert(err.find("Multi-segment") != std::string::npos);
    }

    // 3. Trailing words beyond seg0_words are rejected
    {
        ::capnp::MallocMessageBuilder msg;
        msg.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest();
        auto words = capnp::messageToFlatArray(msg);
        auto extended = kj::heapArray<capnp::word>(words.size() + 1);
        std::memcpy(extended.begin(), words.begin(), words.size() * sizeof(capnp::word));
        std::memset(extended.begin() + words.size(), 0, sizeof(capnp::word));
        assert(!MessageValidator::validateSingleSegmentWords(extended.asPtr(), err));
    }

    // 4. Truncated (< 2 words) frame is rejected
    {
        capnp::word one_word[1] = {};
        assert(!MessageValidator::validateSingleSegmentWords(kj::arrayPtr(one_word, 1), err));
    }

    std::cout << "  -> test_validate_single_segment_words passed!" << std::endl;
}

int main() {
    test_validate_register_request();
    test_validate_register_response();
    test_validate_set_target();
    test_validate_mining_job();
    test_validate_share_response();
    test_validate_submit_share_wire();
    test_validate_message_envelope();
    test_validate_reader_hook();
    test_validate_single_segment_words();

    std::cout << "\n[SUCCESS] All MessageValidator tests completed successfully!" << std::endl;
    return 0;
}
