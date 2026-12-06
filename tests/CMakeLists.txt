# Test CMakeLists.txt
add_compile_options(-UNDEBUG)

# ==============================================================================
# 1. Unit Tests (Pure Logic, Codecs, Transports & IPC)
# ==============================================================================

# 1. Varint Unit Tests
add_executable(test_varint unit/test_varint.cpp)
target_link_libraries(test_varint PRIVATE stratum_common)
add_test(NAME test_varint COMMAND test_varint)

# 2. Cap'n Proto Wire Serialization Roundtrip Tests
add_executable(test_capnp_wire unit/test_capnp_wire.cpp)
target_link_libraries(test_capnp_wire PRIVATE stratum_common stratum_proto)
add_test(NAME test_capnp_wire COMMAND test_capnp_wire)

# 3. WebSocket Server Lifecycle & Dispatch Tests
add_executable(test_ws_server unit/test_ws_server.cpp)
target_link_libraries(test_ws_server PRIVATE stratum_common stratum_proto)
add_test(NAME test_ws_server COMMAND test_ws_server)

# 4. Bitcoin Core IPC MiningClient Tests
add_executable(test_mining_client unit/test_mining_client.cpp)
target_link_libraries(test_mining_client PRIVATE stratum_common stratum_proto)
add_test(NAME test_mining_client COMMAND test_mining_client)

# 5. Direct Framed TCP Server Lifecycle Tests
add_executable(test_tcp_server unit/test_tcp_server.cpp)
target_link_libraries(test_tcp_server PRIVATE stratum_common stratum_proto)
add_test(NAME test_tcp_server COMMAND test_tcp_server)

# 6. Coinbase & Consensus Unit Tests
add_executable(test_coinbase unit/test_coinbase.cpp)
target_link_libraries(test_coinbase PRIVATE stratum_common stratum_proto)
add_test(NAME test_coinbase COMMAND test_coinbase)

# 7. Vardiff Engine Unit Tests
add_executable(test_vardiff unit/test_vardiff.cpp)
target_link_libraries(test_vardiff PRIVATE stratum_common stratum_proto)
add_test(NAME test_vardiff COMMAND test_vardiff)

# 8. Server Configuration, Address Decoding & Multi-Payout Tests
add_executable(test_config unit/test_config.cpp)
target_link_libraries(test_config PRIVATE stratum_common stratum_proto)
add_test(NAME test_config COMMAND test_config)

# 9. UDP Multicast Job Distribution Tests
add_executable(test_multicast unit/test_multicast.cpp)
target_link_libraries(test_multicast PRIVATE stratum_common stratum_proto)
add_test(NAME test_multicast COMMAND test_multicast)

# 10. Cap'n Proto JSON Transcoder & Hex Handler Tests
add_executable(test_json_codec unit/test_json_codec.cpp)
target_link_libraries(test_json_codec PRIVATE stratum_common stratum_proto)
add_test(NAME test_json_codec COMMAND test_json_codec)

# 10b. Zero-Alloc JSON Utilities Unit Tests
add_executable(test_json_utils unit/test_json_utils.cpp)
target_link_libraries(test_json_utils PRIVATE stratum_common)
add_test(NAME test_json_utils COMMAND test_json_utils)

# 11. MetaEnricher Downstream Annotation Tests
add_executable(test_meta_enricher unit/test_meta_enricher.cpp)
target_link_libraries(test_meta_enricher PRIVATE stratum_common stratum_proto)
add_test(NAME test_meta_enricher COMMAND test_meta_enricher)

# 12. CSWSH Security & JSON Companion Tests
add_executable(test_cswsh_security unit/test_cswsh_security.cpp)
target_link_libraries(test_cswsh_security PRIVATE stratum_common stratum_proto)
add_test(NAME test_cswsh_security COMMAND test_cswsh_security)

# 13. Inconclusive IPC Consensus & Solution Retry Handling Tests
add_executable(test_inconclusive_handling unit/test_inconclusive_handling.cpp)
target_link_libraries(test_inconclusive_handling PRIVATE stratum_common stratum_proto)
add_test(NAME test_inconclusive_handling COMMAND test_inconclusive_handling)

# 14. Configurable Logging Subsystem Tests
add_executable(test_logging unit/test_logging.cpp)
target_link_libraries(test_logging PRIVATE stratum_common stratum_proto)
add_test(NAME test_logging COMMAND test_logging)

# 15. Prefix Slicer Unit Tests
add_executable(test_prefix_slicer unit/test_prefix_slicer.cpp)
target_link_libraries(test_prefix_slicer PRIVATE stratum_common stratum_proto)
add_test(NAME test_prefix_slicer COMMAND test_prefix_slicer)

# 15b. Upstream Share Tracker Unit Tests
add_executable(test_upstream_share_tracker unit/test_upstream_share_tracker.cpp)
target_link_libraries(test_upstream_share_tracker PRIVATE stratum_common stratum_proto)
add_test(NAME test_upstream_share_tracker COMMAND test_upstream_share_tracker)

# 16. Coinbase Splitter Unit Tests
add_executable(test_coinbase_splitter unit/test_coinbase_splitter.cpp)
target_link_libraries(test_coinbase_splitter PRIVATE stratum_common stratum_proto)
add_test(NAME test_coinbase_splitter COMMAND test_coinbase_splitter)

# 17. SV1 Protocol Codec Unit Tests
add_executable(test_sv1_protocol unit/test_sv1_protocol.cpp)
target_link_libraries(test_sv1_protocol PRIVATE stratum_common stratum_proto)
add_test(NAME test_sv1_protocol COMMAND test_sv1_protocol)

# 18. Endpoint Universal Transport Tests (TCP, UNIX socket)
add_executable(test_endpoint unit/test_endpoint.cpp)
target_link_libraries(test_endpoint PRIVATE stratum_common stratum_proto)
add_test(NAME test_endpoint COMMAND test_endpoint)

# 19. PPLNS Ledger Reward Accounting Unit Tests
add_executable(test_pplns_ledger unit/test_pplns_ledger.cpp)
target_link_libraries(test_pplns_ledger PRIVATE stratum_common stratum_proto)
add_test(NAME test_pplns_ledger COMMAND test_pplns_ledger)

# Pool state gate (mode mismatch / corrupt file refusal)
add_executable(test_state_gate unit/test_state_gate.cpp)
target_link_libraries(test_state_gate PRIVATE stratum_pool_lib stratum_common stratum_proto)
add_test(NAME test_state_gate COMMAND test_state_gate)

# 20. Message Validator Unit Tests (BIP Section 1.1 Bounds & Defenses)
add_executable(test_message_validator unit/test_message_validator.cpp)
target_link_libraries(test_message_validator PRIVATE stratum_common stratum_proto)
add_test(NAME test_message_validator COMMAND test_message_validator)

# 21. Unified Transport Framing & Stream I/O Tests
add_executable(test_framing unit/test_framing.cpp)
target_link_libraries(test_framing PRIVATE stratum_common stratum_proto)
add_test(NAME test_framing COMMAND test_framing)

# 21b. OP_RETURN Tag Injector Unit Tests
add_executable(test_tag unit/test_tag.cpp)
target_link_libraries(test_tag PRIVATE stratum_common stratum_proto)
add_test(NAME test_tag COMMAND test_tag)

# ==============================================================================
# 2. Integration Tests (End-to-End Multi-Socket Asynchronous Topologies)
# ==============================================================================

# 20. SV1 Proxy End-to-End Integration Tests (Mode A & Mode B)
add_executable(test_sv1_upstream_e2e integration/test_sv1_upstream_e2e.cpp)
target_link_libraries(test_sv1_upstream_e2e PRIVATE stratum_common stratum_proto)
add_test(NAME test_sv1_upstream_e2e COMMAND test_sv1_upstream_e2e)

# 22. Multi-Upstream Router End-to-End Integration Tests
add_executable(test_router_e2e integration/test_router_e2e.cpp)
target_link_libraries(test_router_e2e PRIVATE stratum_common stratum_proto)
add_test(NAME test_router_e2e COMMAND test_router_e2e)

# 23. Stratum Pool End-to-End PPLNS On-Chain Payout Tests
add_executable(test_pool_e2e integration/test_pool_e2e.cpp)
target_link_libraries(test_pool_e2e PRIVATE stratum_common stratum_proto)
add_test(NAME test_pool_e2e COMMAND test_pool_e2e)

# 24. Coinbase OP_RETURN Tag Injector End-to-End Tests
add_executable(test_tag_e2e integration/test_tag_e2e.cpp)
target_link_libraries(test_tag_e2e PRIVATE stratum_common stratum_proto)
add_test(NAME test_tag_e2e COMMAND test_tag_e2e)

# 25. Unified Topology Daemon (sld) Unit & End-to-End Tests
add_executable(test_sld_e2e integration/test_sld_e2e.cpp)
target_link_libraries(test_sld_e2e PRIVATE stratum_common stratum_proto)
add_test(NAME test_sld_e2e COMMAND test_sld_e2e)

# ==============================================================================
# 3. libFuzzer Targets (built when -DENABLE_FUZZING=ON with Clang)
# ==============================================================================
if(ENABLE_FUZZING)
    add_subdirectory(fuzz)
endif()
