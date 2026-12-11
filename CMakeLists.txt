cmake_minimum_required(VERSION 3.20)
project(stratum-local VERSION 0.3.0 LANGUAGES C CXX)
add_compile_definitions(STRATUM_LOCAL_VERSION="${PROJECT_VERSION}")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile commands for IDE tooling
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Strict warning flags
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        -Wall
        -Wextra
        -Wpedantic
        $<$<COMPILE_LANGUAGE:CXX>:-Wconversion>
        $<$<COMPILE_LANGUAGE:CXX>:-Wsign-conversion>
        $<$<COMPILE_LANGUAGE:CXX>:-Wnon-virtual-dtor>
        $<$<COMPILE_LANGUAGE:CXX>:-Wold-style-cast>
    )
endif()

# Dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPNP REQUIRED IMPORTED_TARGET capnp capnp-rpc capnp-json kj kj-async kj-http)
find_package(Threads REQUIRED)

# Optional static linking of Cap'n Proto, KJ, OpenSSL, libstdc++, and libgcc (keeps glibc dynamic for NSS/DNS)
option(STATIC_LINK "Statically link Cap'n Proto, KJ, OpenSSL, libstdc++, and libgcc" OFF)

# Optional AddressSanitizer + UndefinedBehaviorSanitizer
option(ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

# Optional libFuzzer targets (Clang only; implies ASan + UBSan)
option(ENABLE_FUZZING "Build libFuzzer targets under tests/fuzz (requires Clang; enables ASan + UBSan)" OFF)

if(ENABLE_FUZZING)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "ENABLE_FUZZING=ON requires Clang (e.g. -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18)")
    endif()
    set(ENABLE_SANITIZERS ON)
endif()

if(ENABLE_SANITIZERS)
    if(STATIC_LINK)
        message(FATAL_ERROR "ENABLE_SANITIZERS / ENABLE_FUZZING cannot be combined with STATIC_LINK=ON")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "ENABLE_SANITIZERS requires GCC or Clang")
    endif()
    if(ENABLE_FUZZING)
        message(STATUS "Fuzzing enabled (libFuzzer + ASan + UBSan)")
        add_compile_options(
            -fsanitize=fuzzer-no-link,address,undefined
            -fno-omit-frame-pointer
            -fno-sanitize-recover=undefined
            -g
        )
    else()
        message(STATUS "Sanitizers enabled (ASan + UBSan)")
        add_compile_options(
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
            -fno-sanitize-recover=undefined
            -g
        )
    endif()
    add_link_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

# Optional TLS client support via kj-tls
option(ENABLE_TLS "Enable native TLS client support via kj-tls" OFF)
if(ENABLE_TLS)
    pkg_check_modules(KJ_TLS IMPORTED_TARGET kj-tls)
    if(KJ_TLS_FOUND)
        message(STATUS "Native TLS client support enabled (kj-tls)")
        add_compile_definitions(STRATUM_LOCAL_ENABLE_TLS=1)
    else()
        message(WARNING "ENABLE_TLS is ON but kj-tls was not found. Native TLS client support will be disabled.")
    endif()
endif()

add_library(stratum_capnp_deps INTERFACE)
add_library(stratum_tls_deps INTERFACE)

if(STATIC_LINK)
    message(STATUS "Static dependency linking enabled (Cap'n Proto, KJ, OpenSSL, libstdc++, libgcc)")
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        add_link_options(-static-libstdc++ -static-libgcc)
    endif()

    set(_saved_suffixes "${CMAKE_FIND_LIBRARY_SUFFIXES}")
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")

    find_library(CAPNP_RPC_STATIC_LIB NAMES capnp-rpc HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(CAPNP_JSON_STATIC_LIB NAMES capnp-json HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(CAPNP_STATIC_LIB NAMES capnp HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(KJ_HTTP_STATIC_LIB NAMES kj-http HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(KJ_ASYNC_STATIC_LIB NAMES kj-async HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(KJ_STATIC_LIB NAMES kj HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)
    find_library(ZLIB_STATIC_LIB NAMES z HINTS ${CAPNP_LIBRARY_DIRS} REQUIRED)

    target_include_directories(stratum_capnp_deps INTERFACE ${CAPNP_INCLUDE_DIRS})
    target_link_libraries(stratum_capnp_deps INTERFACE
        ${CAPNP_RPC_STATIC_LIB}
        ${CAPNP_JSON_STATIC_LIB}
        ${CAPNP_STATIC_LIB}
        ${KJ_HTTP_STATIC_LIB}
        ${KJ_ASYNC_STATIC_LIB}
        ${KJ_STATIC_LIB}
        ${ZLIB_STATIC_LIB}
        Threads::Threads
        ${CMAKE_DL_LIBS}
    )

    if(ENABLE_TLS AND KJ_TLS_FOUND)
        find_library(KJ_TLS_STATIC_LIB NAMES kj-tls HINTS ${KJ_TLS_LIBRARY_DIRS} ${CAPNP_LIBRARY_DIRS} REQUIRED)
        find_library(OPENSSL_SSL_STATIC_LIB NAMES ssl HINTS ${KJ_TLS_LIBRARY_DIRS} ${CAPNP_LIBRARY_DIRS} REQUIRED)
        find_library(OPENSSL_CRYPTO_STATIC_LIB NAMES crypto HINTS ${KJ_TLS_LIBRARY_DIRS} ${CAPNP_LIBRARY_DIRS} REQUIRED)
        target_include_directories(stratum_tls_deps INTERFACE ${KJ_TLS_INCLUDE_DIRS})
        target_link_libraries(stratum_tls_deps INTERFACE
            ${KJ_TLS_STATIC_LIB}
            ${KJ_ASYNC_STATIC_LIB}
            ${KJ_STATIC_LIB}
            ${OPENSSL_SSL_STATIC_LIB}
            ${OPENSSL_CRYPTO_STATIC_LIB}
            Threads::Threads
            ${CMAKE_DL_LIBS}
        )
    endif()

    set(CMAKE_FIND_LIBRARY_SUFFIXES "${_saved_suffixes}")
else()
    target_link_libraries(stratum_capnp_deps INTERFACE PkgConfig::CAPNP)
    if(ENABLE_TLS AND KJ_TLS_FOUND)
        target_link_libraries(stratum_tls_deps INTERFACE PkgConfig::KJ_TLS)
    endif()
endif()

# Include directories
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/stratum-local/compat
    ${CMAKE_CURRENT_BINARY_DIR}
)

# ------------------------------------------------------------------------------
# 1. Cap'n Proto Wire Schema Compilation
# ------------------------------------------------------------------------------
find_program(CAPNP_EXECUTABLE capnp REQUIRED)
find_program(CAPNPC_CXX_EXECUTABLE capnpc-c++ REQUIRED)

set(CAPNP_SCHEMA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/proto)
set(CAPNP_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/proto)
file(MAKE_DIRECTORY ${CAPNP_GEN_DIR})

set(CAPNP_SRCS
    ${CAPNP_GEN_DIR}/stratum.capnp.c++
    ${CAPNP_GEN_DIR}/stratum.capnp.h
)

add_custom_command(
    OUTPUT ${CAPNP_SRCS}
    COMMAND ${CAPNP_EXECUTABLE} compile
            -I/usr/include
            -I${CAPNP_SCHEMA_DIR}
            --src-prefix=${CAPNP_SCHEMA_DIR}
            -oc++:${CMAKE_CURRENT_BINARY_DIR}/proto
            ${CAPNP_SCHEMA_DIR}/stratum.capnp
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    DEPENDS ${CAPNP_SCHEMA_DIR}/stratum.capnp
    COMMENT "Compiling Cap'n Proto schema: stratum.capnp"
    VERBATIM
)

set(BITCOIN_IPC_SCHEMAS
    ${CAPNP_SCHEMA_DIR}/mp/proxy.capnp
    ${CAPNP_SCHEMA_DIR}/bitcoin/common.capnp
    ${CAPNP_SCHEMA_DIR}/bitcoin/echo.capnp
    ${CAPNP_SCHEMA_DIR}/bitcoin/init.capnp
    ${CAPNP_SCHEMA_DIR}/bitcoin/mining.capnp
)

set(BITCOIN_IPC_GEN_SRCS
    ${CAPNP_GEN_DIR}/mp/proxy.capnp.c++
    ${CAPNP_GEN_DIR}/mp/proxy.capnp.h
    ${CAPNP_GEN_DIR}/bitcoin/common.capnp.c++
    ${CAPNP_GEN_DIR}/bitcoin/common.capnp.h
    ${CAPNP_GEN_DIR}/bitcoin/echo.capnp.c++
    ${CAPNP_GEN_DIR}/bitcoin/echo.capnp.h
    ${CAPNP_GEN_DIR}/bitcoin/init.capnp.c++
    ${CAPNP_GEN_DIR}/bitcoin/init.capnp.h
    ${CAPNP_GEN_DIR}/bitcoin/mining.capnp.c++
    ${CAPNP_GEN_DIR}/bitcoin/mining.capnp.h
)

add_custom_command(
    OUTPUT ${BITCOIN_IPC_GEN_SRCS}
    COMMAND ${CAPNP_EXECUTABLE} compile
            -I/usr/include
            -I${CAPNP_SCHEMA_DIR}
            --src-prefix=${CAPNP_SCHEMA_DIR}
            -oc++:${CMAKE_CURRENT_BINARY_DIR}/proto
            ${BITCOIN_IPC_SCHEMAS}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    DEPENDS ${BITCOIN_IPC_SCHEMAS}
    COMMENT "Compiling Bitcoin Core IPC Cap'n Proto schemas"
    VERBATIM
)

add_library(stratum_proto STATIC ${CAPNP_SRCS} ${BITCOIN_IPC_GEN_SRCS})
target_link_libraries(stratum_proto PUBLIC stratum_capnp_deps)
target_include_directories(stratum_proto PUBLIC
    ${CMAKE_CURRENT_BINARY_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/proto
)

# Suppress conversion/pedantic warnings inside Cap'n Proto generated code
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(stratum_proto PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-old-style-cast)
endif()

# ------------------------------------------------------------------------------
# 2. Vendored Bitcoin Core SHA-256 Hardware Acceleration (stratum_crypto)
# ------------------------------------------------------------------------------
include(CheckCXXSourceCompiles)

set(CMAKE_REQUIRED_FLAGS "-msse4.1")
check_cxx_source_compiles("
  #include <immintrin.h>
  int main() {
    __m128i a = _mm_set1_epi32(0);
    __m128i b = _mm_set1_epi32(1);
    __m128i r = _mm_blend_epi16(a, b, 0xFF);
    return _mm_extract_epi32(r, 3);
  }
" HAVE_SSE41)

set(CMAKE_REQUIRED_FLAGS "-mavx -mavx2")
check_cxx_source_compiles("
  #include <immintrin.h>
  int main() {
    __m256i l = _mm256_set1_epi32(0);
    return _mm256_extract_epi32(l, 7);
  }
" HAVE_AVX2)

set(CMAKE_REQUIRED_FLAGS "-msse4 -msha")
check_cxx_source_compiles("
  #include <immintrin.h>
  int main() {
    __m128i i = _mm_set1_epi32(0);
    __m128i j = _mm_set1_epi32(1);
    __m128i k = _mm_set1_epi32(2);
    return _mm_extract_epi32(_mm_sha256rnds2_epu32(i, j, k), 0);
  }
" HAVE_X86_SHANI)

set(CMAKE_REQUIRED_FLAGS "-march=armv8-a+crypto")
check_cxx_source_compiles("
  #include <arm_neon.h>
  int main() {
    uint32x4_t a, b, c;
    vsha256h2q_u32(a, b, c);
    vsha256hq_u32(a, b, c);
    vsha256su0q_u32(a, b);
    vsha256su1q_u32(a, b, c);
  }
" HAVE_ARM_SHANI)
unset(CMAKE_REQUIRED_FLAGS)

set(STRATUM_CRYPTO_SRCS
    src/crypto/sha256.cpp
    src/crypto/sha256_sse4.cpp
)

if(HAVE_SSE41)
    list(APPEND STRATUM_CRYPTO_SRCS src/crypto/sha256_sse41.cpp)
    set_source_files_properties(src/crypto/sha256_sse41.cpp PROPERTIES COMPILE_OPTIONS "-msse4.1")
endif()

if(HAVE_AVX2)
    list(APPEND STRATUM_CRYPTO_SRCS src/crypto/sha256_avx2.cpp)
    set_source_files_properties(src/crypto/sha256_avx2.cpp PROPERTIES COMPILE_OPTIONS "-mavx;-mavx2")
endif()

if(HAVE_SSE41 AND HAVE_X86_SHANI)
    list(APPEND STRATUM_CRYPTO_SRCS src/crypto/sha256_x86_shani.cpp)
    set_source_files_properties(src/crypto/sha256_x86_shani.cpp PROPERTIES COMPILE_OPTIONS "-msse4;-msha")
endif()

if(HAVE_ARM_SHANI)
    list(APPEND STRATUM_CRYPTO_SRCS src/crypto/sha256_arm_shani.cpp)
    set_source_files_properties(src/crypto/sha256_arm_shani.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
endif()

add_library(stratum_crypto STATIC ${STRATUM_CRYPTO_SRCS})
target_include_directories(stratum_crypto PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(HAVE_SSE41)
    target_compile_definitions(stratum_crypto PUBLIC ENABLE_SSE41)
endif()
if(HAVE_AVX2)
    target_compile_definitions(stratum_crypto PUBLIC ENABLE_AVX2)
endif()
if(HAVE_SSE41 AND HAVE_X86_SHANI)
    target_compile_definitions(stratum_crypto PUBLIC ENABLE_X86_SHANI)
endif()
if(HAVE_ARM_SHANI)
    target_compile_definitions(stratum_crypto PUBLIC ENABLE_ARM_SHANI)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(stratum_crypto PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-old-style-cast -Wno-pedantic)
endif()

# ------------------------------------------------------------------------------
# 2b. Vendored Compatibility Library (stratum_compat)
#     Pieter Wuille's segwit_addr and Luke Dashjr's libbase58
# ------------------------------------------------------------------------------
add_library(stratum_compat STATIC
    src/compat/segwit_addr.c
    src/compat/base58.c
    src/compat/script_builder.c
)
target_include_directories(stratum_compat PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include/stratum-local/compat
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(stratum_compat PUBLIC
    stratum_crypto
)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(stratum_compat PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-parameter)
endif()
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_compile_options(stratum_compat PRIVATE -Wno-maybe-uninitialized)
endif()

# ------------------------------------------------------------------------------
# 3. Core Domain & Infrastructure Libraries
# ------------------------------------------------------------------------------

# 3a. Core Engine (Common utils, logging, config parser)
add_library(stratum_core STATIC
    src/common.cpp
    src/json_utils.cpp
    src/logging.cpp
    src/config_parser.cpp
    src/stats_file.cpp
)
target_include_directories(stratum_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_core PUBLIC
    stratum_compat
    stratum_crypto
    stratum_proto
    stratum_capnp_deps
)

# 3b. Protocol & Share Validation Engine (Validator, Prefix Slicer, Vardiff, Codecs)
add_library(stratum_protocol STATIC
    src/protocol/validator.cpp
    src/protocol/message_validator.cpp
    src/protocol/prefix_slicer.cpp
    src/protocol/vardiff.cpp
    src/protocol/json_codec.cpp
    src/protocol/meta_enricher.cpp
)
target_include_directories(stratum_protocol PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_protocol PUBLIC
    stratum_core
)

# 3c. Network Transports (TCP Server, WebSocket Server, Multicast, Endpoint, Framing)
set(WEB_DASHBOARD_HEADER ${CMAKE_CURRENT_BINARY_DIR}/web_dashboard_html.h)
add_custom_command(
    OUTPUT ${WEB_DASHBOARD_HEADER}
    COMMAND ${CMAKE_COMMAND}
            -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/web/index.html
            -DOUTPUT=${WEB_DASHBOARD_HEADER}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_web.cmake
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/web/index.html
            ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_web.cmake
    COMMENT "Embedding web/index.html into web_dashboard_html.h"
    VERBATIM
)

add_library(stratum_net STATIC
    src/net/inproc_bus.cpp
    src/net/server_session_common.cpp
    src/net/tcp_server.cpp
    src/net/ws_server.cpp
    src/net/multicast.cpp
    src/net/endpoint.cpp
    src/net/framing.cpp
    src/net/upstream_connection.cpp
    src/net/stratum_intermediary.cpp
    ${WEB_DASHBOARD_HEADER}
)
target_include_directories(stratum_net PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_net PUBLIC
    stratum_protocol
    stratum_core
)
if(ENABLE_TLS AND KJ_TLS_FOUND)
    target_link_libraries(stratum_net PUBLIC stratum_tls_deps)
endif()

# 3d. Bitcoin Node Multiprocess IPC Client
add_library(stratum_ipc STATIC
    src/ipc/mining_client.cpp
)
target_include_directories(stratum_ipc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_ipc PUBLIC
    stratum_core
)

# 3e. PPLNS Micro-Pool Coordinator
add_library(stratum_pool_lib STATIC
    src/pool/pplns_ledger.cpp
    src/pool/stratum_pool.cpp
)
target_include_directories(stratum_pool_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_pool_lib PUBLIC
    stratum_net
    stratum_protocol
    stratum_core
)

# 3f. Routing & Translation Services (Router, Tag, SV1 Bridge, Unified Config)
add_library(stratum_routing STATIC
    src/config.cpp
    src/server/stratum_server_daemon.cpp
    src/observer/stratum_observer.cpp
    src/router/stratum_router.cpp
    src/tag/stratum_tag.cpp
    src/sv1/sv1_protocol.cpp
    src/sv1/sv1_downstream.cpp
    src/sv1/sv1_upstream.cpp
    src/sv1/coinbase_splitter.cpp
    src/sld/topology.cpp
    src/sld/sld_daemon.cpp
)
target_include_directories(stratum_routing PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(stratum_routing PUBLIC
    stratum_pool_lib
    stratum_ipc
    stratum_net
    stratum_protocol
    stratum_core
)

# 3g. Umbrella Interface Library (stratum_common) for unified linking
add_library(stratum_common INTERFACE)
target_link_libraries(stratum_common INTERFACE
    stratum_routing
    stratum_pool_lib
    stratum_ipc
    stratum_net
    stratum_protocol
    stratum_core
)

# ------------------------------------------------------------------------------
# 3. Executable Binaries
# ------------------------------------------------------------------------------

# Main Server (sl-server)
add_executable(sl-server
    src/server/server_main.cpp
)
target_link_libraries(sl-server PRIVATE
    stratum_common
    stratum_proto
)

# Hardware Miner Simulator (sl-miner-sim)
add_executable(sl-miner-sim
    tools/sl-miner-sim.cpp
)
target_link_libraries(sl-miner-sim PRIVATE
    stratum_common
    stratum_proto
)

# Observability & Telemetry Gateway (sl-observer)
add_executable(sl-observer
    src/observer/observer_main.cpp
)
target_link_libraries(sl-observer PRIVATE
    stratum_common
    stratum_proto
)


# Stratum V1 Downstream Listener (sl-sv1-listener)
add_executable(sl-sv1-listener
    src/sv1/sv1_listener_main.cpp
)
target_link_libraries(sl-sv1-listener PRIVATE
    stratum_common
    stratum_proto
)

# Stratum V1 Upstream Client (sl-sv1-upstream)
add_executable(sl-sv1-upstream
    src/sv1/sv1_upstream_main.cpp
)
target_link_libraries(sl-sv1-upstream PRIVATE
    stratum_common
    stratum_proto
)

# Stratum Multi-Upstream Router (sl-router)
add_executable(sl-router
    src/router/router_main.cpp
)
target_link_libraries(sl-router PRIVATE
    stratum_common
    stratum_proto
)

# Stratum PPLNS Micro-Pool Daemon (sl-pool)
add_executable(sl-pool
    src/pool/pool_main.cpp
)
target_link_libraries(sl-pool PRIVATE
    stratum_common
    stratum_proto
)

# Stratum Coinbase OP_RETURN Injector (sl-tag)
add_executable(sl-tag
    src/tag/tag_main.cpp
)
target_link_libraries(sl-tag PRIVATE
    stratum_common
    stratum_proto
)

# Unified Multi-Component Topology Daemon (sld)
add_executable(sld
    src/sld/sld_main.cpp
)
target_link_libraries(sld PRIVATE
    stratum_common
    stratum_proto
)

# ------------------------------------------------------------------------------
# 4. Testing (CTest)
# ------------------------------------------------------------------------------
enable_testing()

add_subdirectory(tests)

# ------------------------------------------------------------------------------
# 5. Installation Rules
# ------------------------------------------------------------------------------
include(GNUInstallDirs)

install(TARGETS
    sld
    sl-server
    sl-observer
    sl-sv1-listener
    sl-sv1-upstream
    sl-router
    sl-pool
    sl-tag
    sl-miner-sim
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY config/
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sl
    FILES_MATCHING
    PATTERN "*.example"
    PATTERN "*.service"
)

