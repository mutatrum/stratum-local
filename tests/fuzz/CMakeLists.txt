# libFuzzer Targets (built when -DENABLE_FUZZING=ON with Clang)

# Build-time seed extractor: derives binary wire seeds and JSON seeds directly
# from spec/bip-stratum-local/test-vectors.md so seeds stay in sync with schema changes.
add_executable(fuzz_extract_seeds extract_wire_seeds.cpp)
target_link_libraries(fuzz_extract_seeds PRIVATE stratum_protocol stratum_proto)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(fuzz_extract_seeds PRIVATE -Wno-old-style-cast)
endif()

set(FUZZ_VECTORS_MD "${CMAKE_SOURCE_DIR}/spec/bip-stratum-local/test-vectors.md")
set(FUZZ_GENERATED_SEEDS_ROOT "${CMAKE_CURRENT_BINARY_DIR}/generated_seeds")
set(FUZZ_GENERATED_WIRE_SEEDS "${FUZZ_GENERATED_SEEDS_ROOT}/fuzz_wire_validator")
set(FUZZ_GENERATED_JSON_SEEDS "${FUZZ_GENERATED_SEEDS_ROOT}/fuzz_json_codec")
set(FUZZ_SEEDS_STAMP "${FUZZ_GENERATED_SEEDS_ROOT}/.seeds_extracted.stamp")

file(MAKE_DIRECTORY "${FUZZ_GENERATED_WIRE_SEEDS}")
file(MAKE_DIRECTORY "${FUZZ_GENERATED_JSON_SEEDS}")

add_custom_command(
    OUTPUT "${FUZZ_SEEDS_STAMP}"
    COMMAND fuzz_extract_seeds
            "${FUZZ_VECTORS_MD}"
            "${FUZZ_GENERATED_WIRE_SEEDS}"
            "${FUZZ_GENERATED_JSON_SEEDS}"
            "${FUZZ_SEEDS_STAMP}"
    DEPENDS fuzz_extract_seeds "${FUZZ_VECTORS_MD}"
    COMMENT "Extracting wire and JSON fuzz seeds from spec/bip-stratum-local/test-vectors.md"
    VERBATIM
)

add_custom_target(fuzz_generate_seeds ALL DEPENDS "${FUZZ_SEEDS_STAMP}")

function(add_stratum_fuzz_target name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE stratum_common stratum_proto)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(${name} PRIVATE -Wno-old-style-cast)
    endif()

    set(_smoke_dir "${CMAKE_CURRENT_BINARY_DIR}/smoke_corpus_${name}")
    file(MAKE_DIRECTORY "${_smoke_dir}")

    set(_seed_dirs "")
    set(_gen_dir "${FUZZ_GENERATED_SEEDS_ROOT}/${name}")
    if(name STREQUAL "fuzz_wire_validator" OR name STREQUAL "fuzz_json_codec")
        add_dependencies(${name} fuzz_generate_seeds)
        list(APPEND _seed_dirs "${_gen_dir}")
    endif()

    set(_checked_in_dir "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name}")
    if(EXISTS "${_checked_in_dir}")
        list(APPEND _seed_dirs "${_checked_in_dir}")
    endif()

    add_test(
        NAME fuzz_smoke_${name}
        COMMAND ${name} "${_smoke_dir}" ${_seed_dirs} -runs=200 -max_len=4096
    )
endfunction()

add_stratum_fuzz_target(fuzz_wire_validator fuzz_wire_validator.cpp)
add_stratum_fuzz_target(fuzz_json_codec fuzz_json_codec.cpp)
add_stratum_fuzz_target(fuzz_sv1_protocol fuzz_sv1_protocol.cpp)
add_stratum_fuzz_target(fuzz_address_endpoint fuzz_address_endpoint.cpp)
