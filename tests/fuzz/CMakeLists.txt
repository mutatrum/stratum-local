# libFuzzer Targets (built when -DENABLE_FUZZING=ON with Clang)

function(add_stratum_fuzz_target name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE stratum_common stratum_proto)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(${name} PRIVATE -Wno-old-style-cast)
    endif()
    set(_smoke_dir "${CMAKE_CURRENT_BINARY_DIR}/smoke_corpus_${name}")
    file(MAKE_DIRECTORY "${_smoke_dir}")
    set(_seed_dir "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name}")
    if(EXISTS "${_seed_dir}")
        add_test(
            NAME fuzz_smoke_${name}
            COMMAND ${name} "${_smoke_dir}" "${_seed_dir}" -runs=200 -max_len=4096
        )
    else()
        add_test(
            NAME fuzz_smoke_${name}
            COMMAND ${name} "${_smoke_dir}" -runs=200 -max_len=4096
        )
    endif()
endfunction()

add_stratum_fuzz_target(fuzz_wire_validator fuzz_wire_validator.cpp)
add_stratum_fuzz_target(fuzz_json_codec fuzz_json_codec.cpp)
add_stratum_fuzz_target(fuzz_sv1_protocol fuzz_sv1_protocol.cpp)
add_stratum_fuzz_target(fuzz_address_endpoint fuzz_address_endpoint.cpp)
