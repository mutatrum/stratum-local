# Stratum Local Fuzzing & Sanitizer Test Suite

This directory contains coverage-guided `libFuzzer` harnesses built with Clang's SanitizerCoverage, AddressSanitizer (ASan), and UndefinedBehaviorSanitizer (UBSan) for untrusted-input parsers in `stratum-local`.

---

## Prerequisites

* **For fuzzing (`-DENABLE_FUZZING=ON`):** Clang 14+ (for example `clang-18` / `clang++-18`) with `libFuzzer` (`libclang-rt-*-dev`), plus standard `stratum-local` build dependencies (`cmake`, `ninja`, `libcapnp-dev`).
* **For ASan/UBSan unit and integration tests (`-DENABLE_SANITIZERS=ON`):** GCC 11+ or Clang 14+.
* Neither option can be combined with `-DSTATIC_LINK=ON`.

---

## Fuzz Targets

| Target | Source | Untrusted-Input Surface |
| :--- | :--- | :--- |
| **`fuzz_wire_validator`** | [`fuzz_wire_validator.cpp`](fuzz_wire_validator.cpp) | BIP Section 1.1 single-segment wire framing, Cap'n Proto `FlatArrayMessageReader` deserialization with traversal limits, `MessageValidator::validateReader` (server and client modes), `MiningJob` roundtrip serialization, and `validate_share_core` on `SubmitShare`. |
| **`fuzz_json_codec`** | [`fuzz_json_codec.cpp`](fuzz_json_codec.cpp) | Hex encoding/decoding (`from_hex_string`, `to_hex_string`) and `JsonTranscoder::decodeMessage` / `MessageValidator::validateMessage` / `encodeMessage`. |
| **`fuzz_sv1_protocol`** | [`fuzz_sv1_protocol.cpp`](fuzz_sv1_protocol.cpp) | `Sv1Protocol::parse_line`, SV1 parameter extractors (`subscribe`, `configure`, `notify`, `difficulty`), and `CoinbaseSplitter::parse_coinb_to_job` / `split_job_to_coinb`. |
| **`fuzz_address_endpoint`** | [`fuzz_address_endpoint.cpp`](fuzz_address_endpoint.cpp) | C address/script codecs (`address_to_scriptpubkey`, `parse_user_scriptpubkeys`, `scriptpubkey_to_address`, `build_coinbase_output` across Bech32/Bech32m, Base58Check, and raw hex) and `Endpoint::parse`. |

---

## Quickstart: Build & Smoke Tests

Configure an out-of-tree Clang fuzz build and build the fuzz targets:

```bash
cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang-18 \
  -DCMAKE_CXX_COMPILER=clang++-18 \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DENABLE_FUZZING=ON

cmake --build build-fuzz \
  --target fuzz_wire_validator fuzz_json_codec fuzz_sv1_protocol fuzz_address_endpoint \
  -j4
```

Run the quick CTest smoke tests (`-runs=200 -max_len=4096` per target):

```bash
ctest --test-dir build-fuzz -R '^fuzz_smoke_' --output-on-failure -j4
```

---

## Running Coverage-Guided Fuzzing

Seed corpora come from two places:

* **Build-time generated wire & JSON seeds (`build-fuzz/tests/fuzz/generated_seeds/`):** `fuzz_extract_seeds` automatically extracts every `### Full Wire Hex` vector from [`spec/bip-stratum-local/test-vectors.md`](../../spec/bip-stratum-local/test-vectors.md) into binary seeds for `fuzz_wire_validator` and `JsonTranscoder`-encoded JSON seeds for `fuzz_json_codec`. No binary `.bin` blobs are checked into git, and seeds stay automatically in sync with protocol changes.
* **Checked-in plain-text seeds (`tests/fuzz/corpus/<target>/`):** SV1 JSON-RPC lines (`fuzz_sv1_protocol`), Bitcoin addresses and URIs (`fuzz_address_endpoint`), raw hex (`fuzz_json_codec`), plus any future minimized regression crashers.

Pass a writable working corpus directory first and the seed directories after it; `libFuzzer` only writes newly discovered inputs to the first directory and treats the seed directories as read-only:

```bash
mkdir -p corpus/wire
./build-fuzz/tests/fuzz/fuzz_wire_validator \
  corpus/wire \
  build-fuzz/tests/fuzz/generated_seeds/fuzz_wire_validator \
  -max_total_time=60 \
  -max_len=4096
```

Useful `libFuzzer` options:

* **Parallel workers:** `-jobs=4 -workers=4` runs 4 parallel fuzzing jobs writing to the same corpus directory.
* **Verbose stats:** watch `cov:` (covered edges) and `ft:` (coverage features) climb as the fuzzer explores deeper parser branches.
* **Corpus minimization:** compact a large corpus down to the minimal set of inputs that preserve coverage:
  ```bash
  mkdir -p corpus/wire-min
  ./build-fuzz/tests/fuzz/fuzz_wire_validator -merge=1 corpus/wire-min corpus/wire build-fuzz/tests/fuzz/generated_seeds/fuzz_wire_validator
  ```
* **Deterministic regression check:** replay only the seed corpus with no mutation (`-runs=0`):
  ```bash
  ./build-fuzz/tests/fuzz/fuzz_wire_validator build-fuzz/tests/fuzz/generated_seeds/fuzz_wire_validator -runs=0
  ```

---

## Reproducing Crashes & Leaks

When a fuzz target finds an issue, `libFuzzer` writes the triggering input to the working directory as `crash-<hash>`, `leak-<hash>`, `oom-<hash>`, or `timeout-<hash>`.

Reproduce a single artifact deterministically:

```bash
./build-fuzz/tests/fuzz/fuzz_wire_validator crash-<hash>
```

Minimize a crashing input before filing a bug or adding a unit test:

```bash
./build-fuzz/tests/fuzz/fuzz_wire_validator -minimize_crash=1 -max_total_time=30 crash-<hash>
```

If LeakSanitizer flags an unrelated teardown leak during an exploratory run, you can temporarily run with `ASAN_OPTIONS=detect_leaks=0`.

---

## Running the Full Unit & Integration Suite Under ASan/UBSan

You can also build and run all existing CTest unit and E2E tests under ASan + UBSan (with either GCC or Clang, without `libFuzzer`):

```bash
cmake -S . -B build-san -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DENABLE_SANITIZERS=ON

cmake --build build-san -j4
ctest --test-dir build-san --output-on-failure -j4
```

---

## Adding a New Fuzz Target

1. Create `tests/fuzz/fuzz_<name>.cpp` implementing `extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)`.
2. Catch expected `kj::Exception` and `std::exception` rejections inside the harness so normal parse errors do not abort the fuzzer.
3. Register the target in [`tests/fuzz/CMakeLists.txt`](CMakeLists.txt):
   ```cmake
   add_stratum_fuzz_target(fuzz_<name> fuzz_<name>.cpp)
   ```
