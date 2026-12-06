#include "stratum-local/json_codec.h"
#include "stratum-local/message_validator.h"
#include "proto/stratum.capnp.h"

#include <capnp/serialize.h>
#include <kj/exception.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::string slugify(const std::string& heading) {
    std::string out;
    bool prev_us = false;
    for (char raw : heading) {
        const auto c = static_cast<unsigned char>(raw);
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
            prev_us = false;
        } else if (!prev_us && !out.empty()) {
            out.push_back('_');
            prev_us = true;
        }
    }
    while (!out.empty() && out.back() == '_') {
        out.pop_back();
    }
    if (out.size() > 48) {
        out.resize(48);
        while (!out.empty() && out.back() == '_') {
            out.pop_back();
        }
    }
    return out.empty() ? "vector" : out;
}

void write_file_bytes(const fs::path& p, const void* data, size_t len) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Failed to open output file: " + p.string());
    }
    out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 4) {
        std::cerr << "Usage: " << argv[0]
                  << " <test-vectors.md> <wire_seed_dir> <json_seed_dir> [stamp_file]\n";
        return 2;
    }

    const fs::path md_path = argv[1];
    const fs::path wire_dir = argv[2];
    const fs::path json_dir = argv[3];

    std::ifstream in(md_path);
    if (!in) {
        std::cerr << "Error: cannot open " << md_path << "\n";
        return 1;
    }

    fs::create_directories(wire_dir);
    fs::create_directories(json_dir);

    stratum_local::JsonTranscoder transcoder;

    std::string line;
    std::string current_heading;
    bool saw_full_wire_hex = false;
    bool in_hex_block = false;
    std::string hex_accum;
    size_t extracted = 0;

    auto flush_vector = [&]() -> bool {
        if (hex_accum.empty()) {
            return true;
        }
        auto bytes = stratum_local::from_hex_string(
            kj::arrayPtr(hex_accum.data(), hex_accum.size()));
        if (bytes.empty() || (bytes.size() % sizeof(capnp::word)) != 0) {
            std::cerr << "Error: vector '" << current_heading
                      << "' has invalid byte length " << bytes.size() << "\n";
            return false;
        }

        const std::string base_name = slugify(current_heading);
        write_file_bytes(wire_dir / (base_name + ".bin"), bytes.data(), bytes.size());

        std::vector<capnp::word> words(bytes.size() / sizeof(capnp::word));
        std::memcpy(words.data(), bytes.data(), bytes.size());

        std::string err;
        kj::ArrayPtr<const capnp::word> word_ptr(words.data(), words.size());
        if (!stratum_local::MessageValidator::validateSingleSegmentWords(word_ptr, err)) {
            std::cerr << "Error: vector '" << current_heading
                      << "' failed single-segment check: " << err << "\n";
            return false;
        }

        capnp::FlatArrayMessageReader reader(word_ptr);
        stratum::capnp::StratumMessage::Reader msg;
        if (!stratum_local::MessageValidator::validateReader(reader, msg, err, false)) {
            std::cerr << "Error: vector '" << current_heading
                      << "' failed MessageValidator::validateReader: " << err << "\n";
            return false;
        }

        auto json = transcoder.encodeMessage(msg);
        write_file_bytes(json_dir / (base_name + ".json"), json.cStr(), json.size());

        ++extracted;
        hex_accum.clear();
        return true;
    };

    try {
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            if (in_hex_block) {
                if (line.rfind("```", 0) == 0) {
                    in_hex_block = false;
                    saw_full_wire_hex = false;
                    if (!flush_vector()) {
                        return 1;
                    }
                } else {
                    for (char raw : line) {
                        const auto c = static_cast<unsigned char>(raw);
                        if (!std::isspace(c)) {
                            hex_accum.push_back(raw);
                        }
                    }
                }
                continue;
            }

            if (line.rfind("## ", 0) == 0) {
                current_heading = line.substr(3);
                saw_full_wire_hex = false;
            } else if (line == "### Full Wire Hex") {
                saw_full_wire_hex = true;
            } else if (saw_full_wire_hex && line == "```hex") {
                in_hex_block = true;
                hex_accum.clear();
            }
        }
    } catch (const kj::Exception& e) {
        std::cerr << "Error decoding vector '" << current_heading
                  << "': " << e.getDescription().cStr() << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Error decoding vector '" << current_heading
                  << "': " << e.what() << "\n";
        return 1;
    }

    if (extracted == 0) {
        std::cerr << "Error: no '### Full Wire Hex' vectors found in " << md_path << "\n";
        return 1;
    }

    if (argc >= 5) {
        const std::string stamp = std::to_string(extracted) + " vectors extracted\n";
        write_file_bytes(argv[4], stamp.data(), stamp.size());
    }

    std::cout << "Extracted " << extracted << " wire + JSON fuzz seeds from " << md_path << "\n";
    return 0;
}
