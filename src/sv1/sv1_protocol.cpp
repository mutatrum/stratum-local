#include "stratum-local/sv1/sv1_protocol.h"
#include "stratum-local/common.h"
#include "stratum-local/json_utils.h"
#include <sstream>
#include <iomanip>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdlib>

namespace stratum_local {

static bool parse_hex_mask(std::string_view str, uint32_t& out_mask) {
    auto mask = parse_uint32(str, false);
    if (!mask) return false;
    out_mask = *mask;
    return true;
}

bool Sv1Protocol::parse_line(std::string_view line, Sv1Message& out_msg) {
    line = trim_whitespace(line);
    if (line.empty() || line.front() != '{' || line.back() != '}') {
        return false;
    }

    out_msg = Sv1Message{};

    // 1. Extract "id"
    std::string_view id_val;
    if (find_json_value(line, "id", id_val) != std::string_view::npos) {
        out_msg.id_str = std::string(id_val);
        if (id_val != "null" && !id_val.empty()) {
            out_msg.has_id = true;
            char* end = nullptr;
            out_msg.id = std::strtoll(out_msg.id_str.c_str(), &end, 10);
        }
    }

    // 2. Extract "method"
    std::string_view method_val;
    if (find_json_value(line, "method", method_val) != std::string_view::npos && !method_val.empty()) {
        out_msg.method_str = std::string(method_val);
        if (method_val == "mining.subscribe") out_msg.method = Sv1Method::SUBSCRIBE;
        else if (method_val == "mining.authorize") out_msg.method = Sv1Method::AUTHORIZE;
        else if (method_val == "mining.submit") out_msg.method = Sv1Method::SUBMIT;
        else if (method_val == "mining.suggest_difficulty") out_msg.method = Sv1Method::SUGGEST_DIFFICULTY;
        else if (method_val == "mining.suggest_target") out_msg.method = Sv1Method::SUGGEST_TARGET;
        else if (method_val == "mining.configure") out_msg.method = Sv1Method::CONFIGURE;
        else if (method_val == "mining.extranonce.subscribe") out_msg.method = Sv1Method::EXTRANONCE_SUBSCRIBE;
        else if (method_val == "mining.notify") out_msg.method = Sv1Method::NOTIFY;
        else if (method_val == "mining.set_difficulty") out_msg.method = Sv1Method::SET_DIFFICULTY;
        else if (method_val == "mining.set_extranonce") out_msg.method = Sv1Method::SET_EXTRANONCE;
        else if (method_val == "mining.set_version_mask") out_msg.method = Sv1Method::SET_VERSION_MASK;
        else out_msg.method = Sv1Method::UNKNOWN;

        if (out_msg.id_str == "null" || !out_msg.has_id) {
            out_msg.is_notification = true;
        }
    }

    // 3. Extract "params"
    std::string_view params_val;
    if (find_json_value(line, "params", params_val) != std::string_view::npos) {
        auto param_elems = split_json_array(params_val);
        for (const auto& elem : param_elems) {
            out_msg.params.emplace_back(elem);
        }
    }

    // 4. Extract "result" (if response)
    std::string_view result_val;
    if (find_json_value(line, "result", result_val) != std::string_view::npos) {
        out_msg.is_response = true;
        out_msg.result_raw = std::string(result_val);
        if (result_val == "true") {
            out_msg.has_result_bool = true;
            out_msg.result_bool = true;
        } else if (result_val == "false") {
            out_msg.has_result_bool = true;
            out_msg.result_bool = false;
        }
    }

    // 5. Extract "error"
    std::string_view error_val;
    if (find_json_value(line, "error", error_val) != std::string_view::npos) {
        if (error_val != "null" && !error_val.empty()) {
            out_msg.has_error = true;
            // Parse array e.g. [20, "message", null]
            if (error_val.front() == '[') {
                std::string_view err_inner = error_val.substr(1, error_val.size() - 2);
                size_t comma = err_inner.find(',');
                if (comma != std::string_view::npos) {
                    std::string_view code_str = trim_whitespace(err_inner.substr(0, comma));
                    char* end = nullptr;
                    out_msg.error_code = static_cast<int>(std::strtol(std::string(code_str).c_str(), &end, 10));
                    std::string_view rest = trim_whitespace(err_inner.substr(comma + 1));
                    if (!rest.empty() && rest.front() == '"') {
                        size_t q2 = rest.find('"', 1);
                        if (q2 != std::string_view::npos) {
                            out_msg.error_msg = std::string(rest.substr(1, q2 - 1));
                        }
                    }
                }
            } else {
                out_msg.error_msg = std::string(error_val);
            }
        }
    }

    return true;
}

std::string Sv1Protocol::format_subscribe_response(
    std::string_view id_str,
    std::span<const uint8_t> extranonce1,
    uint8_t extranonce2_size) {

    std::string extranonce1_hex = to_hex(extranonce1);
    if (extranonce1_hex.empty()) extranonce1_hex = "00000000";

    std::ostringstream ss;
    ss << "{\"id\":" << (id_str.empty() ? "null" : id_str)
       << ",\"result\":[[[\"mining.notify\",\"01\"]],\""
       << extranonce1_hex << "\"," << static_cast<unsigned int>(extranonce2_size) << "],\"error\":null}\n";
    return ss.str();
}

std::string Sv1Protocol::format_authorize_response(
    std::string_view id_str,
    bool success) {

    std::ostringstream ss;
    ss << "{\"id\":" << (id_str.empty() ? "null" : id_str)
       << ",\"result\":" << (success ? "true" : "false")
       << ",\"error\":null}\n";
    return ss.str();
}

std::string Sv1Protocol::format_configure_request(
    uint64_t id,
    uint32_t version_mask) {

    std::ostringstream ss;
    ss << "{\"id\":" << id
       << ",\"method\":\"mining.configure\",\"params\":[[\"version-rolling\"],{"
       << "\"version-rolling.mask\":\"" << to_hex_u32(version_mask)
       << "\",\"version-rolling.min-bit-count\":0}]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_configure_response(
    std::string_view id_str,
    uint32_t version_mask) {

    std::ostringstream ss;
    ss << "{\"id\":" << (id_str.empty() ? "null" : id_str)
       << ",\"result\":{\"version-rolling\":true,\"version-rolling.mask\":\""
       << to_hex_u32(version_mask)
       << "\"},\"error\":null}\n";
    return ss.str();
}

std::string Sv1Protocol::format_submit_response(
    std::string_view id_str,
    bool success,
    int error_code,
    std::string_view error_msg) {

    std::ostringstream ss;
    ss << "{\"id\":" << (id_str.empty() ? "null" : id_str);
    if (success) {
        ss << ",\"result\":true,\"error\":null}\n";
    } else {
        ss << ",\"result\":false,\"error\":[" << error_code << ",\""
           << (error_msg.empty() ? "Rejected" : error_msg) << "\",null]}\n";
    }
    return ss.str();
}

std::string Sv1Protocol::format_notify(
    const Sv1NotifyParams& notify) {

    std::ostringstream ss;
    ss << "{\"id\":null,\"method\":\"mining.notify\",\"params\":[\""
       << notify.job_id << "\",\""
       << notify.prevhash_hex << "\",\""
       << notify.coinb1_hex << "\",\""
       << notify.coinb2_hex << "\",[";
    for (size_t i = 0; i < notify.merkle_branches_hex.size(); ++i) {
        if (i > 0) ss << ",";
        ss << "\"" << notify.merkle_branches_hex[i] << "\"";
    }
    ss << "],\"" << notify.version_hex << "\",\""
       << notify.nbits_hex << "\",\""
       << notify.ntime_hex << "\","
       << (notify.clean_jobs ? "true" : "false") << "]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_set_difficulty(
    double difficulty) {

    std::ostringstream ss;
    ss << "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":["
       << std::setprecision(8) << difficulty << "]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_suggest_difficulty(
    uint64_t id,
    double difficulty) {

    std::ostringstream ss;
    ss << "{\"id\":" << id << ",\"method\":\"mining.suggest_difficulty\",\"params\":["
       << std::setprecision(8) << difficulty << "]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_set_extranonce(
    std::span<const uint8_t> extranonce1,
    uint8_t extranonce2_size) {

    std::string extranonce1_hex = to_hex(extranonce1);
    if (extranonce1_hex.empty()) extranonce1_hex = "00000000";

    std::ostringstream ss;
    ss << "{\"id\":null,\"method\":\"mining.set_extranonce\",\"params\":[\""
       << extranonce1_hex << "\"," << static_cast<unsigned int>(extranonce2_size) << "]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_set_version_mask(uint32_t version_mask) {
    return "{\"id\":null,\"method\":\"mining.set_version_mask\",\"params\":[\"" +
           to_hex_u32(version_mask) + "\"]}\n";
}

std::string Sv1Protocol::format_subscribe_request(
    uint64_t id,
    std::string_view user_agent) {

    std::ostringstream ss;
    ss << "{\"id\":" << id << ",\"method\":\"mining.subscribe\",\"params\":[\""
       << user_agent << "\"]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_authorize_request(
    uint64_t id,
    std::string_view user,
    std::string_view pass) {

    std::ostringstream ss;
    ss << "{\"id\":" << id << ",\"method\":\"mining.authorize\",\"params\":[\""
       << user << "\",\"" << pass << "\"]}\n";
    return ss.str();
}

std::string Sv1Protocol::format_submit_request(
    uint64_t id,
    std::string_view user,
    std::string_view job_id,
    std::string_view extranonce2_hex,
    std::string_view ntime_hex,
    std::string_view nonce_hex,
    std::string_view version_bits_hex) {

    std::ostringstream ss;
    ss << "{\"id\":" << id << ",\"method\":\"mining.submit\",\"params\":[\""
       << user << "\",\"" << job_id << "\",\""
       << extranonce2_hex << "\",\""
       << ntime_hex << "\",\""
       << nonce_hex << "\"";
    if (!version_bits_hex.empty()) {
        ss << ",\"" << version_bits_hex << "\"";
    }
    ss << "]}\n";
    return ss.str();
}

bool Sv1Protocol::parse_subscribe_response(
    const Sv1Message& msg,
    Sv1SubscribeResult& out_res) {

    if (!msg.is_response || msg.has_error || msg.result_raw.empty()) {
        return false;
    }

    auto elems = split_json_array(msg.result_raw);
    if (elems.size() < 3) return false;

    // Element 1 is extranonce1 hex
    out_res.extranonce1 = from_hex(elems[1]);
    if (out_res.extranonce1.empty() && !elems[1].empty()) return false; // not hex

    // Element 2 is extranonce2_size
    auto en2_sz = parse_uint32(elems[2], true);
    out_res.extranonce2_size = (en2_sz && *en2_sz > 0 && *en2_sz <= 255)
        ? static_cast<uint8_t>(*en2_sz)
        : 4;

    return true;
}

bool Sv1Protocol::parse_configure_mask(
    const Sv1Message& msg,
    uint32_t& out_mask) {

    for (const auto& param : msg.params) {
        std::string_view val;
        if (find_json_value(param, "version-rolling.mask", val) != std::string_view::npos) {
            return parse_hex_mask(val, out_mask);
        }
    }
    return false;
}

bool Sv1Protocol::parse_configure_response(
    const Sv1Message& msg,
    uint32_t& out_mask) {

    if (!msg.is_response || msg.has_error || msg.result_raw.empty()) {
        return false;
    }

    std::string_view val;
    if (find_json_value(msg.result_raw, "version-rolling.mask", val) == std::string_view::npos) {
        return false;
    }
    return parse_hex_mask(val, out_mask);
}

bool Sv1Protocol::parse_notify_params(
    const Sv1Message& msg,
    Sv1NotifyParams& out_notify) {

    if (msg.params.size() < 8) return false;

    out_notify.job_id = msg.params[0];
    out_notify.prevhash_hex = msg.params[1];
    out_notify.coinb1_hex = msg.params[2];
    out_notify.coinb2_hex = msg.params[3];

    // Params[4] is merkle_branch array e.g. ["hash1", "hash2", ...]
    out_notify.merkle_branches_hex.clear();
    std::string_view m_str = msg.params[4];
    m_str = trim_whitespace(m_str);
    if (m_str.size() >= 2 && m_str.front() == '[' && m_str.back() == ']') {
        std::string_view inner = m_str.substr(1, m_str.size() - 2);
        size_t p = 0;
        while (p < inner.size()) {
            size_t q1 = inner.find('"', p);
            if (q1 == std::string_view::npos) break;
            size_t q2 = inner.find('"', q1 + 1);
            if (q2 == std::string_view::npos) break;
            out_notify.merkle_branches_hex.emplace_back(inner.substr(q1 + 1, q2 - q1 - 1));
            p = q2 + 1;
        }
    }

    out_notify.version_hex = msg.params[5];
    out_notify.nbits_hex = msg.params[6];
    out_notify.ntime_hex = msg.params[7];
    if (msg.params.size() >= 9) {
        out_notify.clean_jobs = (msg.params[8] == "true" || msg.params[8] == "1");
    } else {
        out_notify.clean_jobs = false;
    }

    return true;
}

bool Sv1Protocol::parse_difficulty_param(
    const Sv1Message& msg,
    double& out_difficulty) {

    if (msg.params.empty()) {
        return false;
    }
    std::string_view sv = trim_whitespace(msg.params[0]);
    if (sv.empty() || sv.find_first_of("xX") != std::string_view::npos) {
        return false;
    }
    std::string s(sv);
    char* end = nullptr;
    errno = 0;
    double val = std::strtod(s.c_str(), &end);
    if (errno == ERANGE || end != s.c_str() + s.size() || !std::isfinite(val) || val <= 0.0) {
        return false;
    }
    out_difficulty = val;
    return true;
}

} // namespace stratum_local
