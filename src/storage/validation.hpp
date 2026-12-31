#pragma once

#include "agentguard/policy.hpp"
#include <algorithm>
#include <string>
#include <string_view>

namespace agentguard::storage::validation {
inline bool identifier(std::string_view s, std::size_t max) {
    if (s.empty() || s.size() > max) return false;
    for (char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
    return true;
}
inline bool principal_part(std::string_view s) {
    return !s.empty() && s.size() <= policy::max_identifier_bytes &&
        std::all_of(s.begin(), s.end(), [](char c) { return c >= '!' && c <= '~'; });
}
inline bool policy_version(std::string_view s) {
    auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    if (s.empty() || s.size() > policy::max_identifier_bytes || !alnum(s.front())) return false;
    for (char c : s) if (!alnum(c) && c != '.' && c != '_' && c != ':' && c != '-') return false;
    return true;
}
inline bool document_id(std::string_view s) {
    auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    if (!identifier(s, policy::max_identifier_bytes) || !alnum(s.front()) ||
        s.find('.') != std::string_view::npos) return false;
    std::string upper(s);
    for (auto& c : upper) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return upper != "CON" && upper != "PRN" && upper != "AUX" && upper != "NUL" &&
        !(upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
          upper[3] >= '1' && upper[3] <= '9');
}
} // namespace agentguard::storage::validation
