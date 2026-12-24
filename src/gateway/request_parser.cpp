#include "internal.hpp"

#include <nlohmann/json.hpp>

#include <unordered_set>
#include <vector>

namespace agentguard::gateway::detail {
namespace {
using Json = nlohmann::json;

bool alnum(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool tool_identifier(std::string_view s) noexcept {
    if (s.empty() || s.size() > policy::max_identifier_bytes || !alnum(s.front())) return false;
    for (char c : s) if (!alnum(c) && c != '.' && c != '_' && c != ':' && c != '-') return false;
    return true;
}

bool document_id(std::string_view s) {
    if (s.empty() || s.size() > policy::max_identifier_bytes || !alnum(s.front())) return false;
    for (char c : s) if (!alnum(c) && c != '_' && c != '-') return false;
    std::string upper;
    upper.reserve(s.size());
    for (char c : s) upper += (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") return false;
    if (upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
        upper[3] >= '1' && upper[3] <= '9') return false;
    return true;
}

struct InvalidJson {};
bool fields(const Json& value, std::initializer_list<const char*> names) {
    if (!value.is_object() || value.size() != names.size()) return false;
    for (auto name : names) if (!value.contains(name)) return false;
    return true;
}
}  // namespace

ParsedRequest RequestParser::parse(std::string_view input) {
    if (input.size() > max_request_bytes || input.find('\0') != std::string_view::npos) return RequestError::invalid;
    try {
        std::vector<std::unordered_set<std::string>> keys;
        auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
            using Event = Json::parse_event_t;
            if (event == Event::array_start) throw InvalidJson{};
            if (event == Event::object_start) {
                if (depth >= 2) throw InvalidJson{};
                keys.emplace_back();
            }
            if (event == Event::key || (event == Event::value && value.is_string())) {
                const auto& s = value.get_ref<const std::string&>();
                if (s.size() > (event == Event::key ? 64U : max_content_bytes) || s.find('\0') != std::string::npos)
                    throw InvalidJson{};
                if (event == Event::key && (!keys.back().insert(s).second || keys.back().size() > 2)) throw InvalidJson{};
            }
            if (event == Event::object_end) keys.pop_back();
            return true;
        };
        const auto root = Json::parse(input.begin(), input.end(), callback);
        if (!fields(root, {"tool", "arguments"}) || !root.at("tool").is_string()) return RequestError::invalid;
        const auto& tool = root.at("tool").get_ref<const std::string&>();
        if (!tool_identifier(tool)) return RequestError::invalid;
        if (tool != "document.read" && tool != "document.write") return RequestError::unsupported;
        const auto& args = root.at("arguments");
        if (tool == "document.read" ? !fields(args, {"document_id"}) : !fields(args, {"document_id", "content"}))
            return RequestError::invalid;
        if (!args.at("document_id").is_string()) return RequestError::invalid;
        auto id = args.at("document_id").get<std::string>();
        if (!document_id(id)) return RequestError::invalid;
        if (tool == "document.read") return DocumentRead(std::move(id));
        if (!args.at("content").is_string()) return RequestError::invalid;
        auto content = args.at("content").get<std::string>();
        if (content.size() > max_content_bytes) return RequestError::invalid;
        return DocumentWrite(std::move(id), std::move(content));
    } catch (const InvalidJson&) {
        return RequestError::invalid;
    } catch (const Json::exception&) {
        return RequestError::invalid;
    }
}
}  // namespace agentguard::gateway::detail
