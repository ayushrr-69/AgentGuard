#include "internal.hpp"

#include <nlohmann/json.hpp>

#include <initializer_list>
#include <unordered_set>
#include <utility>

namespace agentguard::policy {
namespace {
using Json = nlohmann::json;
using Code = ParseErrorCode;

[[noreturn]] void fail(Code code) { throw ParseError{code, std::nullopt}; }

void fields(const Json& value, std::initializer_list<const char*> required) {
    if (!value.is_object() || value.size() != required.size()) fail(Code::invalid_schema);
    for (const auto* key : required) if (!value.contains(key)) fail(Code::invalid_schema);
}

std::string string_field(const Json& value, const char* key) {
    const auto& field = value.at(key);
    if (!field.is_string()) fail(Code::invalid_schema);
    return field.get<std::string>();
}

Rule parse_rule(const Json& value) {
    fields(value, {"rule_id", "effect", "principal", "tool_id", "action_id", "resource"});
    Rule rule{};
    rule.rule_id = string_field(value, "rule_id");
    rule.tool_id = string_field(value, "tool_id");
    rule.action_id = string_field(value, "action_id");
    const auto effect = string_field(value, "effect");
    if (effect == "allow") rule.effect = Effect::allow;
    else if (effect == "deny") rule.effect = Effect::deny;
    else if (effect == "require_approval") rule.effect = Effect::require_approval;
    else fail(Code::invalid_schema);

    const auto& principal = value.at("principal");
    fields(principal, {"issuer", "subject"});
    rule.principal = {string_field(principal, "issuer"), string_field(principal, "subject")};
    const auto& resource = value.at("resource");
    fields(resource, {"type", "id"});
    rule.resource = {string_field(resource, "type"), string_field(resource, "id")};

    if (!detail::identifier(rule.rule_id) || !detail::identifier(rule.tool_id) ||
        !detail::identifier(rule.action_id) || !detail::principal_valid(rule.principal)) fail(Code::invalid_identifier);
    const auto* tool = find_tool(rule.tool_id);
    if (!tool) fail(Code::unknown_tool);
    if (rule.action_id != tool->action_id) fail(Code::invalid_action);
    if (!detail::resource_valid(rule.resource, *tool)) fail(Code::invalid_resource);
    return rule;
}
}  // namespace

std::variant<PolicySnapshot, ParseError> PolicySnapshot::parse(std::string_view input) {
    if (input.size() > max_policy_bytes) return ParseError{Code::too_large, std::nullopt};
    if (input.find('\0') != std::string_view::npos) return ParseError{Code::invalid_json, std::nullopt};
    try {
        // The callback observes each key before insertion into the JSON object.
        // A stack handles objects nested inside arrays as well as objects.
        std::vector<std::unordered_set<std::string>> keys;
        auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
            using Event = Json::parse_event_t;
            if ((event == Event::object_start || event == Event::array_start) &&
                static_cast<std::size_t>(depth) >= max_json_depth) fail(Code::too_deep);
            if (event == Event::object_start) keys.emplace_back();
            if (event == Event::key || (event == Event::value && value.is_string())) {
                const auto& s = value.get_ref<const std::string&>();
                if (s.size() > max_json_string_bytes) fail(Code::string_too_long);
                if (event == Event::key && !keys.back().insert(s).second) fail(Code::duplicate_key);
            }
            if (event == Event::object_end) keys.pop_back();
            return true;
        };
        const auto root = Json::parse(input.begin(), input.end(), callback);
        fields(root, {"schema_version", "policy_version", "rules"});
        const auto& schema = root.at("schema_version");
        if (!schema.is_number_integer()) fail(Code::invalid_schema);
        if (schema != 1) fail(Code::unsupported_version);
        auto version = string_field(root, "policy_version");
        if (!detail::identifier(version)) fail(Code::invalid_identifier);
        const auto& list = root.at("rules");
        if (!list.is_array()) fail(Code::invalid_schema);
        if (list.size() > max_rules) fail(Code::too_many_rules);
        std::vector<Rule> rules;
        rules.reserve(list.size());
        std::unordered_set<std::string> ids;
        for (std::size_t i = 0; i < list.size(); ++i) {
            try {
                auto rule = parse_rule(list.at(i));
                if (!ids.insert(rule.rule_id).second) fail(Code::duplicate_rule_id);
                rules.push_back(std::move(rule));
            } catch (ParseError error) {
                error.rule_index = i;
                throw error;
            }
        }
        return PolicySnapshot(std::move(version), std::move(rules));
    } catch (const ParseError& error) {
        return error;
    } catch (const Json::exception&) {
        return ParseError{Code::invalid_json, std::nullopt};
    }
}
}  // namespace agentguard::policy
