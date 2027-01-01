#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace agentguard::publication { class Service; }

namespace agentguard::policy {

inline constexpr std::size_t max_policy_bytes = 1024 * 1024;
inline constexpr std::size_t max_json_depth = 8;
inline constexpr std::size_t max_json_string_bytes = 256;
inline constexpr std::size_t max_json_object_members = 6;
inline constexpr std::size_t max_identifier_bytes = 128;
inline constexpr std::size_t max_rules = 4096;
inline constexpr std::size_t max_resources = 64;

struct Principal {
    std::string issuer;
    std::string subject;
    bool operator==(const Principal&) const = default;
};

struct Resource {
    std::string type;
    std::string id;
    bool operator==(const Resource&) const = default;
};

struct ToolDefinition {
    std::string_view tool_id;
    std::string_view action_id;
    std::string_view resource_type;
};

// The returned pointer has static lifetime. The registry cannot be replaced.
[[nodiscard]] const ToolDefinition* find_tool(std::string_view tool_id) noexcept;

enum class Effect { allow, deny, require_approval };
struct Rule {
    std::string rule_id;
    Effect effect;
    Principal principal;
    std::string tool_id;
    std::string action_id;
    Resource resource;
};

enum class ParseErrorCode {
    too_large, too_deep, string_too_long, invalid_json, duplicate_key,
    invalid_schema, unsupported_version, invalid_identifier, unknown_tool,
    invalid_action, invalid_resource, duplicate_rule_id, too_many_rules,
    array_too_long, too_many_members
};
struct ParseError {
    ParseErrorCode code;
    std::optional<std::size_t> rule_index;
};

class PolicySnapshot {
public:
    [[nodiscard]] static std::variant<PolicySnapshot, ParseError> parse(std::string_view json);
    PolicySnapshot(const PolicySnapshot&) noexcept = default;
    PolicySnapshot& operator=(const PolicySnapshot&) noexcept = default;
    // Moving retains shared ownership in the source as well.
    PolicySnapshot(PolicySnapshot&& other) noexcept : data_(other.data_) {}
    PolicySnapshot& operator=(PolicySnapshot&& other) noexcept {
        data_ = other.data_;
        return *this;
    }

    [[nodiscard]] std::string_view version() const noexcept;
    // Empty for independently parsed legacy snapshots.
    [[nodiscard]] std::string_view managed_digest() const noexcept;
    [[nodiscard]] std::span<const Rule> rules() const noexcept;
    // Copies share the exact immutable snapshot. Separately parsed policies
    // never compare identical merely because their version names match.
    [[nodiscard]] bool same_instance(const PolicySnapshot& other) const noexcept { return data_ == other.data_; }

private:
    friend class agentguard::publication::Service;
    [[nodiscard]] PolicySnapshot with_managed_digest(std::string digest) const;
    struct Data;
    std::shared_ptr<const Data> data_;
    PolicySnapshot(std::string version, std::vector<Rule> rules);
};

// Optional trusted host admission fence for a fixed-snapshot durable gateway.
// A successful check admits an in-flight request with that immutable snapshot.
class Admission {
public:
    virtual ~Admission() = default;
    [[nodiscard]] virtual bool permits(const PolicySnapshot&) const = 0;
};

// These inputs must be supplied by a trusted gateway after authentication and
// resource extraction. This library cannot establish their provenance.
struct Request {
    Principal principal;
    std::string tool_id;
    std::vector<Resource> resources;
};

enum class Decision { allow, deny, require_approval };
enum class Reason { invalid_request, unknown_tool, explicit_deny, no_match, approval_required, permitted };
struct Result {
    Decision decision;
    Reason reason;
    std::string policy_version;
    bool operator==(const Result&) const = default;
};

[[nodiscard]] std::string_view to_string(Decision value) noexcept;
[[nodiscard]] std::string_view to_string(Reason value) noexcept;
// Unexpected failures propagate. Callers must fail closed on exceptions.
[[nodiscard]] Result evaluate(const PolicySnapshot& snapshot, const Request& request);

}  // namespace agentguard::policy
