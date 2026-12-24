#include "internal.hpp"

#include <array>

namespace agentguard::policy {
namespace {
constexpr std::array<ToolDefinition, 3> tools{{
    {"email.send", "send", "email_recipient"},
    {"document.read", "read", "document_id"},
    {"document.write", "write", "document_id"},
}};

constexpr bool alnum(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
}  // namespace

const ToolDefinition* find_tool(std::string_view id) noexcept {
    for (const auto& tool : tools) {
        if (tool.tool_id == id) return &tool;
    }
    return nullptr;
}

namespace detail {
bool identifier(std::string_view value) noexcept {
    if (value.empty() || value.size() > max_identifier_bytes || !alnum(value.front())) return false;
    for (char c : value) {
        if (!alnum(c) && c != '.' && c != '_' && c != ':' && c != '-') return false;
    }
    return true;
}

bool opaque_id(std::string_view value) noexcept {
    if (value.empty() || value.size() > max_identifier_bytes) return false;
    for (char c : value) if (c < '!' || c > '~') return false;
    return true;
}

bool principal_valid(const Principal& p) noexcept {
    return opaque_id(p.issuer) && opaque_id(p.subject);
}

bool resource_valid(const Resource& r, const ToolDefinition& tool) noexcept {
    if (r.type != tool.resource_type || !opaque_id(r.id)) return false;
    if (r.type == "document_id") return identifier(r.id);
    if (r.type != "email_recipient") return false;
    const auto at = r.id.find('@');
    if (at == std::string::npos || at == 0 || at + 1 == r.id.size() || r.id.find('@', at + 1) != std::string::npos) return false;
    for (char c : std::string_view(r.id).substr(0, at)) {
        if (!alnum(c) && c != '.' && c != '_' && c != '+' && c != '-') return false;
    }
    for (char c : std::string_view(r.id).substr(at + 1)) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
    }
    return true;
}

RequestValidation validate_request(const Request& request) noexcept {
    // Stage 1 checks structure independently of the registry.
    if (!principal_valid(request.principal) || !identifier(request.tool_id) ||
        request.resources.empty() || request.resources.size() > max_resources) {
        return {nullptr, Reason::invalid_request};
    }
    for (std::size_t i = 0; i < request.resources.size(); ++i) {
        const auto& resource = request.resources[i];
        if (!identifier(resource.type) || !opaque_id(resource.id)) return {nullptr, Reason::invalid_request};
        for (std::size_t j = 0; j < i; ++j) {
            if (resource == request.resources[j]) return {nullptr, Reason::invalid_request};
        }
    }

    // Stage 2 resolves the tool and checks its resource contract.
    const auto* tool = find_tool(request.tool_id);
    if (!tool) return {nullptr, Reason::unknown_tool};
    for (const auto& resource : request.resources) {
        if (!resource_valid(resource, *tool)) return {nullptr, Reason::invalid_request};
    }
    return {tool, std::nullopt};
}
}  // namespace detail
}  // namespace agentguard::policy
