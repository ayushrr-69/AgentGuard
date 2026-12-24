#pragma once

#include "agentguard/policy.hpp"

namespace agentguard::policy::detail {

[[nodiscard]] bool identifier(std::string_view value) noexcept;
[[nodiscard]] bool opaque_id(std::string_view value) noexcept;
[[nodiscard]] bool principal_valid(const Principal& principal) noexcept;
[[nodiscard]] bool resource_valid(const Resource& resource, const ToolDefinition& tool) noexcept;

struct RequestValidation {
    const ToolDefinition* tool;
    std::optional<Reason> error;
};
[[nodiscard]] RequestValidation validate_request(const Request& request) noexcept;

}  // namespace agentguard::policy::detail
