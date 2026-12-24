#include "internal.hpp"

namespace agentguard::policy {

Result evaluate(const PolicySnapshot& snapshot, const Request& request) {
    const auto result = [&snapshot](Decision decision, Reason reason) {
        return Result{decision, reason, std::string(snapshot.version())};
    };
    if (!detail::principal_valid(request.principal) || !detail::identifier(request.tool_id) ||
        request.resources.empty() || request.resources.size() > max_resources) {
        return result(Decision::deny, Reason::invalid_request);
    }
    for (std::size_t i = 0; i < request.resources.size(); ++i) {
        const auto& r = request.resources[i];
        if (!detail::identifier(r.type) || !detail::opaque_id(r.id)) return result(Decision::deny, Reason::invalid_request);
        for (std::size_t j = 0; j < i; ++j) {
            if (r == request.resources[j]) return result(Decision::deny, Reason::invalid_request);
        }
    }
    const auto* tool = find_tool(request.tool_id);
    if (!tool) return result(Decision::deny, Reason::unknown_tool);
    for (const auto& resource : request.resources) {
        if (!detail::resource_valid(resource, *tool)) return result(Decision::deny, Reason::invalid_request);
    }

    bool missing = false;
    bool approval = false;
    for (const auto& resource : request.resources) {
        bool granted = false;
        for (const auto& rule : snapshot.rules()) {
            if (rule.principal != request.principal || rule.tool_id != tool->tool_id ||
                rule.action_id != tool->action_id || rule.resource != resource) continue;
            if (rule.effect == Effect::deny) return result(Decision::deny, Reason::explicit_deny);
            granted = true;
            if (rule.effect == Effect::require_approval) approval = true;
        }
        if (!granted) missing = true;
    }
    if (missing) return result(Decision::deny, Reason::no_match);
    if (approval) return result(Decision::require_approval, Reason::approval_required);
    return result(Decision::allow, Reason::permitted);
}

std::string_view to_string(Decision value) noexcept {
    switch (value) {
    case Decision::allow: return "ALLOW";
    case Decision::deny: return "DENY";
    case Decision::require_approval: return "REQUIRE_APPROVAL";
    }
    return "UNKNOWN";
}

std::string_view to_string(Reason value) noexcept {
    switch (value) {
    case Reason::invalid_request: return "INVALID_REQUEST";
    case Reason::unknown_tool: return "UNKNOWN_TOOL";
    case Reason::explicit_deny: return "EXPLICIT_DENY";
    case Reason::no_match: return "NO_MATCH";
    case Reason::approval_required: return "APPROVAL_REQUIRED";
    case Reason::permitted: return "PERMITTED";
    }
    return "UNKNOWN";
}
}  // namespace agentguard::policy
