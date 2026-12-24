#pragma once

#include "agentguard/policy.hpp"

#include <string>
#include <utility>
#include <vector>

namespace policy_test {
using namespace agentguard::policy;

// Test inputs use controlled ASCII values without JSON escape characters.
inline std::string rule(std::string id, std::string effect = "allow", std::string resource = "doc1",
                        std::string issuer = "local", std::string subject = "agent",
                        std::string tool = "document.read", std::string action = "read",
                        std::string type = "document_id") {
    return "{\"rule_id\":\"" + id + "\",\"effect\":\"" + effect +
        "\",\"principal\":{\"issuer\":\"" + issuer + "\",\"subject\":\"" + subject +
        "\"},\"tool_id\":\"" + tool + "\",\"action_id\":\"" + action +
        "\",\"resource\":{\"type\":\"" + type + "\",\"id\":\"" + resource + "\"}}";
}

inline std::string policy(const std::vector<std::string>& rules) {
    std::string json = "{\"schema_version\":1,\"policy_version\":\"test-v1\",\"rules\":[";
    for (std::size_t i = 0; i < rules.size(); ++i) {
        if (i) json += ',';
        json += rules[i];
    }
    return json + "]}";
}

inline PolicySnapshot snapshot(const std::vector<std::string>& rules) {
    return std::get<PolicySnapshot>(PolicySnapshot::parse(policy(rules)));
}

inline Request request(std::vector<Resource> resources = {{"document_id", "doc1"}}) {
    return {{"local", "agent"}, "document.read", std::move(resources)};
}
}  // namespace policy_test
