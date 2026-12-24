#include "agentguard/policy.hpp"

#include <utility>

namespace agentguard::policy {
struct PolicySnapshot::Data {
    std::string version;
    std::vector<Rule> rules;
};

PolicySnapshot::PolicySnapshot(std::string version, std::vector<Rule> rules)
    : data_(std::make_shared<const Data>(Data{std::move(version), std::move(rules)})) {}

std::string_view PolicySnapshot::version() const noexcept { return data_->version; }
std::span<const Rule> PolicySnapshot::rules() const noexcept { return data_->rules; }
}  // namespace agentguard::policy
