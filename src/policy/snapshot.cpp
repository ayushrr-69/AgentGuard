#include "agentguard/policy.hpp"

#include <utility>

namespace agentguard::policy {
struct PolicySnapshot::Data {
    std::string version;
    std::vector<Rule> rules;
    std::string managed_digest;
};

PolicySnapshot::PolicySnapshot(std::string version, std::vector<Rule> rules)
    : data_(std::make_shared<const Data>(Data{std::move(version), std::move(rules), {}})) {}

PolicySnapshot PolicySnapshot::with_managed_digest(std::string digest) const {
    auto copy = std::make_shared<Data>(*data_);
    copy->managed_digest = std::move(digest);
    PolicySnapshot result(*this);
    result.data_ = std::move(copy);
    return result;
}
std::string_view PolicySnapshot::managed_digest() const noexcept { return data_->managed_digest; }
std::string_view PolicySnapshot::version() const noexcept { return data_->version; }
std::span<const Rule> PolicySnapshot::rules() const noexcept { return data_->rules; }
}  // namespace agentguard::policy
