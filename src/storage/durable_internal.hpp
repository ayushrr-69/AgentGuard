#pragma once
#include "agentguard/durable.hpp"
#include <functional>

namespace agentguard::durable {
// Internal transaction adapter. Only Gateway and the offline owner use it.
class Journal {
public:
    explicit Journal(budget::Service& budget) : budget_(budget) {}
    void validate(const approval::Action&, const policy::PolicySnapshot&);
    void denied(const approval::Action&, std::string_view, const policy::PolicySnapshot&);
    std::string request_approval(approval::Service&, const approval::Action&, std::string_view,
                                 const policy::PolicySnapshot&);
    budget::Reservation prepare(const approval::Action&, std::string_view, const policy::PolicySnapshot&,
                                std::string_view, const std::function<void()>&);
    void complete(const budget::Reservation&, budget::Outcome);
    void reconcile(std::string_view, budget::Outcome, std::string_view);
    std::optional<Status> status(const policy::Principal&, std::string_view);
    std::vector<Status> unresolved(std::string_view, std::size_t);
private:
    budget::Service& budget_;
};
} // namespace agentguard::durable
