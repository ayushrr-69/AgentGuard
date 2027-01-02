#pragma once

#include "security.hpp"
#include <memory>

namespace agentguard::management::web {
// Opt-in synthetic composition. The read-only executable never links this type.
class SyntheticMutations {
public:
    SyntheticMutations(Authority&, const std::string& fresh_database);
    ~SyntheticMutations();
    SyntheticMutations(const SyntheticMutations&) = delete;
    SyntheticMutations& operator=(const SyntheticMutations&) = delete;
    struct Result { int status; Json body; };
    Result get(const std::string& path, const std::string& token, const Session&);
    Result post(const std::string& path, const Json&, const std::string& token,
                const std::string& csrf, const Session&);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace agentguard::management::web
