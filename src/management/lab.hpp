#pragma once

#include "security.hpp"
#include <memory>

namespace agentguard::management::web {
// Only the opt-in synthetic lab executable links this composition.
class Lab final {
public:
    struct Result { int status; Json body; };
    Lab(Authority&, const std::string& fresh_database);
    ~Lab();
    Lab(const Lab&) = delete;
    Lab& operator=(const Lab&) = delete;
    Result get(const std::string&, const std::string& session, const Session&);
    Result post(const std::string&, const Json&, const std::string& session, const Session&);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
