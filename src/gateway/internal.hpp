#pragma once

#include "agentguard/gateway.hpp"

namespace agentguard::gateway::detail {
enum class RequestError { invalid, unsupported };
using ParsedRequest = std::variant<DocumentRead, DocumentWrite, RequestError>;

class RequestParser {
public:
    [[nodiscard]] static ParsedRequest parse(std::string_view input);
};
}  // namespace agentguard::gateway::detail
