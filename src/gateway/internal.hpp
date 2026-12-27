#pragma once

#include "agentguard/gateway.hpp"

namespace agentguard::gateway::detail {
enum class RequestError { invalid, unsupported };
using ParsedRequest = std::variant<DocumentRead, DocumentWrite, RequestError>;
struct Envelope {
    ParsedRequest operation;
    std::string request_id, approval_id;
};
using ParsedEnvelope = std::variant<Envelope, RequestError>;

class RequestParser {
public:
    [[nodiscard]] static ParsedRequest parse(std::string_view input);
    [[nodiscard]] static ParsedEnvelope parse_envelope(std::string_view input, bool protected_request);
};
}  // namespace agentguard::gateway::detail
