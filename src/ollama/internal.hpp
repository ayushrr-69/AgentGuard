#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace agentguard::ollama::detail {
// Internal transport seam for loopback mock tests. Production uses port 11434.
std::optional<std::string> exchange(std::uint16_t port, std::string_view body,
                                    int timeout_ms);
std::optional<std::string> proposal(std::string_view response);
}
