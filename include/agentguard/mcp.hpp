#pragma once
#include "agentguard/orchestration.hpp"
#include <iosfwd>

namespace agentguard::mcp {
inline constexpr std::string_view protocol_version = "2026-07-28";
inline constexpr std::size_t max_request_bytes = 131072;
inline constexpr std::size_t max_id_bytes = 128;
// JSON escaping can expand each byte to six characters. Allow the maximum
// document and ID plus fixed protocol fields.
inline constexpr std::size_t max_response_bytes = 6 * gateway::max_content_bytes + 6 * max_id_bytes + 2048;
[[nodiscard]] constexpr bool response_fits(std::size_t bytes) noexcept { return bytes <= max_response_bytes; }
// Processes one newline-delimited message. Empty output means notification.
[[nodiscard]] std::string handle(std::string_view message, const orchestration::Orchestrator&);
// Bounded newline framing. An incomplete final frame is rejected.
void serve(std::istream&, std::ostream&, const orchestration::Orchestrator&);
}
