#pragma once
#include "agentguard/orchestration.hpp"
#include <iosfwd>

namespace agentguard::mcp {
inline constexpr std::string_view protocol_version = "2026-07-28";
inline constexpr std::size_t max_message_bytes = 131072;
// Processes one newline-delimited message. Empty output means notification.
[[nodiscard]] std::string handle(std::string_view message, const orchestration::Orchestrator&);
// Bounded newline framing. An incomplete final frame is rejected.
void serve(std::istream&, std::ostream&, const orchestration::Orchestrator&);
}
