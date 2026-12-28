#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include "agentguard/ollama.hpp"

namespace agentguard::ollama::detail {
// Internal transport seam for loopback mock tests. Production uses port 11434.
std::optional<std::string> exchange(std::uint16_t port, std::string_view body,
                                    int timeout_ms);
std::optional<std::string> proposal(std::string_view response);
// Internal test seam. The public entry point always uses the fixed production port.
Result propose_at(orchestration::Orchestrator&, orchestration::Turn&, std::string_view task,
                  std::uint16_t port, int timeout_ms);
// Trusted demonstration evidence. Never write the raw proposal to logs.
Result propose_with_evidence(orchestration::Orchestrator&, orchestration::Turn&,
                             std::string_view task, std::string& generated_proposal);
}
