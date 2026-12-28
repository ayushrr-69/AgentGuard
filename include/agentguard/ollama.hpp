#pragma once

#include "agentguard/orchestration.hpp"
#include <optional>
#include <string_view>

namespace agentguard::ollama {

enum class Status { executed, invalid_task, unavailable, invalid_response, turn_rejected };

struct Result {
    Status status;
    std::optional<orchestration::Result> gateway;
};

// The host supplies only model-visible task text. The endpoint and model are fixed.
// The turn and orchestrator remain owned by the trusted host.
[[nodiscard]] Result propose(orchestration::Orchestrator&, orchestration::Turn&,
                             std::string_view task);

} // namespace agentguard::ollama
