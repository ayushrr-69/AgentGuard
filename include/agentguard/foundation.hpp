#pragma once

#include <string_view>

namespace agentguard {

// Build metadata only. This foundation exposes no authorization interfaces.
[[nodiscard]] std::string_view foundation_version() noexcept;
[[nodiscard]] long compiled_cpp_standard() noexcept;

}  // namespace agentguard
