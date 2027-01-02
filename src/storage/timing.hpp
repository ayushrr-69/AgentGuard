#pragma once

#include <chrono>
#include <cstdint>

namespace agentguard::storage::detail {
// Trusted per-thread diagnostics. Reset at each gateway phase.
inline thread_local std::int64_t last_transaction_us = 0;
inline thread_local unsigned gateway_phase = 8;
inline void reset_transaction_timing() noexcept { last_transaction_us = 0; }
} // namespace agentguard::storage::detail
