#include "policy_test_helpers.hpp"

#include <gtest/gtest.h>
#include <atomic>
#include <thread>

using namespace policy_test;

TEST(PolicyConcurrency, SharedSnapshotSupportsConcurrentReads) {
    constexpr int threads = 8;
    constexpr int iterations = 2000;
    const auto p = snapshot({rule("a"), rule("h", "require_approval", "doc2"), rule("d", "deny", "doc3")});
    const std::vector<Request> requests{
        request(), request({{"document_id", "doc2"}}), request({{"document_id", "doc3"}})};
    const std::vector<Reason> expected{Reason::permitted, Reason::approval_required, Reason::explicit_deny};
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < threads; ++t) {
        workers.emplace_back([&] {
            for (int i = 0; i < iterations; ++i) {
                for (std::size_t k = 0; k < requests.size(); ++k) {
                    if (evaluate(p, requests[k]).reason != expected[k]) ++failures;
                }
            }
        });
    }
    for (auto& worker : workers) worker.join();
    EXPECT_EQ(failures.load(), 0U);
}
