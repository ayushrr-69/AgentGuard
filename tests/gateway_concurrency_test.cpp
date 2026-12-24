#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>
#include <atomic>
#include <thread>

using namespace gateway_test;

TEST(GatewayConcurrency, SharedGatewayKeepsIdentityAndOperationsIsolated) {
    constexpr int threads = 8;
    constexpr int iterations = 100;
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), gateway_policy(), executor);
    const auto public_read = read("public"), peer_read = read("peer-doc"), write_request = write("writable", "exact content");
    const auto denied = read("restricted"), approval = read("reviewed"), invalid = std::string("{");
    const auto agent = token('a'), peer = token('b'), unknown = token('c');
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < threads; ++i) workers.emplace_back([&] {
        for (int n = 0; n < iterations; ++n) {
            const auto check = [&](const std::string& credential, const std::string& json, Outcome expected) {
                if (gateway.handle(credential, json).outcome != expected) ++failures;
            };
            check(agent, public_read, Outcome::execution_succeeded);
            check(peer, peer_read, Outcome::execution_succeeded);
            check(agent, write_request, Outcome::execution_succeeded);
            check(peer, public_read, Outcome::policy_denied);
            check(agent, denied, Outcome::policy_denied);
            check(agent, approval, Outcome::approval_required);
            check(agent, invalid, Outcome::request_invalid);
            check(unknown, public_read, Outcome::authentication_rejected);
        }
    });
    for (auto& worker : workers) worker.join();
    EXPECT_EQ(failures.load(), 0U);
    const auto calls = executor->calls();
    ASSERT_EQ(calls.size(), static_cast<std::size_t>(threads * iterations * 3));
    std::size_t public_count = 0, peer_count = 0, write_count = 0;
    for (const auto& call : calls) {
        if (!call.write && call.id == "public") ++public_count;
        else if (!call.write && call.id == "peer-doc") ++peer_count;
        else if (call.write && call.id == "writable" && call.content == "exact content") ++write_count;
        else ADD_FAILURE() << "Unexpected executor invocation";
    }
    EXPECT_EQ(public_count, static_cast<std::size_t>(threads * iterations));
    EXPECT_EQ(peer_count, static_cast<std::size_t>(threads * iterations));
    EXPECT_EQ(write_count, static_cast<std::size_t>(threads * iterations));
}
