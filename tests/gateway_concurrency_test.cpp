#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>
#include <atomic>
#include <map>
#include <thread>

using namespace gateway_test;

TEST(GatewayConcurrency, SharedGatewayKeepsIdentityAndOperationsIsolated) {
    constexpr int threads = 8;
    constexpr int iterations = 100;
    const auto document_id = [](int thread) { return "writable-" + std::to_string(thread); };
    const auto payload = [](int thread, int iteration) {
        return "payload-" + std::to_string(thread) + "-" + std::to_string(iteration);
    };
    std::vector<std::string> rules{
        rule("read", "allow", "public"), rule("review", "require_approval", "reviewed"),
        rule("deny", "deny", "restricted"), rule("peer", "allow", "peer-doc", "local", "peer")};
    using WriteKey = std::pair<std::string, std::string>;
    std::map<WriteKey, unsigned> expected_writes;
    for (int i = 0; i < threads; ++i) {
        rules.push_back(rule("write-" + std::to_string(i), "allow", document_id(i),
                             "local", "agent", "document.write", "write"));
        for (int n = 0; n < iterations; ++n) expected_writes.emplace(WriteKey{document_id(i), payload(i, n)}, 1U);
    }
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), snapshot(rules), executor);
    const auto public_read = read("public"), peer_read = read("peer-doc");
    const auto denied = read("restricted"), approval = read("reviewed"), invalid = std::string("{");
    const auto agent = token('a'), peer = token('b'), unknown = token('c');
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < threads; ++i) workers.emplace_back([&, i] {
        for (int n = 0; n < iterations; ++n) {
            const auto check = [&](const std::string& credential, const std::string& json, Outcome expected) {
                if (gateway.handle(credential, json).outcome != expected) ++failures;
            };
            check(agent, public_read, Outcome::execution_succeeded);
            check(peer, peer_read, Outcome::execution_succeeded);
            check(agent, write(document_id(i), payload(i, n)), Outcome::execution_succeeded);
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
    std::size_t public_count = 0, peer_count = 0;
    for (const auto& call : calls) {
        if (!call.write && call.id == "public") ++public_count;
        else if (!call.write && call.id == "peer-doc") ++peer_count;
        else if (call.write) {
            const auto it = expected_writes.find({call.id, call.content});
            if (it == expected_writes.end()) ADD_FAILURE() << "Unexpected document or payload";
            else if (it->second == 0) ADD_FAILURE() << "Duplicate document and payload";
            else --it->second;
        } else ADD_FAILURE() << "Unexpected executor invocation";
    }
    for (const auto& [key, remaining] : expected_writes)
        EXPECT_EQ(remaining, 0U) << "Missing write for " << key.first << " / " << key.second;
    EXPECT_EQ(public_count, static_cast<std::size_t>(threads * iterations));
    EXPECT_EQ(peer_count, static_cast<std::size_t>(threads * iterations));
}
