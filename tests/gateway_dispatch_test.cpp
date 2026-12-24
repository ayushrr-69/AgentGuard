#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>
#include <iostream>
#include <type_traits>

using namespace gateway_test;

static_assert(!std::is_copy_constructible_v<Gateway>);
static_assert(!std::is_copy_assignable_v<Gateway>);
static_assert(!std::is_move_constructible_v<Gateway>);
static_assert(!std::is_move_assignable_v<Gateway>);

TEST(GatewayDispatch, OnlyAuthorizedExactOperationsReachExecutor) {
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), gateway_policy(), executor);
    EXPECT_EQ(gateway.handle("", read("public")).outcome, Outcome::authentication_rejected);
    EXPECT_EQ(gateway.handle(token('c'), read("public")).outcome, Outcome::authentication_rejected);
    EXPECT_EQ(gateway.handle(token('b'), read("public")).outcome, Outcome::policy_denied);
    EXPECT_EQ(gateway.handle(token('a'), read("peer-doc")).outcome, Outcome::policy_denied);
    const auto denied = gateway.handle(token('a'), read("restricted"));
    EXPECT_EQ(denied.outcome, Outcome::policy_denied);
    ASSERT_TRUE(denied.authorization);
    const auto approval = gateway.handle(token('a'), read("reviewed"));
    EXPECT_EQ(approval.outcome, Outcome::approval_required);
    ASSERT_TRUE(approval.authorization);
    EXPECT_EQ(approval.authorization->reason, Reason::approval_required);
    EXPECT_EQ(gateway.handle(token('a'), read("writable")).outcome, Outcome::policy_denied);
    EXPECT_EQ(gateway.handle(token('a'), write("public")).outcome, Outcome::policy_denied);
    EXPECT_TRUE(executor->calls().empty());

    const auto allowed = gateway.handle(token('a'), read("public"));
    EXPECT_EQ(allowed.outcome, Outcome::execution_succeeded);
    EXPECT_EQ(allowed.content, "synthetic read result");
    ASSERT_TRUE(allowed.authorization);
    EXPECT_EQ(allowed.authorization->decision, Decision::allow);
    EXPECT_EQ(gateway.handle(token('a'), write("writable", "exact content")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(gateway.handle(token('b'), read("peer-doc")).outcome, Outcome::execution_succeeded);
    const auto calls = executor->calls();
    ASSERT_EQ(calls.size(), 3U);
    std::cout << "Read policy: " << to_string(allowed.authorization->decision)
              << ", restricted policy: " << to_string(denied.authorization->decision)
              << ", reviewed policy: " << to_string(approval.authorization->decision)
              << ", recording executor calls: " << calls.size() << '\n';
    EXPECT_FALSE(calls[0].write);
    EXPECT_EQ(calls[0].id, "public");
    EXPECT_TRUE(calls[1].write);
    EXPECT_EQ(calls[1].id, "writable");
    EXPECT_EQ(calls[1].content, "exact content");
    EXPECT_EQ(calls[2].id, "peer-doc");
}

TEST(GatewayDispatch, FailuresAreNotSuccessAndNeverRetried) {
    using Mode = RecordingExecutor::Mode;
    for (const auto& [mode, expected] : std::vector<std::pair<Mode, Outcome>>{
        {Mode::failed, Outcome::execution_failed_no_effect}, {Mode::uncertain, Outcome::execution_uncertain},
        {Mode::throws, Outcome::execution_uncertain}}) {
        auto executor = std::make_shared<RecordingExecutor>(mode);
        const Gateway gateway(authenticator(), gateway_policy(), executor);
        const auto result = gateway.handle(token('a'), write("writable"));
        EXPECT_EQ(result.outcome, expected);
        EXPECT_TRUE(result.content.empty());
        EXPECT_EQ(executor->calls().size(), 1U);
    }
}

TEST(GatewayDispatch, InvalidInitializationAndPreDispatchExceptionFailClosed) {
    const auto executor = std::make_shared<RecordingExecutor>();
    EXPECT_THROW((Gateway(nullptr, gateway_policy(), executor)), std::invalid_argument);
    EXPECT_THROW((Gateway(authenticator(), gateway_policy(), nullptr)), std::invalid_argument);
    class ThrowingAuthenticator final : public Authenticator {
        std::optional<agentguard::policy::Principal> authenticate(std::string_view) const override {
            throw std::runtime_error("sensitive authentication detail");
        }
    };
    const Gateway gateway(std::make_shared<ThrowingAuthenticator>(), gateway_policy(), executor);
    const auto result = gateway.handle(token('a'), read("public"));
    EXPECT_EQ(result.outcome, Outcome::internal_failure);
    EXPECT_TRUE(result.content.empty());
    EXPECT_TRUE(executor->calls().empty());
}
