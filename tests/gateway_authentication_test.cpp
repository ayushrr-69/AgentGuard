#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>
#include <cstdio>
#include <type_traits>

using namespace gateway_test;

TEST(GatewayAuthentication, MapsOnlyRegisteredCredentials) {
    static_assert(!std::is_copy_constructible_v<BearerAuthenticator>);
    static_assert(!std::is_copy_assignable_v<BearerAuthenticator>);
    const auto auth = authenticator();
    EXPECT_EQ(auth->authenticate(token('a')), (agentguard::policy::Principal{"local", "agent"}));
    EXPECT_EQ(auth->authenticate(token('b')), (agentguard::policy::Principal{"local", "peer"}));
    EXPECT_FALSE(auth->authenticate(""));
    EXPECT_FALSE(auth->authenticate(token('c')));
    EXPECT_FALSE(auth->authenticate(std::string(63, 'a')));
    EXPECT_FALSE(auth->authenticate(std::string(65, 'a')));
    EXPECT_FALSE(auth->authenticate(token('A')));
    EXPECT_FALSE(auth->authenticate(std::string(63, 'a') + "!"));
}

TEST(GatewayAuthentication, RejectsAmbiguousAndInvalidRegistrations) {
    const auto error = [](std::vector<CredentialRegistration> regs, AuthError expected) {
        auto result = BearerAuthenticator::create(regs);
        ASSERT_TRUE(std::holds_alternative<AuthError>(result));
        EXPECT_EQ(std::get<AuthError>(result), expected);
    };
    error({}, AuthError::empty_registry);
    error({{token('a'), {"local", "agent"}}, {token('a'), {"local", "peer"}}}, AuthError::duplicate_credential);
    error({{token('a'), {"local", "agent"}}, {token('b'), {"local", "agent"}}}, AuthError::duplicate_principal);
    error({{"bad", {"local", "agent"}}}, AuthError::invalid_credential);
    error({{token('a'), {"local", "bad principal"}}}, AuthError::invalid_principal);
    error({{token('a'), {"", "agent"}}}, AuthError::invalid_principal);
    std::vector<CredentialRegistration> regs;
    for (std::size_t i = 0; i < max_credentials; ++i) {
        char suffix[3]{};
        std::snprintf(suffix, sizeof(suffix), "%02x", static_cast<unsigned>(i));
        regs.push_back({std::string(62, 'a') + suffix, {"local", "agent" + std::to_string(i)}});
    }
    EXPECT_TRUE(std::holds_alternative<std::shared_ptr<const BearerAuthenticator>>(BearerAuthenticator::create(regs)));
    regs.push_back({token('c'), {"local", "extra"}});
    error(regs, AuthError::too_many);
}

TEST(GatewayAuthentication, GeneratesWellFormedRuntimeCredentials) {
    auto first = generate_credential();
    auto second = generate_credential();
    EXPECT_EQ(first.size(), credential_bytes);
    EXPECT_TRUE(first != second);
    const auto result = BearerAuthenticator::create(std::vector<CredentialRegistration>{{first, {"local", "agent"}}});
    ASSERT_TRUE(std::holds_alternative<std::shared_ptr<const BearerAuthenticator>>(result));
    EXPECT_TRUE(std::get<std::shared_ptr<const BearerAuthenticator>>(result)->authenticate(first).has_value());
}
