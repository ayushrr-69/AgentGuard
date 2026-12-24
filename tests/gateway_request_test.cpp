#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>

using namespace gateway_test;

TEST(GatewayRequest, RejectsMalformedAndInjectedFieldsWithoutDispatch) {
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), gateway_policy(), executor);
    const std::vector<std::string> invalid{
        "{", R"({"tool":"document.read","tool":"document.write","arguments":{}})",
        R"({"tool":"document.read","arguments":{"document_id":"public","document_id":"other"}})",
        R"({"tool":"document.read"})", R"({"tool":42,"arguments":{}})",
        R"({"tool":"document.read","arguments":{"document_id":42}})",
        R"({"tool":"document.write","arguments":{"document_id":"writable"}})",
        R"({"tool":"document.read","arguments":{"document_id":"public","action":"write"}})",
        R"({"tool":"document.read","arguments":{"document_id":"public"},"principal":"admin"})",
        R"({"tool":"document.read","arguments":{"document_id":"public","approved":true}})",
        R"({"tool":"document.read","arguments":{"document_id":"public","resources":["other"]}})",
        R"({"tool":"document.read","arguments":{"document_id":"public","policy_version":"v"}})",
        R"({"tool":"document.read","arguments":{"document_id":"public\u0000other"}})",
        R"({"tool":"document.write","arguments":{"document_id":"writable","content":"a\u0000b"}})",
        R"({"tool":"document.read","arguments":[]})",
        std::string("{\"tool\":\"") + char(0xff) + "\",\"arguments\":{}}",
    };
    for (std::size_t i = 0; i < invalid.size(); ++i) {
        SCOPED_TRACE(i);
        const auto result = gateway.handle(token('a'), invalid[i]);
        EXPECT_EQ(result.outcome, Outcome::request_invalid);
        EXPECT_FALSE(result.authorization);
    }
    EXPECT_TRUE(executor->calls().empty());
}

TEST(GatewayRequest, EnforcesDocumentAndContentBoundaries) {
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), gateway_policy(), executor);
    for (const auto* id : {"../public", "a/b", "a\\\\b", "a:b", "a.b", "CON", "com1", "Lpt9", "a b", ""}) {
        SCOPED_TRACE(id);
        EXPECT_EQ(gateway.handle(token('a'), read(id)).outcome, Outcome::request_invalid);
    }
    EXPECT_EQ(gateway.handle(token('a'), read(std::string(agentguard::policy::max_identifier_bytes + 1, 'x'))).outcome, Outcome::request_invalid);
    EXPECT_EQ(gateway.handle(token('a'), read(std::string(agentguard::policy::max_identifier_bytes, 'x'))).outcome, Outcome::policy_denied);
    EXPECT_EQ(gateway.handle(token('a'), write("writable", std::string(max_content_bytes, 'x'))).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(gateway.handle(token('a'), write("writable", std::string(max_content_bytes + 1, 'x'))).outcome, Outcome::request_invalid);
    EXPECT_EQ(gateway.handle(token('a'), std::string(max_request_bytes + 1, ' ')).outcome, Outcome::request_invalid);
    auto padded = read("public");
    padded.resize(max_request_bytes, ' ');
    EXPECT_EQ(gateway.handle(token('a'), padded).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(executor->calls().size(), 2U);
}

TEST(GatewayRequest, RejectsUnsupportedRegisteredTools) {
    const auto executor = std::make_shared<RecordingExecutor>();
    const Gateway gateway(authenticator(), gateway_policy(), executor);
    EXPECT_EQ(gateway.handle(token('a'), R"({"tool":"email.send","arguments":{}})").outcome, Outcome::tool_unsupported);
    EXPECT_EQ(gateway.handle(token('a'), R"({"tool":"unknown","arguments":{}})").outcome, Outcome::tool_unsupported);
    EXPECT_TRUE(executor->calls().empty());
}
