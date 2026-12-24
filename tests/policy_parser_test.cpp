#include "policy_test_helpers.hpp"

#include <gtest/gtest.h>
#include <limits>
#include <type_traits>

using namespace policy_test;
namespace {
void expect_error(const std::string& input, ParseErrorCode code) {
    const auto parsed = PolicySnapshot::parse(input);
    ASSERT_TRUE(std::holds_alternative<ParseError>(parsed));
    EXPECT_EQ(std::get<ParseError>(parsed).code, code);
}
}

TEST(PolicyParser, ValidAndEmptyPolicies) {
    auto valid = snapshot({rule("r1"), rule("r2", "require_approval", "doc2")});
    EXPECT_EQ(valid.version(), "test-v1");
    EXPECT_EQ(valid.rules().size(), 2U);
    EXPECT_TRUE(snapshot({}).rules().empty());
}

TEST(PolicyParser, RejectsMalformedAndDuplicateKeysAtEveryLevel) {
    expect_error("{", ParseErrorCode::invalid_json);
    expect_error(R"({"schema_version":1,"schema_version":1})", ParseErrorCode::duplicate_key);
    expect_error(R"({"a":[{"b":{"x":1,"x":2}}]})", ParseErrorCode::duplicate_key);
    expect_error(R"({"a":1,"\u0061":2})", ParseErrorCode::duplicate_key);
    expect_error(std::string("{}\0", 3), ParseErrorCode::invalid_json);
    expect_error(std::string("{\"x\":\"") + char(0xff) + "\"}", ParseErrorCode::invalid_json);
    expect_error(R"({"schema_version":1,"policy_version":"a\u0000b","rules":[]})", ParseErrorCode::invalid_identifier);
}

TEST(PolicyParser, RejectsSchemaAndRuleErrorsAtomically) {
    expect_error(R"({"schema_version":2,"policy_version":"v","rules":[]})", ParseErrorCode::unsupported_version);
    expect_error(R"({"schema_version":1.0,"policy_version":"v","rules":[]})", ParseErrorCode::invalid_schema);
    expect_error(R"({"schema_version":1,"policy_version":"v","rules":[],"extra":0})", ParseErrorCode::invalid_schema);
    expect_error(R"({"schema_version":1,"rules":[]})", ParseErrorCode::invalid_schema);
    expect_error(R"({"schema_version":1,"policy_version":42,"rules":[]})", ParseErrorCode::invalid_schema);
    expect_error(R"({"schema_version":1,"policy_version":"v","rules":{}})", ParseErrorCode::invalid_schema);
    expect_error(policy({rule("r1", "invalid")}), ParseErrorCode::invalid_schema);
    expect_error(policy({rule("r1", "allow", "doc1", "local", "agent", "unknown")}), ParseErrorCode::unknown_tool);
    expect_error(policy({rule("r1", "allow", "doc1", "local", "agent", "document.read", "write")}), ParseErrorCode::invalid_action);
    expect_error(policy({rule("r1", "allow", "doc1", "local", "agent", "document.read", "read", "email_recipient")}), ParseErrorCode::invalid_resource);
    expect_error(policy({rule("r1"), rule("r1")}), ParseErrorCode::duplicate_rule_id);
    auto parsed = PolicySnapshot::parse(policy({rule("r1"), rule("r2", "bad")}));
    ASSERT_TRUE(std::holds_alternative<ParseError>(parsed));
    EXPECT_EQ(std::get<ParseError>(parsed).rule_index, 1U);
}

TEST(PolicyParser, EnforcesByteDepthAndStringBoundaries) {
    auto base = policy({});
    auto padded = base + std::string(max_policy_bytes - base.size(), ' ');
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(padded)));
    expect_error(padded + ' ', ParseErrorCode::too_large);
    const auto nested = [](std::size_t depth) { return std::string(depth, '[') + std::string(depth, ']'); };
    expect_error(nested(max_json_depth), ParseErrorCode::invalid_schema);
    expect_error(nested(max_json_depth + 1), ParseErrorCode::too_deep);
    expect_error("{\"" + std::string(max_json_string_bytes, 'x') + "\":0}", ParseErrorCode::invalid_schema);
    expect_error("{\"" + std::string(max_json_string_bytes + 1, 'x') + "\":0}", ParseErrorCode::string_too_long);
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(policy({rule(std::string(max_identifier_bytes, 'a'))}))));
    expect_error(policy({rule(std::string(max_identifier_bytes + 1, 'a'))}), ParseErrorCode::invalid_identifier);
}

TEST(PolicyParser, EnforcesRuleCountBoundary) {
    std::vector<std::string> rules;
    for (std::size_t i = 0; i < max_rules; ++i) rules.push_back(rule("r" + std::to_string(i)));
    ASSERT_LT(policy(rules).size(), max_policy_bytes);
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(policy(rules))));
    rules.push_back(rule("extra"));
    expect_error(policy(rules), ParseErrorCode::too_many_rules);
}

TEST(PolicyParser, OwnsDataAndKeepsMovedFromSnapshotsValid) {
    auto original = [] { auto input = policy({rule("r1")}); return std::get<PolicySnapshot>(PolicySnapshot::parse(input)); }();
    auto copy = original;
    auto moved = std::move(original);
    copy = std::move(moved);
    EXPECT_EQ(original.version(), "test-v1");
    EXPECT_EQ(moved.rules().front().rule_id, "r1");
    EXPECT_EQ(copy.rules().front().resource.id, "doc1");
    static_assert(!std::is_default_constructible_v<PolicySnapshot>);
    static_assert(std::is_const_v<std::remove_reference_t<decltype(copy.rules().front())>>);
}

TEST(PolicyParser, RegistryRejectsIncompatibleAndNoncanonicalResources) {
    ASSERT_NE(find_tool("email.send"), nullptr);
    EXPECT_EQ(find_tool("EMAIL.SEND"), nullptr);
    const auto email = [](std::string id) { return policy({rule("r", "allow", id, "local", "agent", "email.send", "send", "email_recipient")}); };
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(email("User@example.test"))));
    expect_error(email("User@EXAMPLE.test"), ParseErrorCode::invalid_resource);
    expect_error(email("missing-at"), ParseErrorCode::invalid_resource);
}

TEST(PolicyParser, RejectsOversizedContainersBeforeCompletingTheDocument) {
    std::string array = "[";
    std::string rules = "{\"schema_version\":1,\"policy_version\":\"v\",\"rules\":[";
    for (std::size_t i = 0; i < max_rules; ++i) {
        if (i) { array += ','; rules += ','; }
        array += "null";
        rules += "null";
    }
    expect_error(array + "]", ParseErrorCode::invalid_schema);
    expect_error(array + ",{}]", ParseErrorCode::array_too_long);
    // The extra element starts an unfinished object. Its start is enough to reject it.
    expect_error(rules + ",{", ParseErrorCode::too_many_rules);
    expect_error(R"({"a":0,"b":0,"c":0,"d":0,"e":0,"f":0})", ParseErrorCode::invalid_schema);
    expect_error(R"({"a":0,"b":0,"c":0,"d":0,"e":0,"f":0,"g":0})", ParseErrorCode::too_many_members);
}

TEST(PolicyParser, RejectsAdversarialIdentifiersAndEmailAddresses) {
    const auto principal = [](const std::string& value) { return policy({rule("r", "allow", "doc1", value, value)}); };
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(principal(std::string(max_identifier_bytes, 'a')))));
    for (const auto& value : std::vector<std::string>{"a b", " a", "a ", R"(a\u0000b)", R"(a\u0001b)", R"(a\tb)", R"(\u00e9)", std::string(max_identifier_bytes + 1, 'a')}) {
        SCOPED_TRACE(value);
        expect_error(principal(value), ParseErrorCode::invalid_identifier);
    }
    expect_error(principal(std::string(1, char(0xff))), ParseErrorCode::invalid_json);
    const auto email = [](const std::string& id) {
        return policy({rule("r", "allow", id, "local", "agent", "email.send", "send", "email_recipient")});
    };
    for (const auto& id : std::vector<std::string>{"a@EXAMPLE.test", "a@@example.test", "a/b@example.test", "@example.test", "a@", R"(a\u0001@example.test)", R"(\u00e9@example.test)", std::string(max_identifier_bytes, 'a') + "@x"}) {
        SCOPED_TRACE(id);
        expect_error(email(id), ParseErrorCode::invalid_resource);
    }
    const auto boundary = policy({rule("r", "allow", std::string(max_identifier_bytes, 'd'))});
    EXPECT_TRUE(std::holds_alternative<PolicySnapshot>(PolicySnapshot::parse(boundary)));
    expect_error(policy({rule("r", "allow", std::string(max_identifier_bytes + 1, 'd'))}), ParseErrorCode::invalid_resource);
    expect_error(policy({rule("r", "allow", "doc1", "local", "agent", "document.read", "write")}), ParseErrorCode::invalid_action);
    expect_error(policy({rule("r", "allow", "doc1", "local", "agent", "document.read", "read", "unknown_type")}), ParseErrorCode::invalid_resource);
}
