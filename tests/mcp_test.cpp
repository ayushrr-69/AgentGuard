#include "agentguard/mcp.hpp"
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sstream>

using namespace agentguard;
using Json = nlohmann::json;
namespace {
const char* discover = R"({"jsonrpc":"2.0","id":7,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}})";
TEST(MCPProtocol, DiscoveryWithoutGateway) {
    orchestration::Orchestrator client("/nonexistent/socket", 123, std::string(64, 'a'));
    auto result = Json::parse(mcp::handle(discover, client));
    EXPECT_EQ(result.at("id"), 7);
    EXPECT_EQ(result.at("result").at("resultType"), "complete");
}
TEST(MCPProtocol, DuplicateKeysAndNotificationsNeverDispatch) {
    orchestration::Orchestrator client("/nonexistent/socket", 123, std::string(64, 'a'));
    auto result = Json::parse(mcp::handle(R"({"jsonrpc":"2.0","id":1,"id":2})", client));
    EXPECT_EQ(result.at("error").at("code"), -32700);
    EXPECT_TRUE(mcp::handle(R"({"jsonrpc":"2.0","method":"tools/call"})", client).empty());
}
TEST(MCPProtocol, IncompleteFrameIsRejected) {
    orchestration::Orchestrator client("/nonexistent/socket", 123, std::string(64, 'a'));
    std::istringstream input("{");
    std::ostringstream output;
    mcp::serve(input, output, client);
    EXPECT_EQ(Json::parse(output.str()).at("error").at("code"), -32700);
}
}
