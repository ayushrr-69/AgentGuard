#include "agentguard/mcp.hpp"
#include "../examples/orchestration_synthetic.hpp"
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
TEST(MCPProtocol, ResponseBounds) {
    EXPECT_TRUE(mcp::response_fits(mcp::max_response_bytes));
    EXPECT_FALSE(mcp::response_fits(mcp::max_response_bytes + 1));
    EXPECT_GE(mcp::max_response_bytes, 6 * gateway::max_content_bytes + 6 * mcp::max_id_bytes);
}
class FailingBuffer final : public std::stringbuf {
public:
    explicit FailingBuffer(bool flush_failure) : flush_failure_(flush_failure) {}
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        return flush_failure_ ? std::stringbuf::xsputn(s, n) : 0;
    }
    int sync() override { return -1; }
private:
    bool flush_failure_;
};
TEST(MCPProtocol, OutputFailureStopsQueuedDispatch) {
    for (bool flush_failure : {false, true}) {
        orchestration_fixture::Server fixture;
        orchestration::Orchestrator client(fixture.socket, ::geteuid(), fixture.host.credential);
        const Json meta{{"io.modelcontextprotocol/protocolVersion", "2026-07-28"},
                        {"io.modelcontextprotocol/clientCapabilities", Json::object()}};
        const Json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/call"},
            {"params", {{"_meta", meta}, {"name", "document.write"},
                        {"arguments", {{"document_id", "doc1"}, {"content", "updated"}}}}}};
        std::istringstream input(req.dump() + "\n" + req.dump() + "\n");
        FailingBuffer buffer(flush_failure);
        std::ostream output(&buffer);
        mcp::serve(input, output, client);
        EXPECT_FALSE(output);
        EXPECT_EQ(fixture.host.executor->calls.load(), 1U);
        EXPECT_EQ(synthetic::content(fixture.directory.path, "doc1"), "updated");
        EXPECT_LT(input.tellg(), static_cast<std::streamoff>(input.str().size()));
    }
}
TEST(MCPProtocol, FailedOutputPreventsDispatch) {
    orchestration_fixture::Server fixture;
    orchestration::Orchestrator client(fixture.socket, ::geteuid(), fixture.host.credential);
    std::istringstream input(discover);
    std::ostringstream output;
    output.setstate(std::ios::badbit);
    mcp::serve(input, output, client);
    EXPECT_EQ(input.tellg(), 0);
    EXPECT_EQ(fixture.host.executor->calls.load(), 0U);
}
TEST(MCPProtocol, IncompleteFrameIsRejected) {
    orchestration::Orchestrator client("/nonexistent/socket", 123, std::string(64, 'a'));
    std::istringstream input("{");
    std::ostringstream output;
    mcp::serve(input, output, client);
    EXPECT_EQ(Json::parse(output.str()).at("error").at("code"), -32700);
}
}
