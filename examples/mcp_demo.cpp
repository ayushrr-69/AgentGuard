#include "agentguard/mcp.hpp"
#include "orchestration_synthetic.hpp"
#include <iostream>
#include <nlohmann/json.hpp>

int main() {
    try {
        orchestration_fixture::Server fixture;
        agentguard::orchestration::Orchestrator client(fixture.socket, ::geteuid(), fixture.host.credential);
        using Json = nlohmann::json;
        const Json meta{{"io.modelcontextprotocol/protocolVersion", "2026-07-28"},
                        {"io.modelcontextprotocol/clientCapabilities", Json::object()}};
        for (auto name : {"document.read", "document.write", "document.read"}) {
            static int id = 0;
            Json args{{"document_id", id == 2 ? "blocked" : "doc1"}};
            if (std::string_view(name) == "document.write") args["content"] = "synthetic update";
            Json request{{"jsonrpc", "2.0"}, {"id", ++id}, {"method", "tools/call"},
                         {"params", {{"_meta", meta}, {"name", name}, {"arguments", args}}}};
            const auto response = Json::parse(agentguard::mcp::handle(request.dump(), client));
            const auto text = response.at("result").at("content").at(0).at("text").get<std::string>();
            std::cout << name << " -> " << text << '\n';
            if ((id == 1 && text != "original doc1") || (id == 2 && text != "execution_succeeded") ||
                (id == 3 && text != "policy_denied")) return 1;
        }
        return synthetic::content(fixture.directory.path, "doc1") == "synthetic update" ? 0 : 1;
    } catch (...) { std::cerr << "Synthetic MCP demonstration failed\n"; return 1; }
}
