#include "agentguard/mcp.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <istream>
#include <ostream>
#include <set>

namespace agentguard::mcp {
namespace {
using Json = nlohmann::json;
struct Invalid {};
bool only(const Json& value, std::initializer_list<std::string_view> keys) {
    if (!value.is_object()) return false;
    for (auto it = value.begin(); it != value.end(); ++it)
        if (std::find(keys.begin(), keys.end(), it.key()) == keys.end()) return false;
    return true;
}
Json parse(std::string_view text) {
    if (text.empty() || text.size() > max_message_bytes || text.find('\0') != text.npos) throw Invalid{};
    std::vector<std::set<std::string>> keys;
    auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
        using E = Json::parse_event_t;
        if (depth > 16) throw Invalid{};
        if (event == E::object_start) keys.emplace_back();
        if (event == E::key && !keys.back().insert(value.get<std::string>()).second) throw Invalid{};
        if (event == E::object_end) keys.pop_back();
        return true;
    };
    return Json::parse(text.begin(), text.end(), callback);
}
std::string error(const Json& id, int code, const char* message, Json data = nullptr) {
    Json e{{"code", code}, {"message", message}};
    if (!data.is_null()) e["data"] = std::move(data);
    Json response{{"jsonrpc", "2.0"}, {"error", e}};
    if (!id.is_null()) response["id"] = id;
    return response.dump();
}
bool valid_id(const Json& id) {
    if (id.is_string()) return !id.get_ref<const std::string&>().empty() && id.get_ref<const std::string&>().size() <= 128;
    if (id.is_number_unsigned()) return id.get<std::uint64_t>() <= 9007199254740991ULL;
    if (id.is_number_integer()) return id.get<std::int64_t>() >= -9007199254740991LL &&
                                       id.get<std::int64_t>() <= 9007199254740991LL;
    return false;
}
Json tool_schema(bool write) {
    Json properties{{"document_id", {{"type", "string"}, {"minLength", 1}, {"maxLength", 128}}}};
    Json required = Json::array({"document_id"});
    if (write) {
        properties["content"] = {{"type", "string"}, {"maxLength", 65536}};
        required.push_back("content");
    }
    return {{"type", "object"}, {"properties", properties}, {"required", required}, {"additionalProperties", false}};
}
Json result_base() {
    return {{"resultType", "complete"}, {"_meta", {{"io.modelcontextprotocol/serverInfo",
        {{"name", "AgentGuard"}, {"version", "0.1.0"}}}}}};
}
std::string success(const Json& id, Json result) {
    return Json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}}.dump();
}
}
std::string handle(std::string_view message, const orchestration::Orchestrator& client) {
    Json request;
    try { request = parse(message); }
    catch (const Invalid&) { return error(nullptr, -32700, "Parse error"); }
    catch (const Json::exception&) { return error(nullptr, -32700, "Parse error"); }
    const Json response_id = request.is_object() && request.contains("id") && valid_id(request["id"])
        ? request["id"] : Json(nullptr);
    if (!only(request, {"jsonrpc", "id", "method", "params"}) || !request.contains("jsonrpc") || !request["jsonrpc"].is_string() || request["jsonrpc"] != "2.0" ||
        !request.contains("method") || !request["method"].is_string()) return error(response_id, -32600, "Invalid Request");
    if (!request.contains("id")) return {}; // Notifications never invoke tools.
    if (!valid_id(request["id"])) return error(nullptr, -32600, "Invalid Request");
    const auto id = request["id"];
    const auto method = request["method"].get<std::string>();
    const Json params = request.contains("params") ? request["params"] : Json::object();
    if (!params.is_object() || !params.contains("_meta") || !params["_meta"].is_object())
        return error(id, -32602, "Invalid request metadata");
    const auto& meta = params["_meta"];
    constexpr auto version_key = "io.modelcontextprotocol/protocolVersion";
    constexpr auto capabilities_key = "io.modelcontextprotocol/clientCapabilities";
    constexpr auto info_key = "io.modelcontextprotocol/clientInfo";
    if (!only(meta, {version_key, capabilities_key, info_key}) || !meta.contains(version_key) ||
        !meta[version_key].is_string() || !meta.contains(capabilities_key) || !only(meta[capabilities_key], {"roots", "sampling", "elicitation", "experimental", "extensions"}) ||
        (meta.contains(info_key) && (!only(meta[info_key], {"name", "version"}) ||
         !meta[info_key].contains("name") || !meta[info_key]["name"].is_string() ||
         !meta[info_key].contains("version") || !meta[info_key]["version"].is_string())))
        return error(id, -32602, "Invalid request metadata");
    const auto version = meta[version_key].get<std::string>();
    if (version != protocol_version) {
        if (version.size() != 10 || version[4] != '-' || version[7] != '-' ||
            !std::all_of(version.begin(), version.end(), [](char c) { return (c >= '0' && c <= '9') || c == '-'; }))
            return error(id, -32602, "Invalid request metadata");
        return error(id, -32022, "Unsupported protocol version",
                     {{"supported", Json::array({protocol_version})}, {"requested", version}});
    }
    auto result = result_base();
    if (method == "server/discover") {
        if (!only(params, {"_meta"})) return error(id, -32602, "Invalid params");
        result["supportedVersions"] = Json::array({protocol_version});
        result["capabilities"] = {{"tools", Json::object()}};
        result["ttlMs"] = 0; result["cacheScope"] = "private";
        return success(id, result);
    }
    if (method == "tools/list") {
        if (!only(params, {"_meta"})) return error(id, -32602, "Invalid params");
        result["tools"] = Json::array();
        for (bool write : {false, true}) result["tools"].push_back({
            {"name", write ? "document.write" : "document.read"},
            {"description", write ? "Write a registered document." : "Read a registered document."},
            {"inputSchema", tool_schema(write)}});
        result["ttlMs"] = 0; result["cacheScope"] = "private";
        return success(id, result);
    }
    if (method != "tools/call") return error(id, -32601, "Method not found");
    if (!only(params, {"_meta", "name", "arguments"}) || !params.contains("name") ||
        !params["name"].is_string() || !params.contains("arguments") || !params["arguments"].is_object())
        return error(id, -32602, "Invalid params");
    const auto name = params["name"].get<std::string>();
    if (name != "document.read" && name != "document.write") return error(id, -32602, "Unknown tool");
    const bool write = name == "document.write";
    const auto& args = params["arguments"];
    if (!(write ? only(args, {"document_id", "content"}) : only(args, {"document_id"})) ||
        !args.contains("document_id") || !args["document_id"].is_string() ||
        (write && (!args.contains("content") || !args["content"].is_string())))
        return error(id, -32602, "Invalid tool arguments");
    // Orchestrator validates canonical identifiers and creates a fresh gateway ID.
    auto turn = client.begin_turn();
    const auto proposal = Json{{"tool", name}, {"arguments", args}}.dump();
    if (!client.model_text_safe(turn, proposal)) return error(id, -32602, "Invalid tool arguments");
    const auto outcome = client.execute(turn, proposal);
    using O = orchestration::Outcome;
    result["isError"] = outcome.outcome != O::execution_succeeded;
    const std::string content = outcome.outcome == O::execution_succeeded && !write
        ? outcome.content : std::string(orchestration::to_string(outcome.outcome));
    result["content"] = Json::array({{{"type", "text"}, {"text", content}}});
    return success(id, result);
}
void serve(std::istream& in, std::ostream& out, const orchestration::Orchestrator& client) {
    std::string line;
    bool oversized = false;
    auto emit = [&] (const std::string& response) {
        if (!response.empty()) { out << response << '\n' << std::flush; }
    };
    char c;
    while (in.get(c)) {
        if (c == '\n') {
            if (oversized) emit(error(nullptr, -32700, "Message too large"));
            else { try { emit(handle(line, client)); } catch (...) { emit(error(nullptr, -32603, "Internal error")); } }
            line.clear(); oversized = false;
        } else if (!oversized) {
            if (line.size() == max_message_bytes) { oversized = true; line.clear(); }
            else line += c;
        }
    }
    if (oversized || !line.empty()) emit(error(nullptr, -32700, "Incomplete message"));
}
}
