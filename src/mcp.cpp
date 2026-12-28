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
    if (text.empty() || text.size() > max_request_bytes || text.find('\0') != text.npos) throw Invalid{};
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
    if (id.is_string()) return !id.get_ref<const std::string&>().empty() && id.get_ref<const std::string&>().size() <= max_id_bytes;
    if (id.is_number_unsigned()) return id.get<std::uint64_t>() <= 9007199254740991ULL;
    if (id.is_number_integer()) return id.get<std::int64_t>() >= -9007199254740991LL &&
                                       id.get<std::int64_t>() <= 9007199254740991LL;
    return false;
}
bool bounded_string(const Json& value, std::size_t limit = 2048) {
    return value.is_string() && value.get_ref<const std::string&>().size() <= limit;
}
bool object_map(const Json& value) {
    if (!value.is_object() || value.size() > 32) return false;
    for (const auto& item : value) if (!item.is_object()) return false;
    return true;
}
bool capabilities_valid(const Json& caps) {
    if (!only(caps, {"roots", "sampling", "elicitation", "experimental", "extensions"})) return false;
    if (caps.contains("roots") && (!caps["roots"].is_object() || !caps["roots"].empty())) return false;
    if (caps.contains("sampling") && !only(caps["sampling"], {"context", "tools"})) return false;
    if (caps.contains("elicitation") && !only(caps["elicitation"], {"form", "url"})) return false;
    for (auto key : {"sampling", "elicitation"}) {
        if (!caps.contains(key)) continue;
        for (const auto& value : caps[key]) if (!value.is_object()) return false;
    }
    for (auto key : {"experimental", "extensions"})
        if (caps.contains(key) && !object_map(caps[key])) return false;
    return true;
}
bool info_valid(const Json& info) {
    if (!only(info, {"name", "version", "title", "description", "websiteUrl", "icons"}) ||
        !info.contains("name") || !bounded_string(info["name"], 256) ||
        !info.contains("version") || !bounded_string(info["version"], 256)) return false;
    for (auto key : {"title", "description", "websiteUrl"})
        if (info.contains(key) && !bounded_string(info[key])) return false;
    if (info.contains("icons")) {
        const auto& icons = info["icons"];
        if (!icons.is_array() || icons.size() > 8) return false;
        for (const auto& icon : icons) {
            if (!only(icon, {"src", "mimeType", "sizes", "theme"}) ||
                !icon.contains("src") || !bounded_string(icon["src"])) return false;
            if (icon.contains("mimeType") && !bounded_string(icon["mimeType"])) return false;
            if (icon.contains("theme") && icon["theme"] != "light" && icon["theme"] != "dark") return false;
            if (icon.contains("sizes")) {
                if (!icon["sizes"].is_array() || icon["sizes"].size() > 16) return false;
                for (const auto& size : icon["sizes"]) if (!bounded_string(size, 64)) return false;
            }
        }
    }
    return true;
}
bool metadata_valid(const Json& meta) {
    if (!meta.is_object() || meta.dump().size() > 8192) return false;
    constexpr auto version = "io.modelcontextprotocol/protocolVersion";
    constexpr auto caps = "io.modelcontextprotocol/clientCapabilities";
    constexpr auto info = "io.modelcontextprotocol/clientInfo";
    constexpr auto level = "io.modelcontextprotocol/logLevel";
    if (!meta.contains(version) || !bounded_string(meta[version], 64) ||
        !meta.contains(caps) || !capabilities_valid(meta[caps]) ||
        (meta.contains(info) && !info_valid(meta[info]))) return false;
    if (meta.contains(level)) {
        const auto& v = meta[level];
        if (v != "debug" && v != "info" && v != "notice" && v != "warning" && v != "error" &&
            v != "critical" && v != "alert" && v != "emergency") return false;
    }
    if (meta.contains("progressToken") && !bounded_string(meta["progressToken"], 128) &&
        !meta["progressToken"].is_number()) return false;
    for (auto it = meta.begin(); it != meta.end(); ++it) {
        const auto& key = it.key();
        if (key == version || key == caps || key == info || key == level || key == "progressToken") continue;
        // Ignore namespaced extension metadata. Never interpret it as authority.
        const auto slash = key.find('/');
        if (key.size() > 128 || slash == key.npos || slash == 0 || slash + 1 == key.size()) return false;
    }
    return true;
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
    auto response = Json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}}.dump();
    if (!response_fits(response.size())) return error(id, -32603, "Response unavailable; operation may have completed");
    return response;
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
    try {
    const auto method = request["method"].get<std::string>();
    const Json params = request.contains("params") ? request["params"] : Json::object();
    if (!params.is_object() || !params.contains("_meta") || !metadata_valid(params["_meta"]))
        return error(id, -32602, "Invalid request metadata");
    const auto& meta = params["_meta"];
    constexpr auto version_key = "io.modelcontextprotocol/protocolVersion";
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
    } catch (...) {
        return error(id, -32603, "Internal error; operation may have completed");
    }
}
void serve(std::istream& in, std::ostream& out, const orchestration::Orchestrator& client) {
    std::string line;
    bool oversized = false;
    auto emit = [&] (const std::string& response) {
        if (!out) return false;
        try {
            if (!response.empty()) { out << response << '\n' << std::flush; }
            return static_cast<bool>(out);
        } catch (const std::ios_base::failure&) { return false; }
    };
    char c;
    while (out && in.get(c)) {
        if (c == '\n') {
            if (oversized) { if (!emit(error(nullptr, -32700, "Message too large"))) return; }
            else {
                std::string response;
                try { response = handle(line, client); }
                catch (...) { response = error(nullptr, -32603, "Internal error"); }
                if (!emit(response)) return;
            }
            line.clear(); oversized = false;
        } else if (!oversized) {
            if (line.size() == max_request_bytes) { oversized = true; line.clear(); }
            else line += c;
        }
    }
    if (out && (oversized || !line.empty())) (void)emit(error(nullptr, -32700, "Incomplete message"));
}
}
