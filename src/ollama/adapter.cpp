#include "agentguard/ollama.hpp"
#include "internal.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <unordered_set>
#include <vector>

namespace agentguard::ollama {
namespace {
using Json = nlohmann::json;
struct Invalid {};
Json parse_strict(std::string_view input) {
    if (input.empty() || input.size() > 262144 || input.find('\0') != input.npos) throw Invalid{};
    std::vector<std::unordered_set<std::string>> keys;
    auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
        using E = Json::parse_event_t;
        if (event == E::array_start) throw Invalid{};
        if (event == E::object_start) {
            if (depth >= 4) throw Invalid{};
            keys.emplace_back();
        }
        if (event == E::key) {
            const auto& key = value.get_ref<const std::string&>();
            if (keys.empty() || key.size() > 64 || !keys.back().insert(key).second ||
                keys.back().size() > 32) throw Invalid{};
        }
        if (event == E::object_end) keys.pop_back();
        return true;
    };
    return Json::parse(input.begin(), input.end(), callback);
}
Json schema() {
    return Json{
        {"type", "object"}, {"additionalProperties", false},
        {"required", {"tool", "arguments"}},
        {"properties", {
            {"tool", {{"type", "string"}, {"enum", {"document.read", "document.write"}}}},
            {"arguments", {{"type", "object"}, {"additionalProperties", false},
                {"required", {"document_id"}}, {"properties", {
                    {"document_id", {{"type", "string"}}}, {"content", {{"type", "string"}}}
                }}}}
        }}
    };
}
}

std::optional<std::string> detail::proposal(std::string_view response) {
    try {
        const auto root = parse_strict(response);
        if (!root.is_object() || !root.contains("model") || root.at("model") != "qwen3:4b-instruct" ||
            !root.contains("done") || root.at("done") != true || !root.contains("message") ||
            (root.contains("done_reason") && root.at("done_reason") != "stop")) return {};
        for (auto it = root.begin(); it != root.end(); ++it) {
            const auto& k = it.key();
            if (k != "model" && k != "created_at" && k != "message" && k != "done" &&
                k != "done_reason" && k != "total_duration" && k != "load_duration" &&
                k != "prompt_eval_count" && k != "prompt_eval_cached_count" && k != "prompt_eval_duration" &&
                k != "eval_count" && k != "eval_duration") return {};
        }
        const auto& message = root.at("message");
        if (!message.is_object() || message.size() != 2 || !message.contains("role") ||
            message.at("role") != "assistant" || !message.contains("content") ||
            !message.at("content").is_string()) return {};
        auto content = message.at("content").get<std::string>();
        if (content.empty() || content.size() > orchestration::max_proposal_bytes) return {};
        // Validate JSON structure here; M4A independently validates the proposal contract.
        const auto value = parse_strict(content);
        if (!value.is_object()) return {};
        return content;
    } catch (const Invalid&) { return {}; }
      catch (const Json::exception&) { return {}; }
}

class Adapter final {
public:
static Result run(orchestration::Orchestrator& orchestrator, orchestration::Turn& turn,
                  std::string_view task, std::uint16_t port, int timeout_ms,
                  std::string* evidence = nullptr) {
    // Claim before validating input or opening the model connection. The same
    // atomic claim is used by direct M4A execution.
    if (auto error = orchestrator.claim(turn))
        return {Status::turn_rejected, orchestration::Result{*error, {}}};
    if (task.empty() || task.size() > 4096 || task.find('\0') != task.npos ||
        !orchestrator.protected_text_safe(turn, task))
        return {Status::invalid_task, {}};
    try {
        Json request{
            {"model", "qwen3:4b-instruct"}, {"stream", false}, {"think", false},
            {"format", schema()}, {"keep_alive", "5m"},
            {"options", {{"temperature", 0}, {"num_ctx", 4096}, {"num_predict", 256}}},
            {"messages", Json::array({
                {{"role", "system"}, {"content",
                    "Propose exactly one document operation as JSON. Use tool document.read with "
                    "arguments.document_id, or document.write with arguments.document_id and "
                    "arguments.content. Never include identity, permissions, or other fields."}},
                {{"role", "user"}, {"content", task}}
            })}
        };
        const auto body = request.dump(); // Validates UTF-8 before opening a connection.
        const auto response = detail::exchange(port, body, timeout_ms);
        if (!response) return {Status::unavailable, {}};
        const auto proposal = detail::proposal(*response);
        if (!proposal) return {Status::invalid_response, {}};
        if (evidence) *evidence = *proposal;
        return {Status::executed, orchestrator.execute_claimed(turn, *proposal)};
    } catch (const Json::exception&) { return {Status::invalid_task, {}}; }
}
};

Result detail::propose_at(orchestration::Orchestrator& orchestrator, orchestration::Turn& turn,
                          std::string_view task, std::uint16_t port, int timeout_ms) {
    return Adapter::run(orchestrator, turn, task, port, timeout_ms);
}
Result detail::propose_with_evidence(orchestration::Orchestrator& orchestrator, orchestration::Turn& turn,
                                    std::string_view task, std::string& generated_proposal) {
    generated_proposal.clear();
    return Adapter::run(orchestrator, turn, task, 11434, 300000, &generated_proposal);
}
Result propose(orchestration::Orchestrator& orchestrator, orchestration::Turn& turn,
               std::string_view task) {
    return Adapter::run(orchestrator, turn, task, 11434, 300000);
}
} // namespace agentguard::ollama
