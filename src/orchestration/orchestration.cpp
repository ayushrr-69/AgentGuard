#include "agentguard/orchestration.hpp"

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <stdexcept>
#include <unordered_set>

namespace agentguard::orchestration {
namespace {
using Json = nlohmann::json;
struct Invalid {};
bool alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
bool document_id(std::string_view id) {
    if (id.empty() || id.size() > policy::max_identifier_bytes || !alnum(id.front())) return false;
    std::string upper;
    for (char c : id) {
        if (!alnum(c) && c != '_' && c != '-') return false;
        upper += c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
    }
    return upper != "CON" && upper != "PRN" && upper != "AUX" && upper != "NUL" &&
        !(upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
          upper[3] >= '1' && upper[3] <= '9');
}
bool fields(const Json& value, std::initializer_list<const char*> keys) {
    if (!value.is_object() || value.size() != keys.size()) return false;
    return std::all_of(keys.begin(), keys.end(), [&](auto key) { return value.contains(key); });
}
struct Proposal {
    Outcome error;
    Json value;
    bool read = false;
};
Proposal parse(std::string_view input) {
    if (input.empty() || input.size() > max_proposal_bytes || input.find('\0') != input.npos)
        return {Outcome::invalid_proposal, {}};
    try {
        std::vector<std::unordered_set<std::string>> keys;
        auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
            using E = Json::parse_event_t;
            if (event == E::array_start) throw Invalid{};
            if (event == E::object_start) {
                if (depth >= 2) throw Invalid{};
                keys.emplace_back();
            }
            if (event == E::key) {
                const auto& key = value.get_ref<const std::string&>();
                if (key.size() > 32 || !keys.back().insert(key).second || keys.back().size() > 2) throw Invalid{};
            }
            if (event == E::value && (!value.is_string() ||
                value.get_ref<const std::string&>().size() > gateway::max_content_bytes ||
                value.get_ref<const std::string&>().find('\0') != std::string::npos)) throw Invalid{};
            if (event == E::object_end) keys.pop_back();
            return true;
        };
        auto root = Json::parse(input.begin(), input.end(), callback);
        if (!fields(root, {"tool", "arguments"}) || !root.at("tool").is_string())
            return {Outcome::invalid_proposal, {}};
        const auto& tool = root.at("tool").get_ref<const std::string&>();
        if (tool != "document.read" && tool != "document.write") return {Outcome::unsupported_tool, {}};
        const bool read = tool == "document.read";
        const auto& args = root.at("arguments");
        if (!(read ? fields(args, {"document_id"}) : fields(args, {"document_id", "content"})) ||
            !args.at("document_id").is_string() ||
            !document_id(args.at("document_id").get_ref<const std::string&>()) ||
            (!read && !args.at("content").is_string())) return {Outcome::invalid_proposal, {}};
        return {Outcome::invalid_proposal, std::move(root), read};
    } catch (const Invalid&) { return {Outcome::invalid_proposal, {}}; }
      catch (const Json::exception&) { return {Outcome::invalid_proposal, {}}; }
}
std::string new_id() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("request ID generation failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string id = "turn-";
    for (auto b : bytes) { id += hex[b >> 4]; id += hex[b & 15]; }
    return id;
}
Outcome map(gateway::Outcome value) {
    using G = gateway::Outcome;
    switch (value) {
    case G::authentication_rejected: return Outcome::authentication_rejected;
    case G::request_invalid: return Outcome::request_invalid;
    case G::tool_unsupported: return Outcome::tool_unsupported;
    case G::policy_denied: return Outcome::policy_denied;
    case G::approval_required: return Outcome::approval_required;
    case G::execution_succeeded: return Outcome::execution_succeeded;
    case G::execution_failed_no_effect: return Outcome::execution_failed_no_effect;
    case G::execution_uncertain: return Outcome::execution_uncertain;
    case G::internal_failure: return Outcome::internal_failure;
    case G::budget_rejected: return Outcome::budget_rejected;
    case G::replay_rejected: return Outcome::replay_rejected;
    }
    return Outcome::outcome_unknown;
}
}

std::string_view to_string(Outcome o) noexcept {
    switch (o) {
    case Outcome::invalid_proposal: return "invalid_proposal";
    case Outcome::unsupported_tool: return "unsupported_tool";
    case Outcome::turn_used: return "turn_used";
    case Outcome::transport_unavailable: return "transport_unavailable";
    case Outcome::outcome_unknown: return "outcome_unknown";
    case Outcome::authentication_rejected: return "authentication_rejected";
    case Outcome::request_invalid: return "request_invalid";
    case Outcome::tool_unsupported: return "tool_unsupported";
    case Outcome::policy_denied: return "policy_denied";
    case Outcome::approval_required: return "approval_required";
    case Outcome::execution_succeeded: return "execution_succeeded";
    case Outcome::execution_failed_no_effect: return "execution_failed_no_effect";
    case Outcome::execution_uncertain: return "execution_uncertain";
    case Outcome::internal_failure: return "internal_failure";
    case Outcome::budget_rejected: return "budget_rejected";
    case Outcome::replay_rejected: return "replay_rejected";
    case Outcome::turn_owner_mismatch: return "turn_owner_mismatch";
    }
    return "outcome_unknown";
}

Orchestrator::Orchestrator(std::string socket_path, uid_t server_uid, std::string credential)
    : socket_path_(std::move(socket_path)), server_uid_(server_uid),
      identity_(std::make_shared<const Turn::Identity>()), credential_(std::move(credential)) {
    if (socket_path_.empty() || socket_path_.front() != '/' || socket_path_.find('\0') != socket_path_.npos ||
        server_uid_ == 0 || credential_.size() != gateway::credential_bytes ||
        !std::all_of(credential_.begin(), credential_.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        OPENSSL_cleanse(credential_.data(), credential_.size());
        throw std::invalid_argument("invalid trusted orchestration configuration");
    }
}
Orchestrator::~Orchestrator() { OPENSSL_cleanse(credential_.data(), credential_.size()); }
Turn Orchestrator::begin_turn() const { return Turn(identity_, new_id()); }
bool Orchestrator::model_text_safe(const Turn& turn, std::string_view text) const noexcept {
    return !turn.used_.load() && protected_text_safe(turn, text);
}
bool Orchestrator::protected_text_safe(const Turn& turn, std::string_view text) const noexcept {
    return turn.owner_ == identity_ &&
        text.find(credential_) == text.npos && text.find(socket_path_) == text.npos &&
        text.find(turn.id_) == text.npos;
}
std::optional<Outcome> Orchestrator::claim(Turn& turn) const noexcept {
    if (turn.owner_ != identity_) return Outcome::turn_owner_mismatch;
    if (turn.used_.exchange(true)) return Outcome::turn_used;
    return {};
}
Result Orchestrator::execute(Turn& turn, std::string_view model_output) const {
    if (auto error = claim(turn)) return {*error, {}};
    return execute_claimed(turn, model_output);
}
ReviewTicket::~ReviewTicket() {
    OPENSSL_cleanse(approval_.data(), approval_.size());
    OPENSSL_cleanse(envelope_.data(), envelope_.size());
}
ReviewedResult Orchestrator::execute_for_review(Turn& turn, std::string_view model_output) const {
    if (auto error = claim(turn)) return {{*error, {}}, {}};
    std::unique_ptr<ReviewTicket> ticket;
    auto result = execute_claimed(turn, model_output, &ticket);
    return {std::move(result), std::move(ticket)};
}
Result Orchestrator::resume(ReviewTicket& ticket) const {
    if (ticket.owner_ != identity_) return {Outcome::turn_owner_mismatch, {}};
    if (ticket.used_.exchange(true)) return {Outcome::turn_used, {}};
    auto envelope = Json::parse(ticket.envelope_);
    envelope["approval_id"] = ticket.approval_;
    const auto bytes = envelope.dump();
    if (bytes.size() > gateway::max_request_bytes) return {Outcome::invalid_proposal, {}};
    const auto response = local::call_protected(socket_path_, server_uid_, credential_, bytes);
    if (response.error == local::Error::outcome_unknown) return {Outcome::outcome_unknown, {}};
    if (response.error != local::Error::none) return {Outcome::transport_unavailable, {}};
    const auto outcome = map(response.outcome);
    const bool read = envelope.at("tool") == "document.read";
    if (outcome == Outcome::execution_succeeded && read &&
        (response.content.find(credential_) != std::string::npos ||
         response.content.find(socket_path_) != std::string::npos)) return {Outcome::internal_failure, {}};
    return {outcome, outcome == Outcome::execution_succeeded && read ? response.content : std::string{}};
}
Result Orchestrator::execute_claimed(Turn& turn, std::string_view model_output,
                                      std::unique_ptr<ReviewTicket>* ticket) const {
    auto proposal = parse(model_output);
    if (proposal.value.is_null()) return {proposal.error, {}};
    proposal.value["request_id"] = turn.id_;
    const auto envelope = proposal.value.dump();
    if (envelope.size() > gateway::max_request_bytes) return {Outcome::invalid_proposal, {}};
    const auto response = local::call_protected(socket_path_, server_uid_, credential_, envelope);
    if (response.error == local::Error::outcome_unknown) return {Outcome::outcome_unknown, {}};
    if (response.error != local::Error::none) return {Outcome::transport_unavailable, {}};
    const auto outcome = map(response.outcome);
    if (ticket && outcome == Outcome::approval_required && !response.approval_reference.empty()) {
        ticket->reset(new ReviewTicket(identity_, envelope, response.approval_reference, turn.id_));
    }
    if (outcome == Outcome::execution_succeeded && proposal.read &&
        (response.content.find(credential_) != std::string::npos ||
         response.content.find(socket_path_) != std::string::npos)) return {Outcome::internal_failure, {}};
    return {outcome, outcome == Outcome::execution_succeeded && proposal.read ? response.content : std::string{}};
}
} // namespace agentguard::orchestration
