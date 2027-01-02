#include "mutations.hpp"
#include "agentguard/review.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <map>
#include <mutex>

namespace agentguard::management::web {
namespace {
using Result = SyntheticMutations::Result;
Result failure(int status, const char* code) { return {status, {{"error", code}}}; }
struct WallClock final : approval::Clock {
    std::int64_t now_ms() const override {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
};
struct NoLegacyReviewer final : approval::ApproverAuthority {
    std::optional<policy::Principal> authorize(std::string_view, std::string_view, bool) const override { return {}; }
};
struct Publisher final : publication::PublisherAuthority {
    policy::Principal principal;
    std::string version, digest, head;
    Publisher(std::string id, std::string v, std::string d, std::string h)
        : principal{"operator",std::move(id)}, version(std::move(v)), digest(std::move(d)), head(std::move(h)) {}
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view v,
        std::string_view d, std::string_view h) const override {
        if (proof == "trusted-host" && version == v && digest == d && head == h) return principal;
        return {};
    }
};
struct SyntheticGatewayAck final : publication::ActivationAuthority {
    bool authorize(std::string_view proof, const policy::Principal& gateway, std::uint64_t,
        std::string_view incarnation, std::string_view, std::string_view digest) const override {
        return proof == "synthetic-host-startup" && gateway == policy::Principal{"host","synthetic"} &&
               incarnation.size() == 64 && digest.size() == 64;
    }
};
constexpr const char* initial_policy = R"({"schema_version":1,"policy_version":"demo-v1","rules":[{"rule_id":"review","effect":"require_approval","principal":{"issuer":"demo","subject":"agent"},"tool_id":"document.write","action_id":"write","resource":{"type":"document_id","id":"doc2"}}]})";
bool fields(const Json& j, std::initializer_list<const char*> names) {
    if (!j.is_object() || j.size() != names.size()) return false;
    for (auto name : names) if (!j.contains(name)) return false;
    return true;
}
bool string_field(const Json& j, const char* name, std::size_t max) {
    return j.contains(name) && j[name].is_string() && j[name].get_ref<const std::string&>().size() <= max;
}
bool hex_digest(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(),s.end(),[](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
const char* parse_reason(policy::ParseErrorCode code) {
    using C = policy::ParseErrorCode;
    switch (code) {
    case C::too_large: return "too_large";
    case C::too_deep: return "too_deep";
    case C::string_too_long: return "string_too_long";
    case C::invalid_json: return "invalid_json";
    case C::duplicate_key: return "duplicate_key";
    case C::invalid_schema: return "invalid_schema";
    case C::unsupported_version: return "unsupported_version";
    case C::invalid_identifier: return "invalid_identifier";
    case C::unknown_tool: return "unknown_tool";
    case C::invalid_action: return "invalid_action";
    case C::invalid_resource: return "invalid_resource";
    case C::duplicate_rule_id: return "duplicate_rule_id";
    case C::too_many_rules: return "too_many_rules";
    case C::array_too_long: return "array_too_long";
    case C::too_many_members: return "too_many_members";
    }
    return "invalid_policy";
}
std::string state_name(publication::ActivationState s) {
    switch (s) {
    case publication::ActivationState::acknowledged: return "acknowledged";
    case publication::ActivationState::pending: return "pending";
    case publication::ActivationState::suspended: return "suspended";
    case publication::ActivationState::uncertain: return "uncertain";
    default: return "unavailable";
    }
}
std::string fresh_path(const std::string& path) {
    const std::filesystem::path p(path);
    const auto name = p.filename().string();
    if (!p.is_absolute() || p.lexically_normal() != p || path.find('\0') != path.npos ||
        name.empty() || name.size() > 128 || name == "." || name == ".." ||
        !std::all_of(name.begin(), name.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        })) throw std::runtime_error("invalid synthetic database path");
    int dir = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) throw std::runtime_error("database directory unavailable");
    try {
        for (const auto& component : p.parent_path().relative_path()) {
            int next = ::openat(dir, component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) throw std::runtime_error("invalid database ancestor");
            ::close(dir); dir = next;
            struct stat st{};
            if (::fstat(dir, &st) != 0 || (st.st_uid != 0 && st.st_uid != ::geteuid()) ||
                ((st.st_mode & 0022) && !(st.st_uid == 0 && (st.st_mode & S_ISVTX))))
                throw std::runtime_error("untrusted database ancestor");
        }
        struct stat st{};
        struct statfs fs{};
        if (::fstat(dir, &st) != 0 || st.st_uid != ::geteuid() || (st.st_mode & 0077) ||
            ::fstatfs(dir, &fs) != 0 ||
            !(fs.f_type == EXT4_SUPER_MAGIC || fs.f_type == XFS_SUPER_MAGIC ||
              fs.f_type == BTRFS_SUPER_MAGIC || fs.f_type == TMPFS_MAGIC ||
              fs.f_type == OVERLAYFS_SUPER_MAGIC))
            throw std::runtime_error("private native database directory required");
        for (const char* suffix : {"-journal", "-wal", "-shm"}) {
            struct stat existing{};
            if (::fstatat(dir, (name + suffix).c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
                throw std::runtime_error("existing database sidecar");
        }
        // Never unlink on failure. An exclusively created file may require owner inspection.
        int fd = ::openat(dir, name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) throw std::runtime_error("fresh database required");
        struct stat created{}, current{};
        bool valid = ::fstat(fd, &created) == 0 && S_ISREG(created.st_mode) &&
            created.st_uid == ::geteuid() && created.st_nlink == 1 &&
            (created.st_mode & 07777) == 0600 && created.st_dev == st.st_dev &&
            ::fstatat(dir, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_dev == created.st_dev && current.st_ino == created.st_ino;
        ::close(fd);
        if (!valid) throw std::runtime_error("invalid created database");
        ::close(dir);
    } catch (...) { ::close(dir); throw; }
    return path;
}
}
struct SyntheticMutations::Impl {
    Authority& sessions;
    WallClock clock;
    NoLegacyReviewer legacy;
    SyntheticGatewayAck ack;
    storage::Store store;
    Publisher bootstrap;
    publication::Service publications;
    publication::Activation activation;
    approval::Service approvals;
    review::Service reviews;
    Reader reader;
    std::string head, digest, head_text = initial_policy;
    bool head_known = true;
    struct Material { std::string request, reference; };
    std::map<std::string,Material> materials; // approval ID stays inside the host
    std::mutex gate;
    Impl(Authority& a, const std::string& path)
        : sessions(a), store(fresh_path(path)), bootstrap("bootstrap","demo-v1",
          // Bootstrap validation computes the digest before publication.
          "", ""), publications(store,clock,bootstrap), activation({"host","synthetic"},ack),
          approvals(store,clock,legacy), reviews(a,activation,approvals,clock), reader(path) {
        auto v = publications.validate(initial_policy);
        bootstrap.digest = v.digest;
        auto p = publications.publish(initial_policy,"","trusted-host");
        head = v.version; digest = v.digest;
        auto generation = activation.stage(p);
        // Explicit synthetic host startup acknowledgement. No live gateway is attached.
        activation.acknowledge(generation,"synthetic-host-startup");
        for (const std::string id : {"demo-approve","demo-reject"}) {
            approval::Action action{{"demo","agent"},"document.write","write",{{"document_id","doc2"}},
                {{"document_id","doc2"},{"content","synthetic:review example"}},head};
            auto approval_id = approvals.request(action,id,p.snapshot(),3600000);
            reviews.register_synthetic(approval_id,action);
            materials.emplace(approval_id,Material{id,random_token()});
        }
    }
    Json status() {
        auto active = activation.acquire();
        return {{"published",head_known ? Json(head) : Json(nullptr)},
            {"digest",head_known ? Json(digest) : Json(nullptr)},
            {"text",head_known ? Json(head_text) : Json(nullptr)},
            {"activation",state_name(activation.state())},
            {"active",active ? Json(active->version()) : Json(nullptr)}};
    }
};
SyntheticMutations::SyntheticMutations(Authority& a, const std::string& path)
    : impl_(std::make_unique<Impl>(a,path)) {}
SyntheticMutations::~SyntheticMutations() = default;
Result SyntheticMutations::get(const std::string& path, const std::string& token, const Session& session) {
    std::lock_guard lock(impl_->gate);
    if (path == "/api/v1/manage/policy" && session.permissions.policy_publish)
        return {200,impl_->status()};
    if (path == "/api/v1/manage/reviews" && session.permissions.approval_decide && session.permissions.global_approvals) {
        if (impl_->activation.state() != publication::ActivationState::acknowledged)
            return failure(409,"review_unavailable");
        auto pending = impl_->reader.pending(session.permissions);
        if (!pending.data) return failure(503,"source_unavailable");
        Json items = Json::array();
        for (const auto& [id, material] : impl_->materials) {
            (void)id;
            for (const auto& p : pending.data->items) {
                if (p.request_id == material.request && p.expires_ms > impl_->clock.now_ms() &&
                    p.principal != policy::Principal{"operator",session.operator_id}) {
                    items.push_back({{"reference",impl_->sessions.seal(token,"r:"+material.reference)},
                        {"request_id",material.request},{"issuer",p.principal.issuer},{"subject",p.principal.subject},
                        {"expires_ms",p.expires_ms}});
                }
            }
        }
        return {200,{{"items",items}}};
    }
    return failure(403,"forbidden");
}
Result SyntheticMutations::post(const std::string& path, const Json& j, const std::string& token,
                                const std::string& csrf, const Session& session) {
    std::unique_lock lock(impl_->gate,std::try_to_lock);
    if (!lock.owns_lock()) return failure(429,"operation_busy");
    if (!impl_->sessions.csrf(token,csrf)) return failure(403,"csrf_failed");
    try {
        if (path == "/api/v1/manage/policy/validate" || path == "/api/v1/manage/policy/publish") {
            if (!session.permissions.policy_publish) return failure(403,"forbidden");
            bool publish = path.ends_with("/publish");
            if (!(publish ? fields(j,{"text","digest","expected","confirm"}) : fields(j,{"text"})) ||
                !string_field(j,"text",publication::max_bytes)) return failure(400,"invalid_request");
            if (publish && (!string_field(j,"digest",64) || !hex_digest(j["digest"].get<std::string>()) ||
                !string_field(j,"expected",128) || !j["confirm"].is_boolean() || !j["confirm"].get<bool>()))
                return failure(400,"invalid_request");
            auto text = j["text"].get<std::string>();
            Result result = failure(403,"forbidden");
            bool allowed = impl_->sessions.with_publisher(token,csrf,[&](const auto& id, const auto& valid) {
                auto parsed = policy::PolicySnapshot::parse(text);
                if (const auto* e = std::get_if<policy::ParseError>(&parsed)) {
                    result = {400,{{"error","invalid_policy"},{"reason",parse_reason(e->code)},
                                   {"rule_index",e->rule_index ? Json(*e->rule_index) : Json(nullptr)}}};
                    return;
                }
                auto validation = impl_->publications.validate(text);
                if (!publish) {
                    result = {200,{{"version",validation.version},{"digest",validation.digest},
                        {"added",validation.added},{"removed",validation.removed},{"changed",validation.changed},
                        {"head",impl_->head_known ? Json(impl_->head) : Json(nullptr)}}};
                    return;
                }
                const auto expected = j["expected"].get<std::string>();
                if (validation.digest != j["digest"].get<std::string>() || !impl_->head_known || expected != impl_->head) {
                    result = failure(409,"policy_conflict"); return;
                }
                Publisher publisher(id,validation.version,validation.digest,expected);
                publication::Service service(impl_->store,impl_->clock,publisher);
                impl_->activation.suspend();
                try {
                    auto p = service.publish(text,expected,"trusted-host",valid);
                    impl_->head = p.snapshot().version(); impl_->digest = p.digest(); impl_->head_text = text;
                    result = {200,impl_->status()};
                } catch (const storage::Error& e) {
                    if (e.code() == storage::ErrorCode::commit_uncertain) impl_->head_known = false;
                    throw;
                }
            });
            return allowed ? result : failure(403,"forbidden");
        }
        if (!session.permissions.approval_decide || !session.permissions.global_approvals)
            return failure(403,"forbidden");
        if (path == "/api/v1/manage/reviews/inspect") {
            if (!fields(j,{"reference","approve"}) || !string_field(j,"reference",256) || !j["approve"].is_boolean())
                return failure(400,"invalid_request");
            auto raw = impl_->sessions.unseal(token,j["reference"].get<std::string>());
            if (!raw || !raw->starts_with("r:"))
                return failure(409,"invalid_reference");
            auto found = std::find_if(impl_->materials.begin(),impl_->materials.end(),[&](const auto& entry) {
                return entry.second.reference == raw->substr(2);
            });
            if (found == impl_->materials.end()) return failure(409,"invalid_reference");
            auto view = impl_->reviews.inspect(token,found->first,j["approve"].get<bool>());
            Json resources = Json::array(), arguments = Json::array();
            for (const auto& r : view.action.resources) resources.push_back({{"type",r.type},{"id",r.id}});
            for (const auto& [k,v] : view.action.arguments) arguments.push_back({{"name",k},{"value",v}});
            return {200,{{"handle",view.handle},{"approve",j["approve"]},{"request_id",view.request_id},
                {"issuer",view.action.principal.issuer},{"subject",view.action.principal.subject},
                {"tool",view.action.tool_id},{"action",view.action.action_id},{"resources",resources},
                {"arguments",arguments},{"policy_version",view.action.policy_version},{"policy_digest",view.policy_digest},
                {"action_digest",view.action_digest},{"expires_ms",view.expires_ms},
                {"handle_expires_ms",view.handle_expires_ms}}};
        }
        if (path == "/api/v1/manage/reviews/decision") {
            if (!fields(j,{"handle","approve","confirm"}) || !string_field(j,"handle",64) ||
                !j["approve"].is_boolean() || !j["confirm"].is_boolean() || !j["confirm"].get<bool>())
                return failure(400,"invalid_request");
            impl_->reviews.decide(token,j["handle"].get<std::string>(),j["approve"].get<bool>());
            return {200,{{"state",j["approve"].get<bool>() ? "approved" : "rejected"}}};
        }
        return failure(404,"not_found");
    } catch (const storage::Error& e) {
        return e.code() == storage::ErrorCode::commit_uncertain ? failure(503,"commit_uncertain") : failure(503,"storage_unavailable");
    } catch (const publication::Error& e) {
        if (e.code() == publication::ErrorCode::invalid_policy) return failure(400,"invalid_policy");
        if (e.code() == publication::ErrorCode::unauthorized) return failure(403,"forbidden");
        return failure(409,"policy_conflict");
    } catch (const approval::Error& e) {
        if (e.code() == approval::ErrorCode::expired) return failure(409,"approval_expired");
        return failure(409,"approval_conflict");
    } catch (const review::Error&) { return failure(409,"review_unavailable"); }
}
} // namespace agentguard::management::web
