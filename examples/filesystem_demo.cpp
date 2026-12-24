#include "agentguard/filesystem_executor.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace agentguard;
using namespace agentguard::gateway;
namespace fs = std::filesystem;

// Synthetic data only. The generated directory is removed on ordinary exit.
struct Sandbox {
    fs::path path;
    Sandbox() {
        char pattern[] = "/tmp/agentguard-demo-XXXXXX";
        const auto* p = ::mkdtemp(pattern);
        if (!p) throw std::runtime_error("cannot create demo directory");
        path = p;
    }
    ~Sandbox() { std::error_code ignored; fs::remove_all(path, ignored); }
};
void put(const fs::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary);
    out << text;
    out.close();
    if (!out || ::chmod(path.c_str(), 0600) != 0) throw std::runtime_error("demo setup failed");
}
std::string get(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("demo read failed");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
std::string rule(std::string id, std::string effect, std::string tool, std::string action, std::string doc) {
    return "{\"rule_id\":\"" + id + "\",\"effect\":\"" + effect +
        "\",\"principal\":{\"issuer\":\"demo\",\"subject\":\"agent\"},\"tool_id\":\"" + tool +
        "\",\"action_id\":\"" + action + "\",\"resource\":{\"type\":\"document_id\",\"id\":\"" + doc + "\"}}";
}
std::string read(std::string id) { return "{\"tool\":\"document.read\",\"arguments\":{\"document_id\":\"" + id + "\"}}"; }
std::string write(std::string id, std::string content) {
    return "{\"tool\":\"document.write\",\"arguments\":{\"document_id\":\"" + id + "\",\"content\":\"" + content + "\"}}";
}
void require(bool condition) { if (!condition) throw std::runtime_error("demo verification failed"); }
}

int main() {
    try {
        Sandbox storage, outside;
        put(storage.path / "public.txt", "Hello from synthetic storage");
        put(storage.path / "restricted.txt", "Restricted original");
        put(storage.path / "reviewed.txt", "Review original");
        put(storage.path / "linked.txt", "Placeholder");
        put(outside.path / "external.txt", "External synthetic original");
        const std::vector<DocumentRegistration> docs{{"public", "public.txt"}, {"restricted", "restricted.txt"},
            {"reviewed", "reviewed.txt"}, {"linked", "linked.txt"}};
        auto storage_result = FilesystemExecutor::create(storage.path.string(), docs);
        require(std::holds_alternative<std::shared_ptr<FilesystemExecutor>>(storage_result));
        auto executor = std::get<std::shared_ptr<FilesystemExecutor>>(storage_result);
        const auto credential = generate_credential();
        const std::vector<CredentialRegistration> registrations{{credential, {"demo", "agent"}}};
        auto auth_result = BearerAuthenticator::create(registrations);
        require(std::holds_alternative<std::shared_ptr<const BearerAuthenticator>>(auth_result));
        const auto auth = std::get<std::shared_ptr<const BearerAuthenticator>>(auth_result);
        const auto json = "{\"schema_version\":1,\"policy_version\":\"demo-v1\",\"rules\":[" +
            rule("read", "allow", "document.read", "read", "public") + "," +
            rule("write", "allow", "document.write", "write", "public") + "," +
            rule("deny-read", "deny", "document.read", "read", "restricted") + "," +
            rule("deny-write", "deny", "document.write", "write", "restricted") + "," +
            rule("review", "require_approval", "document.write", "write", "reviewed") + "," +
            rule("link-read", "allow", "document.read", "read", "linked") + "," +
            rule("link-write", "allow", "document.write", "write", "linked") + "]}";
        auto policy = policy::PolicySnapshot::parse(json);
        require(std::holds_alternative<policy::PolicySnapshot>(policy));
        const Gateway gateway(auth, std::get<policy::PolicySnapshot>(policy), executor);
        const auto call = [&](const std::string& request) { return gateway.handle(credential, request); };
        auto result = call(read("public"));
        require(result.outcome == Outcome::execution_succeeded);
        std::cout << "Authorized read: " << result.content << '\n';
        std::cout << "Public before: " << get(storage.path / "public.txt") << '\n';
        require(call(write("public", "Updated synthetic content")).outcome == Outcome::execution_succeeded);
        std::cout << "Public after: " << get(storage.path / "public.txt") << '\n';
        require(call(read("restricted")).outcome == Outcome::policy_denied);
        std::cout << "Restricted read: DENY\n";
        const auto restricted = get(storage.path / "restricted.txt");
        require(call(write("restricted", "forbidden")).outcome == Outcome::policy_denied);
        require(get(storage.path / "restricted.txt") == restricted);
        std::cout << "Denied write before/after: " << restricted << " / " << get(storage.path / "restricted.txt") << '\n';
        const auto reviewed = get(storage.path / "reviewed.txt");
        require(call(write("reviewed", "forbidden")).outcome == Outcome::approval_required);
        require(get(storage.path / "reviewed.txt") == reviewed);
        std::cout << "Approval write before/after: " << reviewed << " / " << get(storage.path / "reviewed.txt") << '\n';
        require(call(write("../public", "forbidden")).outcome == Outcome::request_invalid);
        std::cout << "Traversal: rejected\n";
        fs::remove(storage.path / "linked.txt");
        fs::create_symlink(outside.path / "external.txt", storage.path / "linked.txt");
        require(call(read("linked")).outcome == Outcome::execution_failed_no_effect);
        require(call(write("linked", "forbidden")).outcome == Outcome::execution_failed_no_effect);
        require(get(outside.path / "external.txt") == "External synthetic original");
        std::cout << "Symbolic link: rejected; external content unchanged\n";
    } catch (const std::exception&) {
        std::cerr << "Synthetic filesystem demonstration failed\n";
        return 1;
    }
}
