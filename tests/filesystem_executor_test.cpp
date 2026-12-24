#include "agentguard/filesystem_executor.hpp"
#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <barrier>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace gateway_test;
using namespace agentguard::gateway;
namespace fs = std::filesystem;

class TempDirectory {
public:
    TempDirectory() {
        char pattern[] = "/tmp/agentguard-test-XXXXXX";
        const char* result = ::mkdtemp(pattern);
        if (!result) throw std::runtime_error("cannot create synthetic directory");
        path = result;
    }
    ~TempDirectory() { std::error_code ignored; fs::remove_all(path, ignored); }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    fs::path path;
};
void put(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    if (!out || ::chmod(path.c_str(), 0600) != 0) throw std::runtime_error("synthetic file setup failed");
}
std::string get(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("synthetic file read failed");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
std::size_t descriptors() {
    return static_cast<std::size_t>(std::distance(fs::directory_iterator("/proc/self/fd"), fs::directory_iterator{}));
}

class FilesystemTest : public ::testing::Test {
protected:
    TempDirectory storage, outside;
    std::vector<DocumentRegistration> docs{
        {"public", "public.txt"}, {"writable", "writable.txt"}, {"restricted", "restricted.txt"},
        {"reviewed", "reviewed.txt"}, {"peer-doc", "peer.txt"}, {"second", "second.txt"}};
    std::shared_ptr<FilesystemExecutor> executor;
    std::unique_ptr<Gateway> gateway;
    void SetUp() override {
        for (const auto& doc : docs) put(storage.path / doc.filename, "initial-" + doc.id);
        auto created = FilesystemExecutor::create(storage.path.string(), docs);
        ASSERT_TRUE(std::holds_alternative<std::shared_ptr<FilesystemExecutor>>(created));
        executor = std::get<std::shared_ptr<FilesystemExecutor>>(std::move(created));
        std::vector<std::string> rules{
            rule("read", "allow", "public"), rule("peer", "allow", "peer-doc", "local", "peer"),
            rule("denied", "deny", "restricted", "local", "agent", "document.write", "write"),
            rule("review", "require_approval", "reviewed", "local", "agent", "document.write", "write")};
        for (const auto& id : {"writable", "second", "unregistered"}) {
            rules.push_back(rule(std::string("read-") + id, "allow", id));
            rules.push_back(rule(std::string("write-") + id, "allow", id, "local", "agent", "document.write", "write"));
        }
        gateway = std::make_unique<Gateway>(authenticator(), snapshot(rules), executor);
    }
    GatewayResult request(const std::string& json, char credential = 'a') {
        return gateway->handle(token(credential), json);
    }
    void expect_failed_read(const std::string& id) {
        const auto result = request(read(id));
        EXPECT_EQ(result.outcome, Outcome::execution_failed_no_effect);
        EXPECT_TRUE(result.content.empty());
    }
};

TEST_F(FilesystemTest, AuthorizedAndRejectedOperationsPreserveFiles) {
    auto result = request(read("public"));
    EXPECT_EQ(result.outcome, Outcome::execution_succeeded);
    EXPECT_EQ(result.content, "initial-public");
    EXPECT_EQ(request(write("writable", "replacement")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(get(storage.path / "writable.txt"), "replacement");
    for (const auto& [id, expected] : std::vector<std::pair<std::string, Outcome>>{
        {"restricted", Outcome::policy_denied}, {"public", Outcome::policy_denied},
        {"reviewed", Outcome::approval_required}}) {
        const auto path = storage.path / (id + ".txt");
        const auto before = get(path);
        EXPECT_EQ(request(write(id, "forbidden")).outcome, expected);
        EXPECT_EQ(get(path), before);
    }
    const auto denied_read = request(read("restricted"));
    EXPECT_EQ(denied_read.outcome, Outcome::policy_denied);
    EXPECT_TRUE(denied_read.content.empty());
    EXPECT_EQ(request(read("public"), 'b').outcome, Outcome::policy_denied);
    EXPECT_EQ(request(read("public"), 'c').outcome, Outcome::authentication_rejected);
    EXPECT_EQ(request(write("writable", "forbidden"), 'b').outcome, Outcome::policy_denied);
    EXPECT_EQ(request(write("writable", "forbidden"), 'c').outcome, Outcome::authentication_rejected);
    EXPECT_EQ(get(storage.path / "writable.txt"), "replacement");
    EXPECT_EQ(get(storage.path / "restricted.txt"), "initial-restricted");
}

TEST_F(FilesystemTest, RejectsUnregisteredAndPathSyntax) {
    expect_failed_read("unregistered");
    EXPECT_EQ(request(write("unregistered")).outcome, Outcome::execution_failed_no_effect);
    EXPECT_FALSE(fs::exists(storage.path / "unregistered.txt"));
    const auto before = get(storage.path / "writable.txt");
    for (const auto& id : {"../writable", "/synthetic/absolute", "a/b", "a\\b", "a:stream", ".", "CON"}) {
        EXPECT_EQ(request(write(id, "forbidden")).outcome, Outcome::request_invalid);
        EXPECT_EQ(request(read(id)).outcome, Outcome::request_invalid);
    }
    EXPECT_EQ(get(storage.path / "writable.txt"), before);
}

TEST_F(FilesystemTest, RejectsSymbolicAndHardLinksWithoutChangingTargets) {
    const auto external = outside.path / "external.txt";
    put(external, "external-secret");
    const auto target = storage.path / "writable.txt";
    fs::remove(target);
    fs::create_symlink(external, target);
    EXPECT_EQ(request(write("writable", "forbidden")).outcome, Outcome::execution_failed_no_effect);
    expect_failed_read("writable");
    EXPECT_EQ(get(external), "external-secret");
    fs::remove(target);
    fs::create_hard_link(external, target);
    EXPECT_EQ(request(write("writable", "forbidden")).outcome, Outcome::execution_failed_no_effect);
    expect_failed_read("writable");
    EXPECT_EQ(get(external), "external-secret");
    EXPECT_TRUE(std::holds_alternative<StorageError>(FilesystemExecutor::create(storage.path.string(), docs)));
}

TEST_F(FilesystemTest, RejectsSpecialFilesAndMissingDocumentsWithoutBlocking) {
    const auto target = storage.path / "writable.txt";
    fs::remove(target);
    fs::create_directory(target);
    EXPECT_EQ(request(write("writable")).outcome, Outcome::execution_failed_no_effect);
    expect_failed_read("writable");
    fs::remove(target);
    ASSERT_EQ(::mkfifo(target.c_str(), 0600), 0);
    expect_failed_read("writable");
    EXPECT_EQ(request(write("writable")).outcome, Outcome::execution_failed_no_effect);
    fs::remove(target);
    const int sock = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(sock, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto name = target.string();
    ASSERT_LT(name.size(), sizeof(address.sun_path));
    std::copy(name.begin(), name.end(), address.sun_path);
    const int bound = ::bind(sock, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    ::close(sock);
    ASSERT_EQ(bound, 0);
    expect_failed_read("writable");
    fs::remove(target);
    expect_failed_read("writable");
    EXPECT_EQ(request(write("writable")).outcome, Outcome::execution_failed_no_effect);
    EXPECT_FALSE(fs::exists(target));
    EXPECT_TRUE(std::holds_alternative<StorageError>(FilesystemExecutor::create(storage.path.string(), docs)));
}

TEST_F(FilesystemTest, RejectsInvalidInitializationAndAliases) {
    const auto error = [](const auto& result, StorageError expected) {
        ASSERT_TRUE(std::holds_alternative<StorageError>(result));
        EXPECT_EQ(std::get<StorageError>(result), expected);
    };
    error(FilesystemExecutor::create("relative", docs), StorageError::invalid_directory);
    const auto link = outside.path / "directory-link";
    fs::create_directory_symlink(storage.path, link);
    error(FilesystemExecutor::create(link.string(), docs), StorageError::invalid_directory);
    ASSERT_EQ(::chmod(storage.path.c_str(), 0755), 0);
    error(FilesystemExecutor::create(storage.path.string(), docs), StorageError::invalid_directory);
    ASSERT_EQ(::chmod(storage.path.c_str(), 0700), 0);
    for (const auto& bad : std::vector<std::vector<DocumentRegistration>>{
        {}, {{"public", "public.txt"}, {"public", "second.txt"}},
        {{"public", "public.txt"}, {"other", "public.txt"}},
        {{"../bad", "public.txt"}}, {{"public", "../public.txt"}},
        {{"public", "Public.txt"}}, {{"public", "sub/public.txt"}}, {{"public", "public.txt.bak"}}})
        error(FilesystemExecutor::create(storage.path.string(), bad), StorageError::invalid_mapping);
    ASSERT_EQ(::chmod((storage.path / "public.txt").c_str(), 0644), 0);
    error(FilesystemExecutor::create(storage.path.string(), docs), StorageError::invalid_document);
    expect_failed_read("public");
}

TEST_F(FilesystemTest, EnforcesContentAndIdentifierBoundaries) {
    const auto target = storage.path / "writable.txt";
    const std::string maximum(max_content_bytes, 'x');
    EXPECT_EQ(request(write("writable", maximum)).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(request(read("writable")).content, maximum);
    EXPECT_EQ(request(write("writable", maximum + "x")).outcome, Outcome::request_invalid);
    EXPECT_EQ(get(target), maximum);
    EXPECT_EQ(request(write("writable", "\xc3\xa9")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(request(read("writable")).content, "\xc3\xa9");
    for (const auto& invalid : {std::string("a\0b", 3), std::string("\xff", 1), maximum + "x"}) {
        put(target, invalid);
        expect_failed_read("writable");
        EXPECT_EQ(request(write("writable", "replacement")).outcome, Outcome::execution_failed_no_effect);
        EXPECT_EQ(get(target), invalid);
    }
    const std::string id(agentguard::policy::max_identifier_bytes, 'a');
    put(storage.path / "boundary.txt", "boundary");
    const std::vector<DocumentRegistration> boundary{{id, "boundary.txt"}};
    auto created = FilesystemExecutor::create(storage.path.string(), boundary);
    ASSERT_TRUE(std::holds_alternative<std::shared_ptr<FilesystemExecutor>>(created));
    const Gateway boundary_gateway(authenticator(), snapshot({rule("boundary", "allow", id)}),
                                   std::get<std::shared_ptr<FilesystemExecutor>>(created));
    const auto boundary_read = boundary_gateway.handle(token('a'), read(id));
    EXPECT_EQ(boundary_read.outcome, Outcome::execution_succeeded);
    EXPECT_EQ(boundary_read.content, "boundary");
    const std::vector<DocumentRegistration> too_long{{id + "a", "boundary.txt"}};
    EXPECT_TRUE(std::holds_alternative<StorageError>(FilesystemExecutor::create(storage.path.string(), too_long)));
    EXPECT_EQ(request(read(id + "a")).outcome, Outcome::request_invalid);
}

TEST_F(FilesystemTest, CleansDescriptorsAndTemporaryFilesOnOrdinaryFailures) {
    const auto before = descriptors();
    for (int i = 0; i < 20; ++i) {
        EXPECT_EQ(request(read("public")).outcome, Outcome::execution_succeeded);
        EXPECT_EQ(request(write("writable", "updated")).outcome, Outcome::execution_succeeded);
        auto temporary = FilesystemExecutor::create(storage.path.string(), docs);
        EXPECT_TRUE(std::holds_alternative<std::shared_ptr<FilesystemExecutor>>(temporary));
    }
    EXPECT_EQ(descriptors(), before);
    ASSERT_NE(::geteuid(), 0U) << "Permission failure test requires a non-root user";
    ASSERT_EQ(::chmod(storage.path.c_str(), 0500), 0);
    const auto failure = request(write("writable", "forbidden"));
    const int restored = ::chmod(storage.path.c_str(), 0700);
    ASSERT_EQ(restored, 0);
    EXPECT_EQ(failure.outcome, Outcome::execution_failed_no_effect);
    EXPECT_EQ(get(storage.path / "writable.txt"), "updated");
    for (const auto& entry : fs::directory_iterator(storage.path))
        EXPECT_FALSE(entry.path().filename().string().starts_with(".agentguard-"));
    EXPECT_EQ(descriptors(), before);
}

TEST_F(FilesystemTest, ConcurrentOperationsObserveCompleteAssociatedContents) {
    constexpr int writers = 3, readers = 3, iterations = 60;
    const auto payload = [](int writer, int iteration) {
        return "writer-" + std::to_string(writer) + "-" + std::to_string(iteration) + std::string(1024, 'x');
    };
    std::set<std::string> shared{"initial-writable"}, second{"initial-second"};
    for (int w = 0; w < writers; ++w)
        for (int n = 0; n < iterations; ++n) (w == 2 ? second : shared).insert(payload(w, n));
    const auto allowed_shared = std::move(shared), allowed_second = std::move(second);
    std::barrier start(writers + readers);
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> workers;
    for (int w = 0; w < writers; ++w) workers.emplace_back([&, w] {
        start.arrive_and_wait();
        for (int n = 0; n < iterations; ++n)
            if (request(write(w == 2 ? "second" : "writable", payload(w, n))).outcome != Outcome::execution_succeeded) ++failures;
    });
    for (int r = 0; r < readers; ++r) workers.emplace_back([&] {
        start.arrive_and_wait();
        for (int n = 0; n < iterations; ++n) {
            const auto a = request(read("writable")), b = request(read("second"));
            if (a.outcome != Outcome::execution_succeeded || !allowed_shared.contains(a.content)) ++failures;
            if (b.outcome != Outcome::execution_succeeded || !allowed_second.contains(b.content)) ++failures;
        }
    });
    for (auto& worker : workers) worker.join();
    EXPECT_EQ(failures.load(), 0U);
    EXPECT_TRUE(allowed_shared.contains(get(storage.path / "writable.txt")));
    EXPECT_EQ(get(storage.path / "second.txt"), payload(2, iterations - 1));
}
}  // namespace
