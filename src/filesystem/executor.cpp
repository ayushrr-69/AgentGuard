#include "agentguard/filesystem_executor.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/magic.h>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <vector>

namespace agentguard::gateway {
namespace {
class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd() { if (fd_ >= 0) ::close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.release()) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) { if (fd_ >= 0) ::close(fd_); fd_ = other.release(); }
        return *this;
    }
    int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }
    explicit operator bool() const noexcept { return fd_ >= 0; }
private:
    int fd_;
};

int open_at(int dir, const char* name, int flags, mode_t mode = 0) {
    int fd;
    do { fd = ::openat(dir, name, flags, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}
bool sync_fd(int fd) {
    int result;
    do { result = ::fsync(fd); } while (result < 0 && errno == EINTR);
    return result == 0;
}
bool alnum_ascii(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
bool valid_id(std::string_view id) {
    if (id.empty() || id.size() > policy::max_identifier_bytes || !alnum_ascii(id.front())) return false;
    std::string upper;
    for (char c : id) {
        if (!alnum_ascii(c) && c != '_' && c != '-') return false;
        upper += c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
    }
    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") return false;
    return !(upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
             upper[3] >= '1' && upper[3] <= '9');
}
bool valid_filename(std::string_view name) {
    if (name.size() < 5 || name.size() > 128 || !name.ends_with(".txt")) return false;
    const auto stem = name.substr(0, name.size() - 4);
    if (!((stem.front() >= 'a' && stem.front() <= 'z') || (stem.front() >= '0' && stem.front() <= '9'))) return false;
    return std::all_of(stem.begin(), stem.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}
bool valid_content(const std::string& s) {
    if (s.size() > max_content_bytes || s.find('\0') != std::string::npos) return false;
    try { (void)nlohmann::json(s).dump(); return true; }
    catch (const nlohmann::json::exception&) { return false; }
}
Fd open_directory(std::string_view path) {
    if (path.empty() || path.front() != '/' || path.find('\0') != path.npos) return Fd{};
    Fd current(open_at(AT_FDCWD, "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    std::size_t start = 1;
    while (current && start < path.size()) {
        const auto end = path.find('/', start);
        const auto part = path.substr(start, end == path.npos ? path.npos : end - start);
        if (part.empty() || part == "." || part == "..") return Fd{};
        const std::string component(part);
        current = Fd(open_at(current.get(), component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (end == path.npos) break;
        start = end + 1;
        if (start == path.size()) return Fd{};
    }
    if (path == "/") return Fd{};
    return current;
}
bool native_fs(int fd) {
    struct statfs fs{};
    if (::fstatfs(fd, &fs) != 0) return false;
    return fs.f_type == EXT4_SUPER_MAGIC || fs.f_type == XFS_SUPER_MAGIC ||
           fs.f_type == BTRFS_SUPER_MAGIC || fs.f_type == TMPFS_MAGIC || fs.f_type == OVERLAYFS_SUPER_MAGIC;
}
bool safe_file(const struct stat& st, dev_t device) {
    return S_ISREG(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777) == 0600 &&
           st.st_nlink == 1 && st.st_dev == device && st.st_size >= 0 &&
           static_cast<std::uintmax_t>(st.st_size) <= max_content_bytes;
}
Fd open_document(int dir, const std::string& name, dev_t device, struct stat* result = nullptr) {
    struct stat before{}, after{};
    if (::fstatat(dir, name.c_str(), &before, AT_SYMLINK_NOFOLLOW) != 0 || !safe_file(before, device)) return Fd{};
    Fd fd(open_at(dir, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (!fd || ::fstat(fd.get(), &after) != 0 || !safe_file(after, device) ||
        before.st_dev != after.st_dev || before.st_ino != after.st_ino) return Fd{};
    if (result) *result = after;
    return fd;
}
std::optional<std::string> read_content(int fd) {
    std::string content;
    char buffer[4096];
    for (;;) {
        const auto n = ::read(fd, buffer, sizeof(buffer));
        if (n < 0) { if (errno == EINTR) continue; return std::nullopt; }
        if (n == 0) break;
        if (static_cast<std::size_t>(n) > max_content_bytes - content.size()) return std::nullopt;
        content.append(buffer, static_cast<std::size_t>(n));
    }
    if (!valid_content(content)) return std::nullopt;
    return content;
}
struct Temporary {
    int dir;
    std::string name;
    bool exists = false;
    ~Temporary() { if (exists) ::unlinkat(dir, name.c_str(), 0); }
};
ExecutionResult failed() { return {ExecutionStatus::failed_no_effect, {}}; }
}  // namespace

struct FilesystemExecutor::Impl {
    Fd directory;
    dev_t device;
    const std::map<std::string, std::string, std::less<>> documents;
    std::mutex mutex;
    Impl(Fd fd, dev_t dev, std::map<std::string, std::string, std::less<>> docs)
        : directory(std::move(fd)), device(dev), documents(std::move(docs)) {}
};

FilesystemExecutor::FilesystemExecutor(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
FilesystemExecutor::~FilesystemExecutor() = default;

FilesystemExecutor::CreateResult FilesystemExecutor::create(std::string_view path,
                                                             std::span<const DocumentRegistration> documents) {
    auto dir = open_directory(path);
    struct stat st{};
    if (!dir || ::fstat(dir.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 07777) != 0700) return StorageError::invalid_directory;
    if (!native_fs(dir.get())) return StorageError::unsupported_filesystem;
    if (documents.empty() || documents.size() > 4096) return StorageError::invalid_mapping;
    std::map<std::string, std::string, std::less<>> mapping;
    std::set<std::string> names;
    std::set<std::pair<dev_t, ino_t>> inodes;
    for (const auto& doc : documents) {
        if (!valid_id(doc.id) || !valid_filename(doc.filename) ||
            !mapping.emplace(doc.id, doc.filename).second || !names.insert(doc.filename).second)
            return StorageError::invalid_mapping;
        struct stat file{};
        auto fd = open_document(dir.get(), doc.filename, st.st_dev, &file);
        if (!fd || !inodes.emplace(file.st_dev, file.st_ino).second) return StorageError::invalid_document;
    }
    auto impl = std::make_unique<Impl>(std::move(dir), st.st_dev, std::move(mapping));
    return std::shared_ptr<FilesystemExecutor>(new FilesystemExecutor(std::move(impl)));
}

ExecutionResult FilesystemExecutor::read(const DocumentRead& operation) {
    const std::lock_guard lock(impl_->mutex);
    const auto it = impl_->documents.find(operation.document_id());
    if (it == impl_->documents.end()) return failed();
    auto fd = open_document(impl_->directory.get(), it->second, impl_->device);
    if (!fd) return failed();
    auto content = read_content(fd.get());
    if (!content) return failed();
    return {ExecutionStatus::succeeded, std::move(*content)};
}

ExecutionResult FilesystemExecutor::write(const DocumentWrite& operation) {
    const std::lock_guard lock(impl_->mutex);
    const auto it = impl_->documents.find(operation.document_id());
    if (it == impl_->documents.end() || !valid_content(operation.content())) return failed();
    struct stat original_stat{};
    auto original = open_document(impl_->directory.get(), it->second, impl_->device, &original_stat);
    if (!original || !read_content(original.get())) return failed();
    Temporary temp{impl_->directory.get(), ".agentguard-" + generate_credential()};
    Fd fd(open_at(temp.dir, temp.name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!fd) return failed();
    temp.exists = true;
    if (::fchmod(fd.get(), 0600) != 0) return failed();
    struct stat temporary_stat{};
    if (::fstat(fd.get(), &temporary_stat) != 0 || !safe_file(temporary_stat, impl_->device)) return failed();
    const auto& content = operation.content();
    std::size_t offset = 0;
    while (offset < content.size()) {
        const auto n = ::write(fd.get(), content.data() + offset, content.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return failed();
        offset += static_cast<std::size_t>(n);
    }
    if (!sync_fd(fd.get())) return failed();
    // Linux close must not be retried after an error.
    if (::close(fd.release()) != 0) return failed();
    struct stat current{};
    if (::fstatat(temp.dir, it->second.c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !safe_file(current, impl_->device) || current.st_dev != original_stat.st_dev ||
        current.st_ino != original_stat.st_ino) return failed();
    // Once rename is attempted, conservatively treat errors as uncertain.
    if (::renameat(temp.dir, temp.name.c_str(), temp.dir, it->second.c_str()) != 0)
        return {ExecutionStatus::uncertain, {}};
    temp.exists = false;
    if (!sync_fd(temp.dir)) return {ExecutionStatus::uncertain, {}};
    return {ExecutionStatus::succeeded, {}};
}
}  // namespace agentguard::gateway
