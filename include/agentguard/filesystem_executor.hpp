#pragma once

#include "agentguard/gateway.hpp"

#include <memory>
#include <span>
#include <string>
#include <variant>

namespace agentguard::gateway {

// Trusted host configuration. Filenames are single lowercase ASCII .txt names.
struct DocumentRegistration {
    std::string id;
    std::string filename;
};

enum class StorageError { invalid_directory, unsupported_filesystem, invalid_mapping, invalid_document };

// Linux only. The directory and its ancestors must be controlled by the host.
class FilesystemExecutor final : public DocumentExecutor {
public:
    using CreateResult = std::variant<std::shared_ptr<FilesystemExecutor>, StorageError>;
    [[nodiscard]] static CreateResult create(std::string_view absolute_directory,
                                             std::span<const DocumentRegistration> documents);
    ~FilesystemExecutor() override;
    FilesystemExecutor(const FilesystemExecutor&) = delete;
    FilesystemExecutor& operator=(const FilesystemExecutor&) = delete;
    FilesystemExecutor(FilesystemExecutor&&) = delete;
    FilesystemExecutor& operator=(FilesystemExecutor&&) = delete;
    [[nodiscard]] ExecutionResult read(const DocumentRead& operation) override;
    [[nodiscard]] ExecutionResult write(const DocumentWrite& operation) override;
private:
    struct Impl;
    explicit FilesystemExecutor(std::unique_ptr<Impl> impl);
    const std::unique_ptr<Impl> impl_;
};

}  // namespace agentguard::gateway
