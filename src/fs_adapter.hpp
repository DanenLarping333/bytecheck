#ifndef BYTECHECK_FS_ADAPTER_HPP
#define BYTECHECK_FS_ADAPTER_HPP

#include "path_policy.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>

namespace bytecheck {

struct FileIdentity {
  std::uint64_t dev = 0;
  std::uint64_t ino_high = 0;
  std::uint64_t ino_low = 0;
  std::uint64_t size = 0;
  std::int64_t mtime_seconds = 0;
  std::int64_t ctime_seconds = 0;
  std::uint32_t mtime_nanoseconds = 0;
  std::uint32_t ctime_nanoseconds = 0;
  std::uint64_t windows_mtime_ticks = 0;
  std::uint64_t windows_creation_ticks = 0;

  bool matches(const FileIdentity& other) const noexcept {
    return dev == other.dev && ino_high == other.ino_high && ino_low == other.ino_low &&
           size == other.size && mtime_seconds == other.mtime_seconds &&
           ctime_seconds == other.ctime_seconds && mtime_nanoseconds == other.mtime_nanoseconds &&
           ctime_nanoseconds == other.ctime_nanoseconds &&
           windows_mtime_ticks == other.windows_mtime_ticks &&
           windows_creation_ticks == other.windows_creation_ticks;
  }
};

enum class ReadStatus {
  Ok,
  Eof,
  AccessDenied,
  ReadFailed
};

struct ReadResult {
  ReadStatus status = ReadStatus::ReadFailed;
  std::size_t bytes_read = 0;
};

class FileHandle {
 public:
  virtual ~FileHandle() = default;
  virtual FileIdentity initial_identity() const = 0;
  virtual ReadResult read_some(std::span<std::uint8_t> buffer) = 0;
  virtual std::optional<FileIdentity> recheck_identity() = 0;
  virtual void close() = 0;
};

struct OpenResult {
  std::optional<IssueCode> issue_code;
  std::unique_ptr<FileHandle> handle;
};

class FsAdapter {
 public:
  virtual ~FsAdapter() = default;
  virtual bool is_windows_semantics() const noexcept = 0;
  virtual OpenResult open_regular_nofollow(const NativeArg& arg) = 0;
};

std::unique_ptr<FsAdapter> create_os_fs_adapter();

}  // namespace bytecheck

#endif  // BYTECHECK_FS_ADAPTER_HPP
