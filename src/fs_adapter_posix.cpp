#include "fs_adapter.hpp"

#ifndef _WIN32

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <vector>

namespace bytecheck {

namespace {

FileIdentity build_identity(const struct stat& st) noexcept {
  FileIdentity id;
  id.dev = static_cast<std::uint64_t>(st.st_dev);
  id.ino_high = 0U;
  id.ino_low = static_cast<std::uint64_t>(st.st_ino);
  id.size = st.st_size >= 0 ? static_cast<std::uint64_t>(st.st_size) : 0U;
  id.mtime_seconds = static_cast<std::int64_t>(st.st_mtim.tv_sec);
  id.ctime_seconds = static_cast<std::int64_t>(st.st_ctim.tv_sec);
  id.mtime_nanoseconds = static_cast<std::uint32_t>(st.st_mtim.tv_nsec);
  id.ctime_nanoseconds = static_cast<std::uint32_t>(st.st_ctim.tv_nsec);
  return id;
}

int openat_retry(int dir_fd, const char* name, int flags) noexcept {
  int fd = -1;
  do {
    fd = ::openat(dir_fd, name, flags);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

int fstat_retry(int fd, struct stat* st) noexcept {
  int rc = -1;
  do {
    rc = ::fstat(fd, st);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

IssueCode map_open_errno(int err) noexcept {
  if (err == ELOOP) return IssueCode::SymlinkSkipped;
  if (err == EACCES || err == EPERM) return IssueCode::AccessDenied;
  if (err == EISDIR || err == ENXIO || err == ENOTDIR) return IssueCode::NonRegularEntry;
  return IssueCode::ReadFailed;
}

class ScopedFd {
 public:
  explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
  ~ScopedFd() { reset(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  int get() const noexcept { return fd_; }
  int release() noexcept {
    int out = fd_;
    fd_ = -1;
    return out;
  }
  void reset(int new_fd = -1) noexcept {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = new_fd;
  }

 private:
  int fd_ = -1;
};

class PosixFileHandle : public FileHandle {
 public:
  PosixFileHandle(int fd, FileIdentity id) : fd_(fd), initial_id_(id) {}
  ~PosixFileHandle() override { close(); }

  FileIdentity initial_identity() const override { return initial_id_; }

  ReadResult read_some(std::span<std::uint8_t> buffer) override {
    if (fd_ < 0) {
      return {ReadStatus::ReadFailed, 0U};
    }
    if (buffer.empty()) {
      return {ReadStatus::Ok, 0U};
    }
    ssize_t n = -1;
    do {
      n = ::read(fd_, buffer.data(), buffer.size());
    } while (n < 0 && errno == EINTR);
    if (n == 0) {
      return {ReadStatus::Eof, 0U};
    }
    if (n > 0) {
      return {ReadStatus::Ok, static_cast<std::size_t>(n)};
    }
    if (errno == EACCES || errno == EPERM) {
      return {ReadStatus::AccessDenied, 0U};
    }
    return {ReadStatus::ReadFailed, 0U};
  }

  std::optional<FileIdentity> recheck_identity() override {
    if (fd_ < 0) {
      return std::nullopt;
    }
    struct stat st{};
    if (fstat_retry(fd_, &st) < 0) {
      return std::nullopt;
    }
    if (!S_ISREG(st.st_mode)) {
      return std::nullopt;
    }
    return build_identity(st);
  }

  void close() override {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

 private:
  int fd_ = -1;
  FileIdentity initial_id_{};
};

class PosixFsAdapter : public FsAdapter {
 public:
  bool is_windows_semantics() const noexcept override { return false; }

  OpenResult open_regular_nofollow(const NativeArg& arg) override {
    const std::string& raw = arg.raw_bytes;
    if (raw.empty()) {
      return {IssueCode::UnsupportedPathForm, nullptr};
    }

    const bool is_abs = (raw[0] == '/');
    const bool had_trailing_slash = (raw.back() == '/');

#ifdef O_PATH
    constexpr int kDirOpenFlags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
    constexpr int kDirOpenFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif

    ScopedFd dir_fd(openat_retry(AT_FDCWD, is_abs ? "/" : ".", kDirOpenFlags));
    if (dir_fd.get() < 0) {
      return {map_open_errno(errno), nullptr};
    }

    std::vector<std::string> tokens;
    std::size_t pos = 0U;
    while (pos < raw.size()) {
      const std::size_t sep = raw.find('/', pos);
      const std::size_t end = (sep == std::string::npos) ? raw.size() : sep;
      if (end > pos) {
        tokens.push_back(raw.substr(pos, end - pos));
      }
      if (sep == std::string::npos) break;
      pos = sep + 1U;
    }

    if (tokens.empty()) {
      return {IssueCode::NonRegularEntry, nullptr};
    }

    // Walk intermediate tokens with O_NOFOLLOW | O_DIRECTORY
    for (std::size_t i = 0U; i + 1U < tokens.size(); ++i) {
      const std::string& tok = tokens[i];
      int next_fd = openat_retry(dir_fd.get(), tok.c_str(),
                                 kDirOpenFlags | O_NOFOLLOW);
      if (next_fd < 0) {
        const int err = errno;
        if (err == ELOOP) {
          return {IssueCode::SymlinkSkipped, nullptr};
        }
        if (err == ENOTDIR) {
          struct stat st{};
          if (::fstatat(dir_fd.get(), tok.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
              S_ISLNK(st.st_mode)) {
            return {IssueCode::SymlinkSkipped, nullptr};
          }
          return {IssueCode::NonRegularEntry, nullptr};
        }
        return {map_open_errno(err), nullptr};
      }
      dir_fd.reset(next_fd);
    }

    const std::string& leaf = tokens.back();
    if (had_trailing_slash || leaf == "." || leaf == "..") {
      struct stat st{};
      if (::fstatat(dir_fd.get(), leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
          return {IssueCode::SymlinkSkipped, nullptr};
        }
        return {IssueCode::NonRegularEntry, nullptr};
      }
      return {map_open_errno(errno), nullptr};
    }

    ScopedFd leaf_fd(openat_retry(dir_fd.get(), leaf.c_str(),
                                  O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (leaf_fd.get() < 0) {
      return {map_open_errno(errno), nullptr};
    }

    struct stat st{};
    if (fstat_retry(leaf_fd.get(), &st) < 0) {
      return {IssueCode::ReadFailed, nullptr};
    }
    if (S_ISLNK(st.st_mode)) {
      return {IssueCode::SymlinkSkipped, nullptr};
    }
    if (!S_ISREG(st.st_mode)) {
      return {IssueCode::NonRegularEntry, nullptr};
    }

    return {std::nullopt, std::make_unique<PosixFileHandle>(leaf_fd.release(), build_identity(st))};
  }
};

}  // namespace

std::unique_ptr<FsAdapter> create_os_fs_adapter() {
  return std::make_unique<PosixFsAdapter>();
}

}  // namespace bytecheck

#endif  // !_WIN32
