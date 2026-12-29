#include "fs_adapter.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <limits>
#include <string>
#include <vector>

namespace bytecheck {

namespace {

std::uint64_t filetime_to_u64(const FILETIME& ft) noexcept {
  const std::uint64_t v =
      (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32U) |
      static_cast<std::uint64_t>(ft.dwLowDateTime);
  return v;
}

FileIdentity build_identity(const BY_HANDLE_FILE_INFORMATION& info) noexcept {
  FileIdentity id;
  id.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
  id.ino_high = static_cast<std::uint64_t>(info.nFileIndexHigh);
  id.ino_low = static_cast<std::uint64_t>(info.nFileIndexLow);
  id.size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32U) |
            static_cast<std::uint64_t>(info.nFileSizeLow);
  id.windows_mtime_ticks = filetime_to_u64(info.ftLastWriteTime);
  id.windows_creation_ticks = filetime_to_u64(info.ftCreationTime);
  return id;
}

IssueCode map_win_error(DWORD err) noexcept {
  if (err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD) {
    return IssueCode::AccessDenied;
  }
  return IssueCode::ReadFailed;
}

class WinFileHandle : public FileHandle {
 public:
  WinFileHandle(HANDLE h, FileIdentity id) : handle_(h), initial_id_(id) {}
  ~WinFileHandle() override { close(); }

  FileIdentity initial_identity() const override { return initial_id_; }

  ReadResult read_some(std::span<std::uint8_t> buffer) override {
    if (handle_ == INVALID_HANDLE_VALUE) {
      return {ReadStatus::ReadFailed, 0U};
    }
    if (buffer.empty()) {
      return {ReadStatus::Ok, 0U};
    }
    const DWORD to_read = static_cast<DWORD>(
        std::min<std::size_t>(buffer.size(), static_cast<std::size_t>(1U << 20)));
    DWORD got = 0U;
    if (!ReadFile(handle_, buffer.data(), to_read, &got, nullptr)) {
      const DWORD err = GetLastError();
      if (err == ERROR_ACCESS_DENIED) {
        return {ReadStatus::AccessDenied, 0U};
      }
      return {ReadStatus::ReadFailed, 0U};
    }
    if (got == 0U) {
      return {ReadStatus::Eof, 0U};
    }
    return {ReadStatus::Ok, static_cast<std::size_t>(got)};
  }

  std::optional<FileIdentity> recheck_identity() override {
    if (handle_ == INVALID_HANDLE_VALUE) {
      return std::nullopt;
    }
    SetLastError(NO_ERROR);
    const DWORD ftype = GetFileType(handle_);
    if (ftype != FILE_TYPE_DISK) {
      return std::nullopt;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle_, &info)) {
      return std::nullopt;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0U) {
      return std::nullopt;
    }
    return build_identity(info);
  }

  void close() override {
    if (handle_ != INVALID_HANDLE_VALUE) {
      CloseHandle(handle_);
      handle_ = INVALID_HANDLE_VALUE;
    }
  }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
  FileIdentity initial_id_{};
};

class WinFsAdapter : public FsAdapter {
 public:
  bool is_windows_semantics() const noexcept override { return true; }

  OpenResult open_regular_nofollow(const NativeArg& arg) override {
    std::wstring path;
    path.reserve(arg.utf16_units.size());
    for (char16_t u : arg.utf16_units) {
      wchar_t wc = static_cast<wchar_t>(u);
      if (wc == L'/') wc = L'\\';
      path.push_back(wc);
    }
    if (path.empty()) {
      return {IssueCode::UnsupportedPathForm, nullptr};
    }

    const bool had_trailing_sep = (!path.empty() && path.back() == L'\\');
    std::wstring prefix;
    std::size_t pos = 0U;
    if (path.size() >= 3U && path[1] == L':' && path[2] == L'\\') {
      prefix = path.substr(0U, 3U);
      pos = 3U;
    }

    std::vector<std::wstring> tokens;
    while (pos < path.size()) {
      const std::size_t sep = path.find(L'\\', pos);
      const std::size_t end = (sep == std::wstring::npos) ? path.size() : sep;
      if (end > pos) {
        tokens.push_back(path.substr(pos, end - pos));
      }
      if (sep == std::wstring::npos) break;
      pos = sep + 1U;
    }

    if (tokens.empty()) {
      // Root directory only (e.g. C:\)
      return {IssueCode::NonRegularEntry, nullptr};
    }

    std::wstring cur = prefix;
    // Walk intermediate components WITHOUT collapsing ".." prior to checking each component
    for (std::size_t i = 0U; i + 1U < tokens.size(); ++i) {
      if (!cur.empty() && cur.back() != L'\\') {
        cur.push_back(L'\\');
      }
      cur += tokens[i];

      HANDLE h = CreateFileW(
          cur.c_str(), 0U, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          nullptr, OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (h == INVALID_HANDLE_VALUE) {
        return {map_win_error(GetLastError()), nullptr};
      }
      BY_HANDLE_FILE_INFORMATION info{};
      const BOOL ok = GetFileInformationByHandle(h, &info);
      const DWORD err = GetLastError();
      CloseHandle(h);
      if (!ok) {
        return {map_win_error(err), nullptr};
      }
      if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return {IssueCode::SymlinkSkipped, nullptr};
      }
      if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
        return {IssueCode::NonRegularEntry, nullptr};
      }
    }

    // Final leaf component
    const std::wstring& leaf = tokens.back();
    if (!cur.empty() && cur.back() != L'\\') {
      cur.push_back(L'\\');
    }
    cur += leaf;

    if (had_trailing_sep || leaf == L"." || leaf == L"..") {
      HANDLE h = CreateFileW(
          cur.c_str(), 0U, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          nullptr, OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (h == INVALID_HANDLE_VALUE) {
        return {map_win_error(GetLastError()), nullptr};
      }
      BY_HANDLE_FILE_INFORMATION info{};
      const BOOL ok = GetFileInformationByHandle(h, &info);
      CloseHandle(h);
      if (!ok) {
        return {IssueCode::ReadFailed, nullptr};
      }
      if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return {IssueCode::SymlinkSkipped, nullptr};
      }
      return {IssueCode::NonRegularEntry, nullptr};
    }

    HANDLE h = CreateFileW(
        cur.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
      const DWORD open_err = GetLastError();
      if (open_err == ERROR_ACCESS_DENIED) {
        // Distinguish directory/reparse point from genuine ACL denial
        HANDLE mh = CreateFileW(
            cur.c_str(), 0U, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (mh != INVALID_HANDLE_VALUE) {
          BY_HANDLE_FILE_INFORMATION minfo{};
          const BOOL mok = GetFileInformationByHandle(mh, &minfo);
          CloseHandle(mh);
          if (mok) {
            if ((minfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
              return {IssueCode::SymlinkSkipped, nullptr};
            }
            if ((minfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
              return {IssueCode::NonRegularEntry, nullptr};
            }
          }
        }
        return {IssueCode::AccessDenied, nullptr};
      }
      return {map_win_error(open_err), nullptr};
    }

    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
      const DWORD err = GetLastError();
      CloseHandle(h);
      return {map_win_error(err), nullptr};
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
      CloseHandle(h);
      return {IssueCode::SymlinkSkipped, nullptr};
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0U) {
      CloseHandle(h);
      return {IssueCode::NonRegularEntry, nullptr};
    }

    SetLastError(NO_ERROR);
    const DWORD ftype = GetFileType(h);
    if (ftype == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
      CloseHandle(h);
      return {IssueCode::ReadFailed, nullptr};
    }
    if (ftype != FILE_TYPE_DISK) {
      CloseHandle(h);
      return {IssueCode::NonRegularEntry, nullptr};
    }

    return {std::nullopt, std::make_unique<WinFileHandle>(h, build_identity(info))};
  }
};

}  // namespace

std::unique_ptr<FsAdapter> create_os_fs_adapter() {
  return std::make_unique<WinFsAdapter>();
}

}  // namespace bytecheck

#endif  // _WIN32
