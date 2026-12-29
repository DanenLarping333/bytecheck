#include "engine.hpp"
#include "fs_adapter.hpp"
#include "report.hpp"

#include <algorithm>
#include <cerrno>
#include <exception>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <fcntl.h>
#include <io.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

namespace {

using namespace bytecheck;

#ifdef _WIN32
class WinStdoutWriter : public OutputWriter {
 public:
  WinStdoutWriter() : handle_(GetStdHandle(STD_OUTPUT_HANDLE)) {}

  std::ptrdiff_t write_some(std::span<const std::uint8_t> data) override {
    if (handle_ == nullptr || handle_ == INVALID_HANDLE_VALUE) {
      return -1;
    }
    if (data.empty()) return 0;
    const DWORD to_write = static_cast<DWORD>(
        std::min<std::size_t>(data.size(), static_cast<std::size_t>(1U << 20)));
    DWORD written = 0U;
    if (!WriteFile(handle_, data.data(), to_write, &written, nullptr)) {
      return -1;
    }
    return static_cast<std::ptrdiff_t>(written);
  }

  bool flush() override {
    if (handle_ == nullptr || handle_ == INVALID_HANDLE_VALUE) {
      return false;
    }
    // WriteFile has no userspace buffer; flushing a pipe waits for its reader.
    if (GetFileType(handle_) == FILE_TYPE_PIPE) {
      return true;
    }
    if (FlushFileBuffers(handle_)) {
      return true;
    }
    const DWORD err = GetLastError();
    // Consoles and NUL may not support FlushFileBuffers
    return err == ERROR_INVALID_FUNCTION || err == ERROR_INVALID_HANDLE;
  }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
};

bool collect_native_args(int /*argc*/, char** /*argv*/, std::vector<NativeArg>& out) {
  int wargc = 0;
  LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
  if (wargv == nullptr || wargc < 1) {
    return false;
  }
  out.clear();
  out.reserve(static_cast<std::size_t>(wargc > 1 ? wargc - 1 : 0));
  for (int i = 1; i < wargc; ++i) {
    NativeArg a;
    a.is_windows = true;
    const wchar_t* s = wargv[i];
    for (std::size_t j = 0U; s[j] != L'\0'; ++j) {
      a.utf16_units.push_back(static_cast<char16_t>(s[j]));
    }
    out.push_back(std::move(a));
  }
  LocalFree(wargv);
  return true;
}
#else
class PosixStdoutWriter : public OutputWriter {
 public:
  std::ptrdiff_t write_some(std::span<const std::uint8_t> data) override {
    if (data.empty()) return 0;
    ssize_t n = -1;
    do {
      n = ::write(STDOUT_FILENO, data.data(), data.size());
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      return -1;
    }
    return static_cast<std::ptrdiff_t>(n);
  }

  bool flush() override {
    // Raw POSIX fd writes are unbuffered in userspace
    return true;
  }
};

bool collect_native_args(int argc, char** argv, std::vector<NativeArg>& out) {
  if (argc < 1 || argv == nullptr) {
    return false;
  }
  out.clear();
  out.reserve(static_cast<std::size_t>(argc > 1 ? argc - 1 : 0));
  for (int i = 1; i < argc; ++i) {
    NativeArg a;
    a.is_windows = false;
    a.raw_bytes = argv[i] != nullptr ? std::string(argv[i]) : std::string();
    out.push_back(std::move(a));
  }
  return true;
}
#endif

}  // namespace

int main(int argc, char** argv) {
  bool json_requested = false;
#ifdef _WIN32
  _setmode(_fileno(stdout), _O_BINARY);
  _setmode(_fileno(stderr), _O_BINARY);
  WinStdoutWriter writer;
#else
  ::signal(SIGPIPE, SIG_IGN);
  PosixStdoutWriter writer;
#endif

  try {
    std::vector<NativeArg> native_args;
    if (!collect_native_args(argc, argv, native_args)) {
      const Report fatal = make_fatal_report(FatalCode::InitializationFailed);
      const std::string out = render_text(fatal);
      (void)write_all_and_flush(writer, out);
      return 3;
    }

    // Detect if --json was requested before -- so fatal invalid-arguments uses JSON envelope
    for (const auto& a : native_args) {
      if (a.is_windows) {
        if (a.utf16_units == u"--") break;
        if (a.utf16_units == u"--json") json_requested = true;
      } else {
        if (a.raw_bytes == "--") break;
        if (a.raw_bytes == "--json") json_requested = true;
      }
    }

    const CliParseResult parsed = parse_cli_args(native_args);
    if (!parsed.valid) {
      const Report fatal = make_fatal_report(FatalCode::InvalidArguments);
      const std::string out = json_requested ? render_json(fatal) : render_text(fatal);
      if (!write_all_and_flush(writer, out)) {
        return 3;
      }
      return 3;
    }

    if (parsed.show_help) {
      return write_all_and_flush(writer, render_help()) ? 0 : 3;
    }
    if (parsed.show_version) {
      return write_all_and_flush(writer, render_version()) ? 0 : 3;
    }

    auto adapter = create_os_fs_adapter();
    if (!adapter) {
      const Report fatal = make_fatal_report(FatalCode::InitializationFailed);
      const std::string out = parsed.json_mode ? render_json(fatal) : render_text(fatal);
      (void)write_all_and_flush(writer, out);
      return 3;
    }

    const Report rep = run_inspection(parsed.file_args, *adapter);
    const std::string out = parsed.json_mode ? render_json(rep) : render_text(rep);
    if (!write_all_and_flush(writer, out)) {
      return 3;
    }
    return rep.exit_code;
  } catch (...) {
    try {
      const Report fatal = make_fatal_report(FatalCode::InternalError);
      const std::string out = json_requested ? render_json(fatal) : render_text(fatal);
      (void)write_all_and_flush(writer, out);
    } catch (...) {
    }
    return 3;
  }
}
