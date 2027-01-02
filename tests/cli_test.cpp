#include "engine.hpp"
#include "report.hpp"
#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

using namespace bytecheck;

NativeArg make_arg(std::string_view s) {
  NativeArg a;
#ifdef _WIN32
  a.is_windows = true;
  for (char c : s) a.utf16_units.push_back(static_cast<char16_t>(static_cast<unsigned char>(c)));
#else
  a.is_windows = false;
  a.raw_bytes = std::string(s);
#endif
  return a;
}

class ShortOutputWriter : public OutputWriter {
 public:
  explicit ShortOutputWriter(std::size_t max_step, bool fail_zero = false, bool fail_flush = false)
      : max_step_(max_step), fail_zero_(fail_zero), fail_flush_(fail_flush) {}

  std::ptrdiff_t write_some(std::span<const std::uint8_t> data) override {
    ++write_calls;
    if (fail_zero_) return 0;
    const std::size_t n = std::min(data.size(), max_step_);
    output.append(reinterpret_cast<const char*>(data.data()), n);
    return static_cast<std::ptrdiff_t>(n);
  }

  bool flush() override {
    flushed = true;
    return !fail_flush_;
  }

  std::string output;
  int write_calls = 0;
  bool flushed = false;

 private:
  std::size_t max_step_ = 3U;
  bool fail_zero_ = false;
  bool fail_flush_ = false;
};

struct ProcResult {
  int exit_code = -1;
  int term_signal = 0;
  bool exited_before_read = false;
  std::string stdout_data;
  std::string stderr_data;
};

#ifdef _WIN32
std::wstring utf8_to_wide(std::string_view s) {
  if (s.empty()) return {};
  const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                         static_cast<int>(s.size()), nullptr, 0);
  if (needed <= 0) return {};
  std::wstring out(static_cast<std::size_t>(needed), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                      static_cast<int>(s.size()), out.data(), needed);
  return out;
}

std::wstring quote_win_arg(const std::wstring& arg) {
  if (arg.empty()) return L"\"\"";
  if (arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
  std::wstring out = L"\"";
  std::size_t bs = 0U;
  for (wchar_t c : arg) {
    if (c == L'\\') {
      ++bs;
    } else if (c == L'"') {
      out.append(bs * 2U + 1U, L'\\');
      out.push_back(L'"');
      bs = 0U;
    } else {
      out.append(bs, L'\\');
      out.push_back(c);
      bs = 0U;
    }
  }
  out.append(bs * 2U, L'\\');
  out.push_back(L'"');
  return out;
}

std::string drain_handle(HANDLE h) {
  std::string out;
  char buf[4096];
  DWORD got = 0U;
  while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0U) {
    out.append(buf, got);
  }
  return out;
}

ProcResult run_bytecheck(const std::vector<std::wstring>& wargs,
                         const std::filesystem::path& cwd = {},
                         bool wait_before_read = false, bool delay_read = false) {
  ProcResult res;
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE out_r = nullptr, out_w = nullptr;
  HANDLE err_r = nullptr, err_w = nullptr;
  if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
    return res;
  }
  SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

  std::wstring bin_w = utf8_to_wide(BYTECHECK_BIN_PATH);
  std::wstring cmdline = quote_win_arg(bin_w);
  for (const auto& a : wargs) {
    cmdline.push_back(L' ');
    cmdline += quote_win_arg(a);
  }

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = out_w;
  si.hStdError = err_w;
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

  PROCESS_INFORMATION pi{};
  std::wstring cwd_w = cwd.empty() ? std::wstring{} : cwd.wstring();
  BOOL ok = CreateProcessW(
      bin_w.c_str(), cmdline.data(), nullptr, nullptr, TRUE, 0, nullptr,
      cwd_w.empty() ? nullptr : cwd_w.c_str(), &si, &pi);
  CloseHandle(out_w);
  CloseHandle(err_w);
  if (!ok) {
    CloseHandle(out_r);
    CloseHandle(err_r);
    return res;
  }

  if (wait_before_read) {
    res.exited_before_read = (WaitForSingleObject(pi.hProcess, 3000U) == WAIT_OBJECT_0);
  }
  if (delay_read) Sleep(100U);

  // Drain stdout then stderr (stderr is expected empty on normal runs)
  res.stdout_data = drain_handle(out_r);
  res.stderr_data = drain_handle(err_r);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 0U;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);

  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  CloseHandle(out_r);
  CloseHandle(err_r);
  return res;
}

ProcResult run_bytecheck_utf8(const std::vector<std::string>& args,
                              const std::filesystem::path& cwd = {}) {
  std::vector<std::wstring> wargs;
  wargs.reserve(args.size());
  for (const auto& a : args) wargs.push_back(utf8_to_wide(a));
  return run_bytecheck(wargs, cwd);
}
#else
std::string drain_fd(int fd) {
  std::string out;
  char buf[4096];
  for (;;) {
    ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      break;
    }
  }
  return out;
}

ProcResult run_bytecheck_utf8(const std::vector<std::string>& args,
                              const std::filesystem::path& cwd = {},
                              bool close_stdout_early = false) {
  ProcResult res;
  int out_pipe[2]{-1, -1};
  int err_pipe[2]{-1, -1};
  if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
    return res;
  }

  pid_t pid = ::fork();
  if (pid == 0) {
    ::close(out_pipe[0]);
    ::close(err_pipe[0]);
    ::dup2(out_pipe[1], STDOUT_FILENO);
    ::dup2(err_pipe[1], STDERR_FILENO);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    if (!cwd.empty()) {
      if (::chdir(cwd.c_str()) != 0) _exit(127);
    }
    std::vector<std::string> storage;
    storage.push_back(BYTECHECK_BIN_PATH);
    for (const auto& a : args) storage.push_back(a);
    std::vector<char*> argv;
    for (auto& s : storage) argv.push_back(s.data());
    argv.push_back(nullptr);
    ::execv(BYTECHECK_BIN_PATH, argv.data());
    _exit(127);
  }

  ::close(out_pipe[1]);
  ::close(err_pipe[1]);
  if (close_stdout_early) {
    ::close(out_pipe[0]);
  } else {
    res.stdout_data = drain_fd(out_pipe[0]);
    ::close(out_pipe[0]);
  }
  res.stderr_data = drain_fd(err_pipe[0]);
  ::close(err_pipe[0]);

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  if (WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    res.term_signal = WTERMSIG(status);
    res.exit_code = 128 + res.term_signal;
  }
  return res;
}
#endif

std::string read_file_bytes(const std::filesystem::path& p) {
  std::ifstream f(p, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

// BC-T13: CLI parsing rules
BC_TEST("BC-T13 CLI parsing rules and invalid combinations") {
  auto h = parse_cli_args({make_arg("--help")});
  BC_ASSERT(h.valid && h.show_help && !h.show_version);

  auto v = parse_cli_args({make_arg("--version")});
  BC_ASSERT(v.valid && v.show_version && !v.show_help);

  // Invalid combinations
  BC_ASSERT(!parse_cli_args({}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--help"), make_arg("a.txt")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--json"), make_arg("--help")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--json"), make_arg("--json"), make_arg("a.txt")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--unknown"), make_arg("a.txt")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("a.txt"), make_arg("")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("--"), make_arg("a.txt"), make_arg("")}).valid);
  BC_ASSERT(!parse_cli_args({make_arg("-foo.txt")}).valid);

  // Valid "--" + leading dash + repeated args
  auto d = parse_cli_args({make_arg("--json"), make_arg("--"), make_arg("-a.txt"), make_arg("-a.txt")});
  BC_ASSERT(d.valid && d.json_mode);
  BC_ASSERT_EQ(d.file_args.size(), 2U);
}

// BC-T14 & BC-T15: Writer short/zero/flush, canonical JSON key order, escaping, privacy canary
BC_TEST("BC-T14 and BC-T15 writer, canonical JSON, and text safety") {
  // Short write (3 bytes at a time)
  {
    ShortOutputWriter w(3U);
    BC_ASSERT(write_all_and_flush(w, "hello world\n"));
    BC_ASSERT_EQ(w.output, "hello world\n");
    BC_ASSERT(w.flushed);
    BC_ASSERT(w.write_calls >= 4);
  }
  // Zero write fails without infinite loop
  {
    ShortOutputWriter w(3U, true, false);
    BC_ASSERT(!write_all_and_flush(w, "abc"));
  }
  // Flush failure returns false
  {
    ShortOutputWriter w(64U, false, true);
    BC_ASSERT(!write_all_and_flush(w, "abc"));
  }

  // Canonical fatal JSON key order & exact fields
  {
    Report fatal = make_fatal_report(FatalCode::InvalidArguments);
    std::string j = render_json(fatal);
    BC_ASSERT(!j.empty() && j.back() == '\n');
    BC_ASSERT(j.find('\r') == std::string::npos);

    const std::vector<std::string> ordered_keys = {
      "\"schemaVersion\": 1",
      "\"policyVersion\": \"0.1\"",
      "\"toolVersion\": \"0.1.0\"",
      "\"inputs\": []",
      "\"files\": []",
      "\"findings\": []",
      "\"issues\": []",
      "\"coverage\": {",
      "\"summary\": {",
      "\"fatalError\": {",
      "\"exitCode\": 3",
    };
    std::size_t prev = 0U;
    for (const auto& k : ordered_keys) {
      std::size_t pos = j.find(k, prev);
      BC_ASSERT(pos != std::string::npos);
      prev = pos + k.size();
    }
  }

  // Escaping of control, ANSI, bidi, and non-BMP Unicode in paths + privacy + no "clean" on incomplete
  {
    Report rep;
    rep.exit_code = 2;
    rep.coverage.complete = false;
    rep.coverage.reason_codes = {"finding-limit"};
    rep.coverage.exclusions = default_exclusions();
    rep.summary.input_count = 1;
    rep.summary.accepted_input_count = 1;
    rep.summary.files_incomplete = 1;
    rep.summary.finding_count = 0;
    rep.summary.issue_count = 1;
    // Path with ESC, U+202E RLO, and U+1F600 emoji
    std::string weird = "a\x1B[31m\xE2\x80\xAE\xF0\x9F\x98\x80\xE2\x80\xA8\xE2\x80\xA9.txt";
    rep.inputs.push_back(InputRecord{"in1", 0U, weird, "f1"});
    rep.files.push_back(FileRecord{"f1", "in1", FileStatus::Limited, Encoding::Utf8, BomKind::None, 30003U,
                                   std::nullopt, std::nullopt, {"i1"}});
    rep.issues.push_back(IssueRecord{"i1", std::nullopt, std::nullopt, std::nullopt,
                                     IssueCode::FindingLimit, std::nullopt,
                                     std::string(issue_message(IssueCode::FindingLimit))});

    std::string j = render_json(rep);
    // ASCII-escaped JSON: no raw ESC, no raw non-ASCII bytes
    for (char c : j) {
      const std::uint8_t b = static_cast<std::uint8_t>(c);
      BC_ASSERT(b == '\n' || (b >= 0x20U && b <= 0x7EU));
    }
    BC_ASSERT(j.find("\\u001b") != std::string::npos);
    BC_ASSERT(j.find("\\u202e") != std::string::npos);
    BC_ASSERT(j.find("\\ud83d\\ude00") != std::string::npos);

    std::string t = render_text(rep);
    BC_ASSERT(t.find('\x1B') == std::string::npos);
    BC_ASSERT(t.find("\xE2\x80\xAE") == std::string::npos);
    BC_ASSERT(t.find("\xE2\x80\xA8") == std::string::npos);
    BC_ASSERT(t.find("\xE2\x80\xA9") == std::string::npos);
    // Single-file cap with findingCount 0 MUST NOT say "clean"
    BC_ASSERT(t.find("clean") == std::string::npos);
    BC_ASSERT(t.find("incomplete") != std::string::npos || t.find("limited") != std::string::npos);
  }
}

// BC-T14b/BC-T15/BC-T16/BC-T17: Subprocess CLI behavior, privacy canary, nonexecution, broken pipe
BC_TEST("BC-T14b/T15/T16/T17 real CLI subprocess checks") {
  // Help & version
  {
    auto h = run_bytecheck_utf8({"--help"});
    BC_ASSERT_EQ(h.exit_code, 0);
    BC_ASSERT(h.stdout_data.find("bytecheck") != std::string::npos);
    BC_ASSERT(h.stderr_data.empty());

    auto v = run_bytecheck_utf8({"--version"});
    BC_ASSERT_EQ(v.exit_code, 0);
    BC_ASSERT(v.stdout_data.find("0.1.0") != std::string::npos);
    BC_ASSERT(v.stderr_data.empty());
  }

  // Empty arg fatal exit 3 in JSON mode
  {
    auto bad = run_bytecheck_utf8({"--json", ""});
    BC_ASSERT_EQ(bad.exit_code, 3);
    BC_ASSERT(bad.stdout_data.find("\"code\": \"invalid-arguments\"") != std::string::npos);
    BC_ASSERT(bad.stderr_data.empty());
  }

  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_cli_subproc_test";
  std::error_code ec;
  fs::remove_all(tmp, ec);
  fs::create_directories(tmp, ec);
  BC_ASSERT(!ec);

  // Privacy canary + nonexecution marker test
  const fs::path marker = tmp / "SHOULD_NOT_EXIST.marker";
  const fs::path target = tmp / "-canary file.py";
  const std::string payload =
      "SECRET_CANARY_9f8e7d6c\r\n"
      "import pathlib; pathlib.Path('SHOULD_NOT_EXIST.marker').write_text('pwn')\n"
      "bidi=\xE2\x80\xAE" "ok\x1A" "end\n";
  {
    std::ofstream f(target, std::ios::binary);
    f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
  }
  const std::string before = read_file_bytes(target);

  auto res = run_bytecheck_utf8({"--json", "--", target.string()}, tmp);
  BC_ASSERT_EQ(res.exit_code, 1);
  BC_ASSERT(res.stderr_data.empty());
  BC_ASSERT(!res.stdout_data.empty() && res.stdout_data.back() == '\n');
  BC_ASSERT(res.stdout_data.find('\r') == std::string::npos);
  // Privacy canary must NEVER leak into JSON report
  BC_ASSERT(res.stdout_data.find("SECRET_CANARY_9f8e7d6c") == std::string::npos);
  // Nonexecution & immutability
  BC_ASSERT(!fs::exists(marker));
  BC_ASSERT_EQ(read_file_bytes(target), before);

  // Precedence: review-required + missing file -> exit 2
  auto partial = run_bytecheck_utf8({"--json", "--", target.string(), (tmp / "missing.txt").string()}, tmp);
  BC_ASSERT_EQ(partial.exit_code, 2);
  BC_ASSERT(partial.stdout_data.find("\"complete\": false") != std::string::npos);

  // Non-BMP Unicode filename round-trip (U+1F600)
  {
    const std::string emoji_name = "note_\xF0\x9F\x98\x80.txt";
#ifdef _WIN32
    const std::wstring emoji_w = utf8_to_wide(emoji_name);
    const fs::path emoji_path = tmp / fs::path(emoji_w);
    {
      std::ofstream f(emoji_path, std::ios::binary);
      f << "ok\n";
    }
    auto ures = run_bytecheck({L"--json", emoji_w}, tmp);
#else
    const fs::path emoji_path = tmp / emoji_name;
    {
      std::ofstream f(emoji_path, std::ios::binary);
      f << "ok\n";
    }
    auto ures = run_bytecheck_utf8({"--json", emoji_name}, tmp);
#endif
    BC_ASSERT_EQ(ures.exit_code, 0);
    BC_ASSERT(ures.stderr_data.empty());
    BC_ASSERT(ures.stdout_data.find("\"path\": \"note_\\ud83d\\ude00.txt\"") != std::string::npos);
  }

#ifndef _WIN32
  // Real POSIX broken pipe / SIGPIPE test -> handled exit 3, NOT signal 13 (141)
  {
    const fs::path big_findings = tmp / "many_markers.txt";
    {
      std::ofstream f(big_findings, std::ios::binary);
      // 3000 U+200B markers -> large JSON output (>500 KiB) so pipe write hits EPIPE
      for (int i = 0; i < 3000; ++i) {
        f.write("\xE2\x80\x8B", 3);
      }
    }
    auto bp = run_bytecheck_utf8({"--json", big_findings.string()}, tmp, /*close_stdout_early=*/true);
    BC_ASSERT_EQ(bp.term_signal, 0);
    BC_ASSERT_EQ(bp.exit_code, 3);
  }
#endif

  fs::remove_all(tmp, ec);
}

#ifdef _WIN32
BC_TEST("BC-R1 small stdout pipe exits before the reader drains") {
  const auto res = run_bytecheck({L"--version"}, {}, true);
  BC_ASSERT(res.exited_before_read);
  BC_ASSERT_EQ(res.exit_code, 0);
  BC_ASSERT_EQ(res.stdout_data, std::string("bytecheck 0.1.0 (policy 0.1, schema 1)\n"));
  BC_ASSERT(res.stderr_data.empty());
}

BC_TEST("BC-R1 large JSON survives delayed pipe drain") {
  const auto g0 = std::filesystem::path(BYTECHECK_SOURCE_DIR) / "tests" / "fixtures" / "g0";
  const auto res = run_bytecheck({L"--json", L"inputs/BC-G0-3-legitimate-unicode.data"},
                                g0, false, true);
  BC_ASSERT_EQ(res.exit_code, 1);
  BC_ASSERT(res.stderr_data.empty());
  BC_ASSERT(res.stdout_data.size() > 512U * 1024U);
  BC_ASSERT(res.stdout_data.ends_with("}\n"));
  BC_ASSERT(res.stdout_data.find('\r') == std::string::npos);
}
#endif

// BC-G0: Verify all 3 real G0 fixtures against bytecheck binary
BC_TEST("BC-G0 actual CLI output matches G0 expected facts") {
  const auto fixtures = std::filesystem::path(BYTECHECK_SOURCE_DIR) / "tests" / "fixtures";
  const auto g0_dir = fixtures / "g0";
  // BC-G0-1: CPython UTF-8 BOM (326 bytes, 12 LF, 1 notice, exit 0)
  // BC-G0-2: Mixed newlines control (98 bytes, 1 LF / 1 CRLF, mixed offset 97 len 1, exit 1)
  // BC-G0-3: Unicode Emoji 16.0 (640215 bytes, 5331 LF, 3479 findings, 18 review-required, exit 1)
  // BC-R3: Frozen reports derive from the independent oracle, not production serialization.
  struct GoldenCase {
    const char* input;
    const char* expected;
    int exit_code;
  };
  const GoldenCase cases[] = {
    {"inputs/BC-G0-1-bom.data", "BC-G0-1.json", 0},
    {"inputs/BC-G0-2-mixed-newlines.data", "BC-G0-2.json", 1},
    {"inputs/BC-G0-3-legitimate-unicode.data", "BC-G0-3.json", 1},
  };
  for (const auto& c : cases) {
    const auto expected = read_file_bytes(fixtures / "expected" / c.expected);
    BC_ASSERT(!expected.empty());
    const auto actual = run_bytecheck_utf8({"--json", c.input}, g0_dir);
    BC_ASSERT_EQ(actual.exit_code, c.exit_code);
    BC_ASSERT(actual.stderr_data.empty());
    BC_ASSERT_EQ(actual.stdout_data, expected);
  }
}

}  // namespace

int main() {
  return bctest::run_all("cli_test");
}
