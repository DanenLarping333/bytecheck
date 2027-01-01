#include "engine.hpp"
#include "fs_adapter.hpp"
#include "path_policy.hpp"
#include "test_framework.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

using namespace bytecheck;

NativeArg make_win_arg(std::u16string u16) {
  NativeArg a;
  a.is_windows = true;
  a.utf16_units = std::move(u16);
  return a;
}

NativeArg make_win_ascii(std::string_view s) {
  std::u16string u16;
  u16.reserve(s.size());
  for (char c : s) u16.push_back(static_cast<char16_t>(static_cast<unsigned char>(c)));
  return make_win_arg(std::move(u16));
}

NativeArg make_posix_arg(std::string raw) {
  NativeArg a;
  a.is_windows = false;
  a.raw_bytes = std::move(raw);
  return a;
}

NativeArg make_host_arg(const std::filesystem::path& p) {
#ifdef _WIN32
  std::wstring ws = p.wstring();
  std::u16string u16;
  u16.reserve(ws.size());
  for (wchar_t wc : ws) u16.push_back(static_cast<char16_t>(wc));
  return make_win_arg(std::move(u16));
#else
  return make_posix_arg(p.string());
#endif
}

struct MockFileSpec {
  std::optional<IssueCode> open_error;
  FileIdentity initial_id;
  std::optional<FileIdentity> recheck_id;  // nullopt -> matches initial_id
  bool recheck_fails = false;
  std::vector<std::vector<std::uint8_t>> chunks;
  std::optional<ReadStatus> read_error_after_chunks;
};

struct MockCounters {
  int open_calls = 0;
  int open_handles = 0;
  int recheck_calls = 0;
};

class MockFileHandle : public FileHandle {
 public:
  MockFileHandle(MockFileSpec spec, MockCounters* counters)
      : spec_(std::move(spec)), counters_(counters) {
    ++counters_->open_handles;
  }
  ~MockFileHandle() override { close(); }

  FileIdentity initial_identity() const override { return spec_.initial_id; }

  ReadResult read_some(std::span<std::uint8_t> buffer) override {
    if (chunk_idx_ < spec_.chunks.size()) {
      const auto& ch = spec_.chunks[chunk_idx_];
      const std::size_t avail = ch.size() - chunk_off_;
      const std::size_t take = std::min(avail, buffer.size());
      if (take > 0U) {
        std::memcpy(buffer.data(), ch.data() + chunk_off_, take);
      }
      chunk_off_ += take;
      if (chunk_off_ >= ch.size()) {
        ++chunk_idx_;
        chunk_off_ = 0U;
      }
      return {ReadStatus::Ok, take};
    }
    if (spec_.read_error_after_chunks.has_value()) {
      return {*spec_.read_error_after_chunks, 0U};
    }
    return {ReadStatus::Eof, 0U};
  }

  std::optional<FileIdentity> recheck_identity() override {
    ++counters_->recheck_calls;
    if (spec_.recheck_fails) {
      return std::nullopt;
    }
    if (spec_.recheck_id.has_value()) {
      return *spec_.recheck_id;
    }
    return spec_.initial_id;
  }

  void close() override {
    if (!closed_) {
      closed_ = true;
      --counters_->open_handles;
    }
  }

 private:
  MockFileSpec spec_;
  MockCounters* counters_;
  std::size_t chunk_idx_ = 0U;
  std::size_t chunk_off_ = 0U;
  bool closed_ = false;
};

class MockFsAdapter : public FsAdapter {
 public:
  explicit MockFsAdapter(bool win_sem) : win_sem_(win_sem) {}

  void add(std::string key, MockFileSpec spec) { specs_[std::move(key)] = std::move(spec); }

  bool is_windows_semantics() const noexcept override { return win_sem_; }

  OpenResult open_regular_nofollow(const NativeArg& arg) override {
    ++counters.open_calls;
    auto label = extract_bounded_label(arg);
    if (!label.has_value()) {
      return {IssueCode::ReadFailed, nullptr};
    }
    auto it = specs_.find(*label);
    if (it == specs_.end()) {
      return {IssueCode::ReadFailed, nullptr};
    }
    if (it->second.open_error.has_value()) {
      return {it->second.open_error, nullptr};
    }
    return {std::nullopt, std::make_unique<MockFileHandle>(it->second, &counters)};
  }

  MockCounters counters;

 private:
  bool win_sem_ = false;
  std::map<std::string, MockFileSpec> specs_;
};

std::vector<std::uint8_t> str_bytes(std::string_view s) {
  std::vector<std::uint8_t> out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c)));
  return out;
}

MockFileSpec make_regular_spec(std::vector<std::uint8_t> data, std::uint64_t ino = 1U) {
  MockFileSpec s;
  s.initial_id = {1U, 0U, ino, data.size(), 1000, 1000};
  if (!data.empty()) {
    s.chunks.push_back(std::move(data));
  }
  return s;
}

// BC-T12: Lexical path classification (Windows & POSIX)
BC_TEST("BC-T12 lexical Windows and POSIX path policy") {
  // Path length > 4096 native units
  auto long_posix = classify_path(make_posix_arg(std::string(4097U, 'a')));
  BC_ASSERT(!long_posix.ok);
  BC_ASSERT(long_posix.issue_code.has_value());
  BC_ASSERT_EQ(static_cast<int>(*long_posix.issue_code), static_cast<int>(IssueCode::PathLengthLimit));
  BC_ASSERT(!long_posix.display_label.has_value());

  auto long_win = classify_path(make_win_arg(std::u16string(4097U, u'a')));
  BC_ASSERT(!long_win.ok);
  BC_ASSERT_EQ(static_cast<int>(*long_win.issue_code), static_cast<int>(IssueCode::PathLengthLimit));
  BC_ASSERT(!long_win.display_label.has_value());

  // Non-representable encoding
  auto bad_utf8 = classify_path(make_posix_arg(std::string("bad\xFF\xFE.txt", 9U)));
  BC_ASSERT(!bad_utf8.ok);
  BC_ASSERT_EQ(static_cast<int>(*bad_utf8.issue_code), static_cast<int>(IssueCode::UnsupportedPathEncoding));
  BC_ASSERT(!bad_utf8.display_label.has_value());

  std::u16string bad_surr = {u'a', static_cast<char16_t>(0xD800U), u'b'};
  auto bad_u16 = classify_path(make_win_arg(bad_surr));
  BC_ASSERT(!bad_u16.ok);
  BC_ASSERT_EQ(static_cast<int>(*bad_u16.issue_code), static_cast<int>(IssueCode::UnsupportedPathEncoding));
  BC_ASSERT(!bad_u16.display_label.has_value());

  // Network paths (including extended UNC with mixed slashes and case)
  const char* net_paths[] = {
    "\\\\server\\share\\a.txt",
    "//server/share/a.txt",
    "\\\\?\\UNC\\server\\share\\a.txt",
    "//?/unc/server/share/a.txt",
    "\\\\?/UnC/server\\share/a.txt",
  };
  for (const char* p : net_paths) {
    auto r = classify_path(make_win_ascii(p));
    BC_ASSERT(!r.ok);
    BC_ASSERT(r.issue_code.has_value());
    BC_ASSERT_EQ(static_cast<int>(*r.issue_code), static_cast<int>(IssueCode::NetworkPathSkipped));
    BC_ASSERT(r.display_label.has_value());
  }

  // Device namespace and reserved names
  const char* dev_paths[] = {
    "\\\\.\\NUL",
    "//./PhysicalDrive0",
    "\\\\?\\GLOBALROOT\\Device\\Harddisk0",
    "CON",
    "prn",
    "Aux",
    "NUL",
    "CONIN$",
    "conout$",
    "COM1",
    "COM9",
    "LPT1",
    "LPT9",
    "NUL.txt",
    "NUL .txt",
    "CON   .log",
    "dir/NUL .txt",
    "dir\\aux.tar.gz",
  };
  for (const char* p : dev_paths) {
    auto r = classify_path(make_win_ascii(p));
    BC_ASSERT(!r.ok);
    BC_ASSERT(r.issue_code.has_value());
    BC_ASSERT_EQ(static_cast<int>(*r.issue_code), static_cast<int>(IssueCode::DeviceNameSkipped));
  }
  // Superscript COM1/2/3 and LPT1/2/3
  const char16_t supers[] = {0x00B9U, 0x00B2U, 0x00B3U};
  for (char16_t sup : supers) {
    std::u16string com = {u'C', u'O', u'M', sup};
    std::u16string lpt = {u'l', u'p', u't', sup, u'.', u't', u'x', u't'};
    auto r1 = classify_path(make_win_arg(com));
    auto r2 = classify_path(make_win_arg(lpt));
    BC_ASSERT(!r1.ok && r1.issue_code == IssueCode::DeviceNameSkipped);
    BC_ASSERT(!r2.ok && r2.issue_code == IssueCode::DeviceNameSkipped);
  }

  // Unsupported Windows path forms
  const char* bad_forms[] = {
    "\\\\?\\C:\\foo.txt",
    "//?/C:/foo.txt",
    "C:relative.txt",
    "\\rooted.txt",
    "/rooted.txt",
    "1:\\bad-drive.txt",
    "file.txt:stream",
    "dir/file ",
    "dir/file.",
    "dir /file.txt",
    "dir./file.txt",
  };
  for (const char* p : bad_forms) {
    auto r = classify_path(make_win_ascii(p));
    BC_ASSERT(!r.ok);
    BC_ASSERT(r.issue_code.has_value());
    BC_ASSERT_EQ(static_cast<int>(*r.issue_code), static_cast<int>(IssueCode::UnsupportedPathForm));
  }

  // Valid Windows paths (including "." and ".." walk tokens and non-reserved names)
  const char* ok_win[] = {
    "C:\\dir\\file.txt",
    "c:/dir/file.txt",
    "relative/file.txt",
    "./file.txt",
    "../file.txt",
    "a/./b/../c.txt",
    "dir/..notes.md",
    "dir/CONX.txt",
    "dir/COM0.txt",
  };
  for (const char* p : ok_win) {
    auto r = classify_path(make_win_ascii(p));
    BC_ASSERT(r.ok);
    BC_ASSERT(!r.issue_code.has_value());
    BC_ASSERT(r.display_label.has_value());
  }

  // Valid POSIX paths (Windows reserved names & trailing dots are normal filenames on POSIX)
  const char* ok_posix[] = {
    "/tmp/file.txt",
    "relative/file.txt",
    "./file.txt",
    "../file.txt",
    "dir/CON",
    "dir/file.",
  };
  for (const char* p : ok_posix) {
    auto r = classify_path(make_posix_arg(p));
    BC_ASSERT(r.ok);
    BC_ASSERT(!r.issue_code.has_value());
  }
}

// BC-T09: Budget-0 guard, per-file limit, exact budget exhaustion, input count limit
BC_TEST("BC-T09 budget-0 guard, file-too-large, and input cap") {
  // 1) Budget-0 guard stops before lexical diagnosis and OS probe
  {
    MockFsAdapter adapter(true);
    adapter.add("f1.txt", make_regular_spec(std::vector<std::uint8_t>(100U, 'a'), 1U));
    adapter.add("f2.txt", make_regular_spec(std::vector<std::uint8_t>(100U, 'b'), 2U));
    adapter.add("z0.txt", make_regular_spec({}, 3U));

    Limits lim;
    lim.max_file_bytes = 100U;
    lim.max_total_bytes = 200U;

    std::vector<NativeArg> args = {
      make_win_ascii("f1.txt"),
      make_win_ascii("f2.txt"),
      make_win_ascii("\\\\server\\share\\net.txt"),
      make_win_ascii("CON"),
      make_win_arg(std::u16string(4097U, u'x')),
      make_win_ascii("z0.txt"),
    };
    Report rep = run_inspection(args, adapter, lim);
    BC_ASSERT_EQ(adapter.counters.open_calls, 2);
    BC_ASSERT_EQ(adapter.counters.open_handles, 0);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(rep.files.size(), 6U);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Scanned));
    for (std::size_t i = 2U; i < 6U; ++i) {
      BC_ASSERT_EQ(static_cast<int>(rep.files[i].status), static_cast<int>(FileStatus::Limited));
      BC_ASSERT_EQ(static_cast<int>(rep.files[i].encoding), static_cast<int>(Encoding::Unknown));
      BC_ASSERT_EQ(static_cast<int>(rep.files[i].bom), static_cast<int>(BomKind::Unknown));
      BC_ASSERT_EQ(rep.files[i].bytes_read, 0ULL);
      BC_ASSERT(!rep.files[i].newline_counts.has_value());
      BC_ASSERT_EQ(rep.files[i].issue_ids.size(), 1U);
    }
    // Input 4 (>4096 units) must still have null display label AND TotalReadLimit (not PathLengthLimit)
    BC_ASSERT(!rep.inputs[4].path.has_value());
    BC_ASSERT_EQ(rep.issues.size(), 4U);
    for (const auto& iss : rep.issues) {
      BC_ASSERT_EQ(static_cast<int>(iss.code), static_cast<int>(IssueCode::TotalReadLimit));
      BC_ASSERT(!iss.byte_offset.has_value());
    }
    BC_ASSERT_EQ(rep.summary.bytes_read, 200ULL);
    BC_ASSERT_EQ(rep.summary.files_scanned, 2ULL);
    BC_ASSERT_EQ(rep.summary.files_incomplete, 4ULL);
  }

  // 2) Exact budget exhaustion with no subsequent input -> complete exit 0
  {
    MockFsAdapter adapter(false);
    adapter.add("a.txt", make_regular_spec(std::vector<std::uint8_t>(100U, 'a'), 1U));
    adapter.add("b.txt", make_regular_spec(std::vector<std::uint8_t>(100U, 'b'), 2U));
    Limits lim;
    lim.max_file_bytes = 100U;
    lim.max_total_bytes = 200U;
    Report rep = run_inspection({make_posix_arg("a.txt"), make_posix_arg("b.txt")}, adapter, lim);
    BC_ASSERT_EQ(rep.exit_code, 0);
    BC_ASSERT(rep.coverage.complete);
    BC_ASSERT_EQ(rep.issues.size(), 0U);
    BC_ASSERT_EQ(rep.summary.bytes_read, 200ULL);
  }

  // 3) Remaining budget 1 byte -> lexical filter still runs
  {
    MockFsAdapter adapter(true);
    adapter.add("a.txt", make_regular_spec(std::vector<std::uint8_t>(100U, 'a'), 1U));
    Limits lim;
    lim.max_file_bytes = 100U;
    lim.max_total_bytes = 101U;
    Report rep = run_inspection({make_win_ascii("a.txt"), make_win_ascii("\\\\server\\share\\x")},
                                adapter, lim);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(rep.issues.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::NetworkPathSkipped));
  }

  // 4) Per-file file-too-large does not stop subsequent files
  {
    MockFsAdapter adapter(false);
    adapter.add("big.txt", make_regular_spec(std::vector<std::uint8_t>(11U, 'a'), 1U));
    adapter.add("ok.txt", make_regular_spec(str_bytes("hi\n"), 2U));
    Limits lim;
    lim.max_file_bytes = 10U;
    lim.max_total_bytes = 100U;
    Report rep = run_inspection({make_posix_arg("big.txt"), make_posix_arg("ok.txt")}, adapter, lim);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Limited));
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Scanned));
    BC_ASSERT_EQ(rep.issues.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FileTooLarge));
  }

  // 5) Input count limit (> max_accepted_inputs)
  {
    MockFsAdapter adapter(false);
    for (int i = 0; i < 5; ++i) {
      adapter.add("f" + std::to_string(i), make_regular_spec(str_bytes("ok"), static_cast<std::uint64_t>(i + 1)));
    }
    Limits lim;
    lim.max_accepted_inputs = 3U;
    std::vector<NativeArg> args;
    for (int i = 0; i < 5; ++i) args.push_back(make_posix_arg("f" + std::to_string(i)));
    Report rep = run_inspection(args, adapter, lim);
    BC_ASSERT_EQ(adapter.counters.open_calls, 3);
    BC_ASSERT_EQ(rep.summary.input_count, 5ULL);
    BC_ASSERT_EQ(rep.summary.accepted_input_count, 3ULL);
    BC_ASSERT_EQ(rep.summary.omitted_input_count, 2ULL);
    BC_ASSERT_EQ(rep.inputs.size(), 3U);
    BC_ASSERT_EQ(rep.files.size(), 3U);
    BC_ASSERT_EQ(rep.issues.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::InputCountLimit));
    BC_ASSERT(!rep.issues[0].input_id.has_value());
    BC_ASSERT(!rep.issues[0].file_id.has_value());
    BC_ASSERT(!rep.issues[0].byte_offset.has_value());
    for (const auto& f : rep.files) {
      BC_ASSERT(f.issue_ids.empty());
    }
    BC_ASSERT_EQ(rep.exit_code, 2);
  }
}

// BC-T10: Size-0 probe, short reads, mutation detection, global finding-limit without recheck
BC_TEST("BC-T10 size-0 probe, short reads, and global finding-limit") {
  // 1) Size-0 probe returns 0 + stable metadata -> scanned empty
  {
    MockFsAdapter adapter(false);
    adapter.add("empty.txt", make_regular_spec({}, 1U));
    Report rep = run_inspection({make_posix_arg("empty.txt")}, adapter);
    BC_ASSERT_EQ(rep.exit_code, 0);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].encoding), static_cast<int>(Encoding::Utf8));
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].bom), static_cast<int>(BomKind::None));
    BC_ASSERT_EQ(rep.files[0].bytes_read, 0ULL);
    BC_ASSERT(rep.files[0].newline_counts.has_value());
    BC_ASSERT(!rep.files[0].ends_with_newline.has_value());
    BC_ASSERT_EQ(adapter.counters.recheck_calls, 1);
  }

  // 2) Size-0 probe returns 1 byte (even NUL 0x00!) -> unreadable/filesystem-changed, bytesRead 1, NOT nul-byte-present
  {
    MockFsAdapter adapter(false);
    MockFileSpec spec;
    spec.initial_id = {1U, 0U, 1U, 0U, 1000, 1000};
    spec.chunks = {{0x00U}};
    adapter.add("pseudo.txt", spec);
    adapter.add("next.txt", make_regular_spec(str_bytes("ok"), 2U));

    Limits lim;
    lim.max_total_bytes = 1U;  // Probe consumes the last byte of budget!

    Report rep = run_inspection({make_posix_arg("pseudo.txt"), make_posix_arg("next.txt")}, adapter, lim);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Unreadable));
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].encoding), static_cast<int>(Encoding::Unknown));
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].bom), static_cast<int>(BomKind::Unknown));
    BC_ASSERT_EQ(rep.files[0].bytes_read, 1ULL);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FilesystemChanged));
    BC_ASSERT(!rep.issues[0].byte_offset.has_value());
    // Next file must hit budget-0 guard without probing
    BC_ASSERT_EQ(adapter.counters.open_calls, 1);
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Limited));
    BC_ASSERT_EQ(static_cast<int>(rep.issues[1].code), static_cast<int>(IssueCode::TotalReadLimit));
  }

  // 3) Positive short reads succeed; early EOF fails with filesystem-changed
  {
    MockFsAdapter adapter(false);
    MockFileSpec short_ok;
    short_ok.initial_id = {1U, 0U, 1U, 6U, 1000, 1000};
    short_ok.chunks = {{'a', 'b'}, {'c'}, {'d', 'e', '\n'}};
    adapter.add("short.txt", short_ok);

    MockFileSpec early_eof;
    early_eof.initial_id = {1U, 0U, 2U, 10U, 1000, 1000};
    early_eof.chunks = {{'a', 'b', 'c'}};
    adapter.add("trunc.txt", early_eof);

    Report rep = run_inspection({make_posix_arg("short.txt"), make_posix_arg("trunc.txt")}, adapter);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
    BC_ASSERT_EQ(rep.files[0].bytes_read, 6ULL);
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Unreadable));
    BC_ASSERT_EQ(rep.files[1].bytes_read, 3ULL);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FilesystemChanged));
  }

  // 4) Normal complete file whose metadata changed during read -> filesystem-changed discards findings
  {
    MockFsAdapter adapter(false);
    MockFileSpec mutated;
    mutated.initial_id = {1U, 0U, 1U, 3U, 1000, 1000};
    mutated.recheck_id = FileIdentity{1U, 0U, 1U, 3U, 2000, 1000};
    mutated.chunks = {{0xE2U, 0x80U, 0x8BU}};  // U+200B
    adapter.add("mut.txt", mutated);

    Report rep = run_inspection({make_posix_arg("mut.txt")}, adapter);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Unreadable));
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].encoding), static_cast<int>(Encoding::Unknown));
    BC_ASSERT_EQ(rep.findings.size(), 0U);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FilesystemChanged));
  }

  // 5) Multifile global finding-limit: f1 keeps 3 findings, f2 hits cap on candidate #5,
  //    NO final metadata recheck on f2, f2 & f3 share one global finding-limit, f3 not probed.
  {
    MockFsAdapter adapter(false);
    // f1: 3 invalid bytes -> 3 findings
    adapter.add("f1.txt", make_regular_spec({0xFFU, 0xFFU, 0xFFU}, 1U));
    // f2: 2 invalid bytes (candidate #4 ok, candidate #5 triggers cap); also give mutated recheck_id
    //     to prove recheck is NOT called on global stop!
    MockFileSpec f2 = make_regular_spec({0xFFU, 0xFFU}, 2U);
    f2.recheck_id = FileIdentity{1U, 0U, 2U, 2U, 9999, 9999};
    adapter.add("f2.txt", f2);
    adapter.add("f3.txt", make_regular_spec(str_bytes("never opened"), 3U));

    Limits lim;
    lim.max_findings = 4U;

    Report rep = run_inspection(
      {make_posix_arg("f1.txt"), make_posix_arg("f2.txt"), make_posix_arg("f3.txt")},
      adapter, lim);

    BC_ASSERT_EQ(adapter.counters.open_calls, 2);
    BC_ASSERT_EQ(adapter.counters.open_handles, 0);
    // Only f1 was rechecked; f2 skipped recheck because global finding-limit stopped invocation.
    BC_ASSERT_EQ(adapter.counters.recheck_calls, 1);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(rep.findings.size(), 3U);
    BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
    BC_ASSERT(rep.files[0].issue_ids.empty());
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Limited));
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].encoding), static_cast<int>(Encoding::Utf8));
    BC_ASSERT_EQ(static_cast<int>(rep.files[1].bom), static_cast<int>(BomKind::None));
    BC_ASSERT_EQ(rep.files[1].bytes_read, 2ULL);
    BC_ASSERT_EQ(static_cast<int>(rep.files[2].status), static_cast<int>(FileStatus::Limited));
    BC_ASSERT_EQ(static_cast<int>(rep.files[2].encoding), static_cast<int>(Encoding::Unknown));
    BC_ASSERT_EQ(static_cast<int>(rep.files[2].bom), static_cast<int>(BomKind::Unknown));
    BC_ASSERT_EQ(rep.files[2].bytes_read, 0ULL);

    BC_ASSERT_EQ(rep.issues.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FindingLimit));
    BC_ASSERT(!rep.issues[0].input_id.has_value());
    BC_ASSERT(!rep.issues[0].file_id.has_value());
    BC_ASSERT(!rep.issues[0].byte_offset.has_value());
    BC_ASSERT_EQ(rep.files[1].issue_ids.size(), 1U);
    BC_ASSERT_EQ(rep.files[1].issue_ids[0], rep.issues[0].id);
    BC_ASSERT_EQ(rep.files[2].issue_ids.size(), 1U);
    BC_ASSERT_EQ(rep.files[2].issue_ids[0], rep.issues[0].id);
  }

  // 6) Single-file cap (findingCount 0 + exit 2 + no recheck) and exact cap (complete + recheck)
  {
    MockFsAdapter adapter(false);
    // 5 invalid bytes with max_findings=4 and max_total_bytes=5 (exhausts budget AND hits finding-limit!)
    adapter.add("over.txt", make_regular_spec({0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}, 1U));
    adapter.add("after.txt", make_regular_spec(str_bytes("x"), 2U));
    Limits lim;
    lim.max_findings = 4U;
    lim.max_total_bytes = 5U;

    Report rep = run_inspection({make_posix_arg("over.txt"), make_posix_arg("after.txt")}, adapter, lim);
    BC_ASSERT_EQ(rep.exit_code, 2);
    BC_ASSERT_EQ(rep.findings.size(), 0U);
    BC_ASSERT_EQ(adapter.counters.recheck_calls, 0);
    BC_ASSERT_EQ(rep.issues.size(), 1U);
    // Must remain finding-limit (not silently replaced by total-read-limit)
    BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::FindingLimit));
    BC_ASSERT_EQ(rep.files[1].issue_ids[0], rep.issues[0].id);

    MockFsAdapter exact_adapter(false);
    exact_adapter.add("exact.txt", make_regular_spec({0xFFU, 0xFFU, 0xFFU, 0xFFU}, 1U));
    Report erep = run_inspection({make_posix_arg("exact.txt")}, exact_adapter, lim);
    BC_ASSERT_EQ(erep.exit_code, 1);
    BC_ASSERT(erep.coverage.complete);
    BC_ASSERT_EQ(erep.findings.size(), 4U);
    BC_ASSERT_EQ(exact_adapter.counters.recheck_calls, 1);
  }
}

// BC-T11: Real OS filesystem adapter (regular, empty, missing, dir, no-follow link/junction/FIFO)
BC_TEST("BC-T11 real OS adapter regular, dir, missing, no-follow") {
  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_adapter_test_dir";
  std::error_code ec;
  fs::remove_all(tmp, ec);
  fs::create_directories(tmp / "sub", ec);
  BC_ASSERT(!ec);

  const fs::path regular_file = tmp / "sub" / "hello.txt";
  {
    std::ofstream f(regular_file, std::ios::binary);
    f << "hello\n";
  }
  const fs::path empty_file = tmp / "empty.txt";
  {
    std::ofstream f(empty_file, std::ios::binary);
  }
  const fs::path missing_file = tmp / "does_not_exist.txt";

  auto adapter = create_os_fs_adapter();
  Report rep = run_inspection(
    {make_host_arg(regular_file), make_host_arg(empty_file), make_host_arg(tmp / "sub"),
     make_host_arg(missing_file)},
    *adapter);

  BC_ASSERT_EQ(rep.files.size(), 4U);
  BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
  BC_ASSERT_EQ(rep.files[0].bytes_read, 6ULL);
  BC_ASSERT_EQ(static_cast<int>(rep.files[1].status), static_cast<int>(FileStatus::Scanned));
  BC_ASSERT_EQ(rep.files[1].bytes_read, 0ULL);
  BC_ASSERT_EQ(static_cast<int>(rep.files[2].status), static_cast<int>(FileStatus::Skipped));
  BC_ASSERT_EQ(static_cast<int>(rep.files[3].status), static_cast<int>(FileStatus::Unreadable));
  BC_ASSERT_EQ(rep.exit_code, 2);

  // Verify no-follow with ".." traversal across link/reparse
#ifdef _WIN32
  // Windows directory junction works without admin privileges
  const fs::path junction = tmp / "junc";
  std::string cmd = "cmd /c mklink /J \"" + junction.string() + "\" \"" + (tmp / "sub").string() + "\" >NUL 2>&1";
  const int jrc = std::system(cmd.c_str());
  if (jrc == 0) {
    // 1) Direct path through junction
    const fs::path via_junc = junction / "hello.txt";
    // 2) Path with ".." after junction: must NOT collapse junc/.. before checking junc!
    const fs::path dotdot_junc = junction / ".." / "empty.txt";
    Report jrep = run_inspection({make_host_arg(via_junc), make_host_arg(dotdot_junc)}, *adapter);
    BC_ASSERT_EQ(static_cast<int>(jrep.files[0].status), static_cast<int>(FileStatus::Skipped));
    BC_ASSERT_EQ(static_cast<int>(jrep.files[1].status), static_cast<int>(FileStatus::Skipped));
    BC_ASSERT_EQ(jrep.issues.size(), 2U);
    BC_ASSERT_EQ(static_cast<int>(jrep.issues[0].code), static_cast<int>(IssueCode::SymlinkSkipped));
    BC_ASSERT_EQ(static_cast<int>(jrep.issues[1].code), static_cast<int>(IssueCode::SymlinkSkipped));
    RemoveDirectoryW(junction.wstring().c_str());
  } else {
    fs::remove_all(tmp, ec);
    BC_SKIP("Windows mklink /J unavailable in this environment");
  }
#else
  // POSIX: leaf symlink, intermediate symlink + "..", and FIFO non-blocking
  const fs::path leaf_link = tmp / "leaf_link.txt";
  const fs::path dir_link = tmp / "dir_link";
  const fs::path fifo_path = tmp / "test.fifo";
  fs::create_symlink(regular_file, leaf_link, ec);
  BC_ASSERT(!ec);
  fs::create_symlink(tmp / "sub", dir_link, ec);
  BC_ASSERT(!ec);
  BC_ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);

  const fs::path dotdot_link = dir_link / ".." / "empty.txt";
  Report prep = run_inspection(
    {make_host_arg(leaf_link), make_host_arg(dotdot_link), make_host_arg(fifo_path)}, *adapter);
  BC_ASSERT_EQ(static_cast<int>(prep.files[0].status), static_cast<int>(FileStatus::Skipped));
  BC_ASSERT_EQ(static_cast<int>(prep.files[1].status), static_cast<int>(FileStatus::Skipped));
  BC_ASSERT_EQ(static_cast<int>(prep.files[2].status), static_cast<int>(FileStatus::Skipped));
  BC_ASSERT_EQ(static_cast<int>(prep.issues[0].code), static_cast<int>(IssueCode::SymlinkSkipped));
  BC_ASSERT_EQ(static_cast<int>(prep.issues[1].code), static_cast<int>(IssueCode::SymlinkSkipped));
  BC_ASSERT_EQ(static_cast<int>(prep.issues[2].code), static_cast<int>(IssueCode::NonRegularEntry));
#endif

  fs::remove_all(tmp, ec);
}

#ifdef _WIN32
BC_TEST("BC-T11c Windows file symlink no-follow") {
  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_win_symlink_test";
  std::error_code ec;
  fs::remove_all(tmp, ec);
  fs::create_directories(tmp, ec);
  const fs::path target = tmp / "real.txt";
  {
    std::ofstream f(target, std::ios::binary);
    f << "hello\n";
  }
  const fs::path link = tmp / "file_link.txt";
  const BOOL ok = CreateSymbolicLinkW(link.wstring().c_str(), target.wstring().c_str(), 0U);
  if (!ok) {
    const DWORD err = GetLastError();
    fs::remove_all(tmp, ec);
    if (err == ERROR_PRIVILEGE_NOT_HELD) {
      BC_SKIP("Windows file symlink requires Developer Mode or SeCreateSymbolicLinkPrivilege");
    }
    BC_SKIP("Windows CreateSymbolicLinkW unavailable in this environment");
  }
  auto adapter = create_os_fs_adapter();
  Report rep = run_inspection({make_host_arg(link)}, *adapter);
  fs::remove_all(tmp, ec);
  BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Skipped));
  BC_ASSERT_EQ(rep.issues.size(), 1U);
  BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::SymlinkSkipped));
}
#endif

#ifndef _WIN32
BC_TEST("BC-R2 future timestamp remains readable and detects nanosecond changes") {
  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_timestamp_test_dir";
  std::error_code ec;
  fs::create_directory(tmp, ec);
  BC_ASSERT(!ec);
  const fs::path target = tmp / "future.txt";
  {
    std::ofstream f(target, std::ios::binary);
    f << "ok\n";
  }
  // 2400-01-01 UTC is valid on supported filesystems but exceeds int64 nanoseconds.
  constexpr std::int64_t seconds = 13569465600LL;
  constexpr long nanos = 123456789L;
  struct timespec times[2]{{static_cast<time_t>(seconds), nanos},
                          {static_cast<time_t>(seconds), nanos}};
  if (::utimensat(AT_FDCWD, target.c_str(), times, 0) != 0) {
    const int err = errno;
    fs::remove(target, ec);
    fs::remove(tmp, ec);
    if (err == EINVAL || err == EOVERFLOW || err == ENOTSUP) {
      BC_SKIP("filesystem cannot store year-2400 timestamps");
    }
    BC_ASSERT(false);
  }
  struct stat st{};
  BC_ASSERT_EQ(::stat(target.c_str(), &st), 0);
  if (st.st_mtim.tv_sec != seconds || st.st_mtim.tv_nsec != nanos) {
    fs::remove(target, ec);
    fs::remove(tmp, ec);
    BC_SKIP("filesystem clamps year-2400 timestamps or nanosecond precision");
  }
  auto adapter = create_os_fs_adapter();
  auto opened = adapter->open_regular_nofollow(make_host_arg(target));
  BC_ASSERT(!opened.issue_code.has_value() && opened.handle);
  const auto initial = opened.handle->initial_identity();
  const auto stable = opened.handle->recheck_identity();
  BC_ASSERT(stable.has_value() && initial.matches(*stable));
  times[0].tv_nsec = times[1].tv_nsec = nanos + 1L;
  BC_ASSERT_EQ(::utimensat(AT_FDCWD, target.c_str(), times, 0), 0);
  const auto changed = opened.handle->recheck_identity();
  BC_ASSERT(changed.has_value() && !initial.matches(*changed));
  opened.handle->close();
  const auto rep = run_inspection({make_host_arg(target)}, *adapter);
  fs::remove(target, ec);
  fs::remove(tmp, ec);
  BC_ASSERT_EQ(rep.exit_code, 0);
  BC_ASSERT_EQ(rep.files.size(), 1U);
  BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
  BC_ASSERT_EQ(rep.files[0].bytes_read, 3ULL);
}

BC_TEST("BC-T11b POSIX permission denied maps to access-denied") {
  if (::geteuid() == 0) {
    BC_SKIP("running as root; chmod 000 does not deny read access");
  }
  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_perm_test_dir";
  std::error_code ec;
  fs::remove_all(tmp, ec);
  fs::create_directories(tmp, ec);
  const fs::path denied = tmp / "secret.txt";
  {
    std::ofstream f(denied, std::ios::binary);
    f << "no read\n";
  }
  BC_ASSERT_EQ(::chmod(denied.c_str(), 0000), 0);
  auto adapter = create_os_fs_adapter();
  Report rep = run_inspection({make_host_arg(denied)}, *adapter);
  ::chmod(denied.c_str(), 0600);
  fs::remove_all(tmp, ec);

  BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Unreadable));
  BC_ASSERT_EQ(rep.issues.size(), 1U);
  BC_ASSERT_EQ(static_cast<int>(rep.issues[0].code), static_cast<int>(IssueCode::AccessDenied));
}

BC_TEST("BC-T11c POSIX execute-only 0111 parent directory remains traversable") {
  if (::geteuid() == 0) {
    BC_SKIP("running as root; chmod 0111 does not restrict directory read");
  }
  namespace fs = std::filesystem;
  const fs::path tmp = fs::temp_directory_path() / "bytecheck_xonly_test_dir";
  std::error_code ec;
  fs::remove_all(tmp, ec);
  const fs::path parent = tmp / "xonly";
  fs::create_directories(parent, ec);
  BC_ASSERT(!ec);
  const fs::path target = parent / "hello.txt";
  {
    std::ofstream f(target, std::ios::binary);
    f << "ok\n";
  }
  BC_ASSERT_EQ(::chmod(target.c_str(), 0644), 0);
  BC_ASSERT_EQ(::chmod(parent.c_str(), 0111), 0);
  auto adapter = create_os_fs_adapter();
  Report rep = run_inspection({make_host_arg(target)}, *adapter);
  ::chmod(parent.c_str(), 0755);
  fs::remove_all(tmp, ec);

  BC_ASSERT_EQ(rep.exit_code, 0);
  BC_ASSERT_EQ(rep.issues.size(), 0U);
  BC_ASSERT_EQ(static_cast<int>(rep.files[0].status), static_cast<int>(FileStatus::Scanned));
  BC_ASSERT_EQ(rep.files[0].bytes_read, 3ULL);
}
#endif

}  // namespace

int main() {
  return bctest::run_all("adapter_test");
}
