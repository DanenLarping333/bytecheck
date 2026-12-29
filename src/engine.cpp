#include "engine.hpp"
#include "scanner.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <tuple>
#include <vector>

namespace bytecheck {

namespace {

bool is_empty_arg(const NativeArg& arg) noexcept {
  return arg.is_windows ? arg.utf16_units.empty() : arg.raw_bytes.empty();
}

bool equals_ascii(const NativeArg& arg, std::string_view lit) noexcept {
  if (arg.is_windows) {
    if (arg.utf16_units.size() != lit.size()) return false;
    for (std::size_t i = 0U; i < lit.size(); ++i) {
      if (arg.utf16_units[i] != static_cast<char16_t>(static_cast<unsigned char>(lit[i]))) {
        return false;
      }
    }
    return true;
  }
  return arg.raw_bytes == lit;
}

bool starts_with_dash(const NativeArg& arg) noexcept {
  if (arg.is_windows) {
    return !arg.utf16_units.empty() && arg.utf16_units[0] == u'-';
  }
  return !arg.raw_bytes.empty() && arg.raw_bytes[0] == '-';
}

FileStatus status_for_open_issue(IssueCode c) noexcept {
  switch (c) {
    case IssueCode::SymlinkSkipped:
    case IssueCode::NonRegularEntry:
    case IssueCode::DeviceNameSkipped:
    case IssueCode::NetworkPathSkipped:
    case IssueCode::UnsupportedPathEncoding:
    case IssueCode::PathLengthLimit:
    case IssueCode::UnsupportedPathForm:
      return FileStatus::Skipped;
    case IssueCode::FileTooLarge:
    case IssueCode::TotalReadLimit:
    case IssueCode::FindingLimit:
      return FileStatus::Limited;
    case IssueCode::UnsupportedEncoding:
    case IssueCode::NulBytePresent:
      return FileStatus::Unsupported;
    default:
      return FileStatus::Unreadable;
  }
}

IssueRecord make_file_issue(std::size_t idx, const std::string& input_id,
                            const std::string& file_id, IssueCode code,
                            std::optional<std::uint64_t> offset = std::nullopt) {
  IssueRecord iss;
  iss.input_index = idx;
  iss.input_id = input_id;
  iss.file_id = file_id;
  iss.code = code;
  iss.byte_offset = offset;
  iss.message = std::string(issue_message(code));
  return iss;
}

IssueRecord make_global_issue(IssueCode code) {
  IssueRecord iss;
  iss.code = code;
  iss.message = std::string(issue_message(code));
  return iss;
}

}  // namespace

CliParseResult parse_cli_args(const std::vector<NativeArg>& args) {
  CliParseResult res;
  if (args.empty()) {
    res.valid = false;
    return res;
  }
  if (args.size() == 1U) {
    if (equals_ascii(args[0], "--help")) {
      res.show_help = true;
      res.valid = true;
      return res;
    }
    if (equals_ascii(args[0], "--version")) {
      res.show_version = true;
      res.valid = true;
      return res;
    }
  }

  bool end_of_options = false;
  for (const auto& arg : args) {
    if (is_empty_arg(arg)) {
      res.valid = false;
      res.file_args.clear();
      return res;
    }
    if (!end_of_options) {
      if (equals_ascii(arg, "--")) {
        end_of_options = true;
        continue;
      }
      if (equals_ascii(arg, "--json")) {
        if (res.json_mode) {
          res.valid = false;
          res.file_args.clear();
          return res;
        }
        res.json_mode = true;
        continue;
      }
      if (starts_with_dash(arg)) {
        res.valid = false;
        res.file_args.clear();
        return res;
      }
    }
    res.file_args.push_back(arg);
  }

  res.valid = !res.file_args.empty();
  return res;
}

Report make_fatal_report(FatalCode code) {
  Report rep;
  rep.coverage.complete = false;
  rep.coverage.reason_codes = {std::string(to_string(code))};
  rep.coverage.exclusions = default_exclusions();
  rep.fatal_error = FatalErrorRecord{
    code,
    std::string(fatal_stage(code)),
    std::string(fatal_message(code)),
  };
  rep.exit_code = 3;
  return rep;
}

Report run_inspection(const std::vector<NativeArg>& file_args,
                      FsAdapter& adapter,
                      const Limits& limits) {
  Report rep;
  const std::size_t total_inputs = file_args.size();
  const std::size_t accepted_count = std::min(total_inputs, limits.max_accepted_inputs);
  const std::size_t omitted_count = total_inputs - accepted_count;

  rep.inputs.reserve(accepted_count);
  rep.files.reserve(accepted_count);

  std::uint64_t remaining_budget = limits.max_total_bytes;
  bool total_budget_exhausted = false;
  bool global_finding_limit_hit = false;
  std::vector<std::size_t> finding_limit_affected;

  std::vector<FindingRecord> committed_findings;
  std::vector<IssueRecord> issues;

  const std::size_t chunk_size = std::max<std::size_t>(1U, limits.read_chunk_bytes);
  std::vector<std::uint8_t> read_buf(chunk_size);

  for (std::size_t idx = 0U; idx < accepted_count; ++idx) {
    const NativeArg& arg = file_args[idx];
    const std::string in_id = "in" + std::to_string(idx + 1U);
    const std::string f_id = "f" + std::to_string(idx + 1U);

    InputRecord in_rec;
    in_rec.id = in_id;
    in_rec.input_index = idx;
    in_rec.path = extract_bounded_label(arg, limits.max_path_units);
    in_rec.file_id = f_id;
    rep.inputs.push_back(std::move(in_rec));

    FileRecord f_rec;
    f_rec.id = f_id;
    f_rec.input_id = in_id;
    f_rec.status = FileStatus::Unreadable;
    f_rec.encoding = Encoding::Unknown;
    f_rec.bom = BomKind::Unknown;
    f_rec.bytes_read = 0U;

    // 1. If global finding-limit already stopped invocation
    if (global_finding_limit_hit) {
      f_rec.status = FileStatus::Limited;
      finding_limit_affected.push_back(idx);
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 2. Inter-input budget-0 guard BEFORE lexical path checks or OS probe
    if (remaining_budget == 0U || total_budget_exhausted) {
      total_budget_exhausted = true;
      f_rec.status = FileStatus::Limited;
      issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::TotalReadLimit));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 3. Lexical path checks
    PathCheckResult path_res = classify_path(arg, limits.max_path_units);
    if (!path_res.ok) {
      const IssueCode code = path_res.issue_code.value_or(IssueCode::UnsupportedPathForm);
      f_rec.status = FileStatus::Skipped;
      issues.push_back(make_file_issue(idx, in_id, f_id, code));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 4. Open regular file with no-follow
    OpenResult open_res = adapter.open_regular_nofollow(arg);
    if (open_res.issue_code.has_value() || !open_res.handle) {
      const IssueCode code = open_res.issue_code.value_or(IssueCode::ReadFailed);
      f_rec.status = status_for_open_issue(code);
      issues.push_back(make_file_issue(idx, in_id, f_id, code));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    FileHandle& handle = *open_res.handle;
    const FileIdentity init_id = handle.initial_identity();

    // 5. Preflight per-file size limit (does not stop subsequent files)
    if (init_id.size > limits.max_file_bytes) {
      handle.close();
      f_rec.status = FileStatus::Limited;
      issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::FileTooLarge));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 6. Size-0 metadata requires max 1-byte EOF probe on same handle within remaining budget
    if (init_id.size == 0U) {
      std::array<std::uint8_t, 1> probe_buf{};
      const ReadResult pr = handle.read_some(probe_buf);
      if (pr.status == ReadStatus::Ok && pr.bytes_read > 0U) {
        f_rec.bytes_read = pr.bytes_read;
        remaining_budget = (remaining_budget >= pr.bytes_read) ? (remaining_budget - pr.bytes_read) : 0U;
        handle.close();
        f_rec.status = FileStatus::Unreadable;
        f_rec.encoding = Encoding::Unknown;
        f_rec.bom = BomKind::Unknown;
        issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::FilesystemChanged));
        rep.files.push_back(std::move(f_rec));
        continue;
      }
      if (pr.status == ReadStatus::AccessDenied || pr.status == ReadStatus::ReadFailed) {
        handle.close();
        f_rec.status = FileStatus::Unreadable;
        issues.push_back(make_file_issue(
            idx, in_id, f_id,
            pr.status == ReadStatus::AccessDenied ? IssueCode::AccessDenied : IssueCode::ReadFailed));
        rep.files.push_back(std::move(f_rec));
        continue;
      }
      // Probe returned Eof: recheck metadata before accepting empty scanned
      const auto recheck = handle.recheck_identity();
      handle.close();
      if (!recheck.has_value() || !init_id.matches(*recheck)) {
        f_rec.status = FileStatus::Unreadable;
        issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::FilesystemChanged));
        rep.files.push_back(std::move(f_rec));
        continue;
      }
      f_rec.status = FileStatus::Scanned;
      f_rec.encoding = Encoding::Utf8;
      f_rec.bom = BomKind::None;
      f_rec.bytes_read = 0U;
      f_rec.newline_counts = NewlineCounts{0U, 0U, 0U};
      f_rec.ends_with_newline = std::nullopt;
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 7. Positive initial size: preflight total budget check
    if (init_id.size > remaining_budget) {
      handle.close();
      total_budget_exhausted = true;
      f_rec.status = FileStatus::Limited;
      issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::TotalReadLimit));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // 8. Stream read up to initial size within budget
    const std::size_t quota_left = (limits.max_findings >= committed_findings.size())
                                       ? (limits.max_findings - committed_findings.size())
                                       : 0U;
    ByteScanner scanner(quota_left);
    std::optional<IssueCode> io_issue;

    while (f_rec.bytes_read < init_id.size) {
      if (remaining_budget == 0U) {
        total_budget_exhausted = true;
        io_issue = IssueCode::TotalReadLimit;
        break;
      }
      const std::uint64_t left_in_file = init_id.size - f_rec.bytes_read;
      const std::uint64_t cap_u64 = std::min<std::uint64_t>(
          static_cast<std::uint64_t>(read_buf.size()),
          std::min<std::uint64_t>(left_in_file, remaining_budget));
      const std::size_t to_read = static_cast<std::size_t>(cap_u64);

      const ReadResult rr = handle.read_some(std::span<std::uint8_t>(read_buf.data(), to_read));
      if (rr.status == ReadStatus::AccessDenied) {
        io_issue = IssueCode::AccessDenied;
        break;
      }
      if (rr.status == ReadStatus::ReadFailed) {
        io_issue = IssueCode::ReadFailed;
        break;
      }
      if (rr.status == ReadStatus::Eof) {
        // Early EOF before initial size
        io_issue = IssueCode::FilesystemChanged;
        break;
      }
      if (rr.bytes_read == 0U) {
        io_issue = IssueCode::ReadFailed;
        break;
      }
      f_rec.bytes_read += rr.bytes_read;
      remaining_budget = (remaining_budget >= rr.bytes_read) ? (remaining_budget - rr.bytes_read) : 0U;

      if (!scanner.feed(std::span<const std::uint8_t>(read_buf.data(), rr.bytes_read))) {
        break;
      }
    }

    if (io_issue.has_value()) {
      handle.close();
      if (*io_issue == IssueCode::FilesystemChanged) {
        f_rec.status = FileStatus::Unreadable;
        f_rec.encoding = Encoding::Unknown;
        f_rec.bom = BomKind::Unknown;
      } else if (*io_issue == IssueCode::TotalReadLimit) {
        f_rec.status = FileStatus::Limited;
        f_rec.encoding = scanner.encoding();
        f_rec.bom = scanner.bom();
      } else {
        f_rec.status = FileStatus::Unreadable;
        f_rec.encoding = scanner.encoding();
        f_rec.bom = scanner.bom();
      }
      issues.push_back(make_file_issue(idx, in_id, f_id, *io_issue));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    StreamScanResult scan_res = scanner.finish();

    // Global finding-limit stops immediately WITHOUT final metadata recheck
    if (scan_res.stop_reason == ScanStopReason::FindingLimit) {
      handle.close();
      global_finding_limit_hit = true;
      f_rec.status = FileStatus::Limited;
      f_rec.encoding = scan_res.encoding;
      f_rec.bom = scan_res.bom;
      finding_limit_affected.push_back(idx);
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    // Normal complete or non-global early stop: mandatory final metadata recheck
    const auto recheck = handle.recheck_identity();
    handle.close();
    if (!recheck.has_value() || !init_id.matches(*recheck)) {
      f_rec.status = FileStatus::Unreadable;
      f_rec.encoding = Encoding::Unknown;
      f_rec.bom = BomKind::Unknown;
      issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::FilesystemChanged));
      rep.files.push_back(std::move(f_rec));
      continue;
    }

    f_rec.encoding = scan_res.encoding;
    f_rec.bom = scan_res.bom;

    if (scan_res.stop_reason == ScanStopReason::UnsupportedEncoding) {
      f_rec.status = FileStatus::Unsupported;
      issues.push_back(make_file_issue(idx, in_id, f_id, IssueCode::UnsupportedEncoding));
    } else if (scan_res.stop_reason == ScanStopReason::NulBytePresent) {
      f_rec.status = FileStatus::Unsupported;
      issues.push_back(
          make_file_issue(idx, in_id, f_id, IssueCode::NulBytePresent, scan_res.stop_byte_offset));
    } else {
      f_rec.status = FileStatus::Scanned;
      f_rec.newline_counts = scan_res.newline_counts;
      f_rec.ends_with_newline = scan_res.ends_with_newline;
      for (auto& fn : scan_res.provisional_findings) {
        fn.input_index = idx;
        fn.file_id = f_id;
        committed_findings.push_back(std::move(fn));
      }
    }
    rep.files.push_back(std::move(f_rec));
  }

  // Add global issues if triggered
  if (omitted_count > 0U) {
    issues.push_back(make_global_issue(IssueCode::InputCountLimit));
  }
  if (global_finding_limit_hit) {
    issues.push_back(make_global_issue(IssueCode::FindingLimit));
  }

  // Canonical sort for findings: (input_index, byte_offset, rule_id)
  std::sort(committed_findings.begin(), committed_findings.end(),
            [](const FindingRecord& a, const FindingRecord& b) {
              return std::make_tuple(a.input_index, a.byte_offset, to_string(a.rule_id)) <
                     std::make_tuple(b.input_index, b.byte_offset, to_string(b.rule_id));
            });
  for (std::size_t i = 0U; i < committed_findings.size(); ++i) {
    committed_findings[i].id = "fn" + std::to_string(i + 1U);
  }
  rep.findings = std::move(committed_findings);

  // Canonical sort for issues: per-file by (input_index, code), global last by code
  std::sort(issues.begin(), issues.end(), [](const IssueRecord& a, const IssueRecord& b) {
    const bool a_glob = !a.input_index.has_value();
    const bool b_glob = !b.input_index.has_value();
    if (a_glob != b_glob) return !a_glob;
    if (!a_glob) {
      return std::make_tuple(*a.input_index, to_string(a.code)) <
             std::make_tuple(*b.input_index, to_string(b.code));
    }
    return to_string(a.code) < to_string(b.code);
  });

  std::string finding_limit_issue_id;
  for (std::size_t i = 0U; i < issues.size(); ++i) {
    issues[i].id = "i" + std::to_string(i + 1U);
    if (issues[i].input_index.has_value()) {
      rep.files[*issues[i].input_index].issue_ids.push_back(issues[i].id);
    } else if (issues[i].code == IssueCode::FindingLimit) {
      finding_limit_issue_id = issues[i].id;
    }
  }
  if (!finding_limit_issue_id.empty()) {
    for (std::size_t idx : finding_limit_affected) {
      rep.files[idx].issue_ids.push_back(finding_limit_issue_id);
    }
  }
  rep.issues = std::move(issues);

  // Coverage
  rep.coverage.exclusions = default_exclusions();
  for (const auto& iss : rep.issues) {
    rep.coverage.reason_codes.push_back(std::string(to_string(iss.code)));
  }
  std::sort(rep.coverage.reason_codes.begin(), rep.coverage.reason_codes.end());
  rep.coverage.reason_codes.erase(
      std::unique(rep.coverage.reason_codes.begin(), rep.coverage.reason_codes.end()),
      rep.coverage.reason_codes.end());
  rep.coverage.complete = rep.issues.empty() && !rep.fatal_error.has_value();

  // Summary
  rep.summary.input_count = static_cast<std::uint64_t>(total_inputs);
  rep.summary.accepted_input_count = static_cast<std::uint64_t>(accepted_count);
  rep.summary.omitted_input_count = static_cast<std::uint64_t>(omitted_count);
  for (const auto& f : rep.files) {
    if (f.status == FileStatus::Scanned) {
      ++rep.summary.files_scanned;
    } else {
      ++rep.summary.files_incomplete;
    }
    rep.summary.bytes_read += f.bytes_read;
  }
  rep.summary.finding_count = static_cast<std::uint64_t>(rep.findings.size());
  for (const auto& fn : rep.findings) {
    if (fn.review_level == ReviewLevel::ReviewRequired) {
      ++rep.summary.review_required_count;
    }
  }
  rep.summary.issue_count = static_cast<std::uint64_t>(rep.issues.size());

  // Exit precedence: 3 > 2 > 1 > 0
  if (!rep.coverage.complete) {
    rep.exit_code = 2;
  } else if (rep.summary.review_required_count > 0U) {
    rep.exit_code = 1;
  } else {
    rep.exit_code = 0;
  }
  return rep;
}

}  // namespace bytecheck
