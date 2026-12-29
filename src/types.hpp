#ifndef BYTECHECK_TYPES_HPP
#define BYTECHECK_TYPES_HPP

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bytecheck {

inline constexpr int kSchemaVersion = 1;
inline constexpr std::string_view kPolicyVersion = "0.1";
inline constexpr std::string_view kToolVersion = "0.1.0";

inline constexpr std::uint64_t kDefaultMaxFileBytes = 32ULL * 1024ULL * 1024ULL;
inline constexpr std::uint64_t kDefaultMaxTotalBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kDefaultMaxAcceptedInputs = 4096U;
inline constexpr std::size_t kDefaultMaxFindings = 10000U;
inline constexpr std::size_t kDefaultReadChunkBytes = 64U * 1024U;
inline constexpr std::size_t kDefaultMaxPathUnits = 4096U;

struct Limits {
  std::uint64_t max_file_bytes = kDefaultMaxFileBytes;
  std::uint64_t max_total_bytes = kDefaultMaxTotalBytes;
  std::size_t max_accepted_inputs = kDefaultMaxAcceptedInputs;
  std::size_t max_findings = kDefaultMaxFindings;
  std::size_t read_chunk_bytes = kDefaultReadChunkBytes;
  std::size_t max_path_units = kDefaultMaxPathUnits;
};

enum class FileStatus {
  Scanned,
  Unsupported,
  Unreadable,
  Skipped,
  Limited
};

enum class Encoding {
  Utf8,
  Utf16Le,
  Utf16Be,
  Utf32Le,
  Utf32Be,
  Unknown
};

enum class BomKind {
  None,
  Utf8,
  Utf16Le,
  Utf16Be,
  Utf32Le,
  Utf32Be,
  Unknown
};

enum class ReviewLevel {
  Notice,
  ReviewRequired
};

enum class RuleId {
  EncodingUtf8Bom,
  EncodingInvalidUtf8,
  TextMixedNewlines,
  TextDirectionalMarker,
  TextInvisibleMarker
};

enum class MarkerClass {
  BidiControl,
  InvisibleFormat,
  Joiner,
  InvisibleTag
};

enum class IssueCode {
  AccessDenied,
  ReadFailed,
  FilesystemChanged,
  FileTooLarge,
  TotalReadLimit,
  InputCountLimit,
  FindingLimit,
  UnsupportedEncoding,
  NulBytePresent,
  SymlinkSkipped,
  NonRegularEntry,
  DeviceNameSkipped,
  NetworkPathSkipped,
  UnsupportedPathEncoding,
  PathLengthLimit,
  UnsupportedPathForm
};

enum class FatalCode {
  InvalidArguments,
  InitializationFailed,
  InternalError
};

struct NewlineCounts {
  std::uint64_t lf = 0;
  std::uint64_t crlf = 0;
  std::uint64_t cr = 0;
};

struct InputRecord {
  std::string id;
  std::size_t input_index = 0;
  std::optional<std::string> path;
  std::string file_id;
};

struct FileRecord {
  std::string id;
  std::string input_id;
  FileStatus status = FileStatus::Unreadable;
  Encoding encoding = Encoding::Unknown;
  BomKind bom = BomKind::Unknown;
  std::uint64_t bytes_read = 0;
  std::optional<NewlineCounts> newline_counts;
  std::optional<bool> ends_with_newline;
  std::vector<std::string> issue_ids;
};

struct FindingRecord {
  std::string id;
  std::size_t input_index = 0;
  std::string file_id;
  RuleId rule_id = RuleId::EncodingInvalidUtf8;
  ReviewLevel review_level = ReviewLevel::ReviewRequired;
  std::uint64_t byte_offset = 0;
  std::uint64_t byte_length = 0;
  std::optional<std::string> code_point;
  std::optional<MarkerClass> marker_class;
};

struct IssueRecord {
  std::string id;
  std::optional<std::size_t> input_index;
  std::optional<std::string> input_id;
  std::optional<std::string> file_id;
  IssueCode code = IssueCode::ReadFailed;
  std::optional<std::uint64_t> byte_offset;
  std::string message;
};

struct FatalErrorRecord {
  FatalCode code = FatalCode::InternalError;
  std::string stage;
  std::string message;
};

struct CoverageRecord {
  bool complete = false;
  std::vector<std::string> reason_codes;
  std::vector<std::string> exclusions;
};

struct SummaryRecord {
  std::uint64_t input_count = 0;
  std::uint64_t accepted_input_count = 0;
  std::uint64_t omitted_input_count = 0;
  std::uint64_t files_scanned = 0;
  std::uint64_t files_incomplete = 0;
  std::uint64_t finding_count = 0;
  std::uint64_t review_required_count = 0;
  std::uint64_t issue_count = 0;
  std::uint64_t bytes_read = 0;
};

struct Report {
  int schema_version = kSchemaVersion;
  std::string policy_version = std::string(kPolicyVersion);
  std::string tool_version = std::string(kToolVersion);
  std::vector<InputRecord> inputs;
  std::vector<FileRecord> files;
  std::vector<FindingRecord> findings;
  std::vector<IssueRecord> issues;
  CoverageRecord coverage;
  SummaryRecord summary;
  std::optional<FatalErrorRecord> fatal_error;
  int exit_code = 3;
};

inline std::string_view to_string(FileStatus s) {
  switch (s) {
    case FileStatus::Scanned: return "scanned";
    case FileStatus::Unsupported: return "unsupported";
    case FileStatus::Unreadable: return "unreadable";
    case FileStatus::Skipped: return "skipped";
    case FileStatus::Limited: return "limited";
  }
  return "unreadable";
}

inline std::string_view to_string(Encoding e) {
  switch (e) {
    case Encoding::Utf8: return "utf8";
    case Encoding::Utf16Le: return "utf16le";
    case Encoding::Utf16Be: return "utf16be";
    case Encoding::Utf32Le: return "utf32le";
    case Encoding::Utf32Be: return "utf32be";
    case Encoding::Unknown: return "unknown";
  }
  return "unknown";
}

inline std::string_view to_string(BomKind b) {
  switch (b) {
    case BomKind::None: return "none";
    case BomKind::Utf8: return "utf8";
    case BomKind::Utf16Le: return "utf16le";
    case BomKind::Utf16Be: return "utf16be";
    case BomKind::Utf32Le: return "utf32le";
    case BomKind::Utf32Be: return "utf32be";
    case BomKind::Unknown: return "unknown";
  }
  return "unknown";
}

inline std::string_view to_string(ReviewLevel r) {
  switch (r) {
    case ReviewLevel::Notice: return "notice";
    case ReviewLevel::ReviewRequired: return "review-required";
  }
  return "review-required";
}

inline std::string_view to_string(RuleId r) {
  switch (r) {
    case RuleId::EncodingUtf8Bom: return "encoding.utf8-bom";
    case RuleId::EncodingInvalidUtf8: return "encoding.invalid-utf8";
    case RuleId::TextMixedNewlines: return "text.mixed-newlines";
    case RuleId::TextDirectionalMarker: return "text.directional-marker";
    case RuleId::TextInvisibleMarker: return "text.invisible-marker";
  }
  return "encoding.invalid-utf8";
}

inline std::string_view to_string(MarkerClass m) {
  switch (m) {
    case MarkerClass::BidiControl: return "bidi-control";
    case MarkerClass::InvisibleFormat: return "invisible-format";
    case MarkerClass::Joiner: return "joiner";
    case MarkerClass::InvisibleTag: return "invisible-tag";
  }
  return "invisible-format";
}

inline std::string_view to_string(IssueCode c) {
  switch (c) {
    case IssueCode::AccessDenied: return "access-denied";
    case IssueCode::ReadFailed: return "read-failed";
    case IssueCode::FilesystemChanged: return "filesystem-changed";
    case IssueCode::FileTooLarge: return "file-too-large";
    case IssueCode::TotalReadLimit: return "total-read-limit";
    case IssueCode::InputCountLimit: return "input-count-limit";
    case IssueCode::FindingLimit: return "finding-limit";
    case IssueCode::UnsupportedEncoding: return "unsupported-encoding";
    case IssueCode::NulBytePresent: return "nul-byte-present";
    case IssueCode::SymlinkSkipped: return "symlink-skipped";
    case IssueCode::NonRegularEntry: return "non-regular-entry";
    case IssueCode::DeviceNameSkipped: return "device-name-skipped";
    case IssueCode::NetworkPathSkipped: return "network-path-skipped";
    case IssueCode::UnsupportedPathEncoding: return "unsupported-path-encoding";
    case IssueCode::PathLengthLimit: return "path-length-limit";
    case IssueCode::UnsupportedPathForm: return "unsupported-path-form";
  }
  return "read-failed";
}

inline std::string_view issue_message(IssueCode c) {
  switch (c) {
    case IssueCode::AccessDenied: return "Access to the input was denied.";
    case IssueCode::ReadFailed: return "The input could not be read.";
    case IssueCode::FilesystemChanged: return "The input changed during inspection.";
    case IssueCode::FileTooLarge: return "The per-file size limit was exceeded.";
    case IssueCode::TotalReadLimit: return "The total read budget was exceeded.";
    case IssueCode::InputCountLimit: return "Additional input arguments were not inspected.";
    case IssueCode::FindingLimit: return "The finding limit stopped inspection.";
    case IssueCode::UnsupportedEncoding: return "The detected BOM selects an unsupported encoding.";
    case IssueCode::NulBytePresent: return "NUL is outside the supported text policy.";
    case IssueCode::SymlinkSkipped: return "A link or reparse point was not followed.";
    case IssueCode::NonRegularEntry: return "The input is not a supported regular file.";
    case IssueCode::DeviceNameSkipped: return "A reserved device path was not probed.";
    case IssueCode::NetworkPathSkipped: return "A network path spelling was not probed.";
    case IssueCode::UnsupportedPathEncoding: return "The input path cannot be represented losslessly.";
    case IssueCode::PathLengthLimit: return "The input path exceeds the product path limit.";
    case IssueCode::UnsupportedPathForm: return "The input path form is unsupported.";
  }
  return "The input could not be read.";
}

inline std::string_view to_string(FatalCode c) {
  switch (c) {
    case FatalCode::InvalidArguments: return "invalid-arguments";
    case FatalCode::InitializationFailed: return "initialization-failed";
    case FatalCode::InternalError: return "internal-error";
  }
  return "internal-error";
}

inline std::string_view fatal_stage(FatalCode c) {
  switch (c) {
    case FatalCode::InvalidArguments: return "arguments";
    case FatalCode::InitializationFailed: return "initialization";
    case FatalCode::InternalError: return "internal";
  }
  return "internal";
}

inline std::string_view fatal_message(FatalCode c) {
  switch (c) {
    case FatalCode::InvalidArguments: return "Invalid arguments. Use bytecheck --help.";
    case FatalCode::InitializationFailed: return "Inspection could not be initialized.";
    case FatalCode::InternalError: return "Inspection failed unexpectedly.";
  }
  return "Inspection failed unexpectedly.";
}

inline std::vector<std::string> default_exclusions() {
  return {
    "additional-encodings-analysis",
    "contextual-language-analysis",
    "directory-traversal",
    "normalization-and-transcoding",
    "other-unicode-markers",
    "unicode-confusables",
  };
}

}  // namespace bytecheck

#endif  // BYTECHECK_TYPES_HPP
