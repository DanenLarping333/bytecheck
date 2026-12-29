#ifndef BYTECHECK_SCANNER_HPP
#define BYTECHECK_SCANNER_HPP

#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace bytecheck {

enum class ScanStopReason {
  None,
  UnsupportedEncoding,
  NulBytePresent,
  FindingLimit
};

struct StreamScanResult {
  ScanStopReason stop_reason = ScanStopReason::None;
  Encoding encoding = Encoding::Unknown;
  BomKind bom = BomKind::Unknown;
  std::optional<NewlineCounts> newline_counts;
  std::optional<bool> ends_with_newline;
  std::optional<std::uint64_t> stop_byte_offset;
  std::vector<FindingRecord> provisional_findings;
};

class ByteScanner {
 public:
  explicit ByteScanner(std::size_t remaining_finding_quota = kDefaultMaxFindings);

  // Feed next chunk of raw bytes. Returns true while active, false once stopped early.
  bool feed(std::span<const std::uint8_t> bytes);

  // Finalize at logical EOF (flushes short BOM prefix, pending UTF-8, pending CR).
  StreamScanResult finish();

  bool stopped() const noexcept { return stop_reason_ != ScanStopReason::None; }
  ScanStopReason stop_reason() const noexcept { return stop_reason_; }
  Encoding encoding() const noexcept { return encoding_; }
  BomKind bom() const noexcept { return bom_; }
  std::optional<std::uint64_t> stop_byte_offset() const noexcept { return stop_byte_offset_; }

 private:
  void decide_bom(bool at_eof);
  void process_content_byte(std::uint8_t b, std::uint64_t offset);
  bool emit_finding(RuleId rule, ReviewLevel level, std::uint64_t offset, std::uint64_t length,
                    std::optional<std::string> code_point = std::nullopt,
                    std::optional<MarkerClass> marker_class = std::nullopt);
  void record_newline(int category, std::uint64_t offset, std::uint64_t length);
  void check_marker(std::uint32_t cp, std::uint64_t offset, std::uint64_t length);
  void flush_pending_utf8();

  std::size_t remaining_quota_ = kDefaultMaxFindings;
  ScanStopReason stop_reason_ = ScanStopReason::None;
  std::optional<std::uint64_t> stop_byte_offset_;

  bool bom_decided_ = false;
  std::array<std::uint8_t, 4> header_buf_{};
  std::size_t header_len_ = 0;

  Encoding encoding_ = Encoding::Unknown;
  BomKind bom_ = BomKind::Unknown;

  std::uint64_t logical_offset_ = 0;
  bool has_content_ = false;
  std::uint8_t last_content_byte_ = 0;

  // UTF-8 maximal-subpart streaming carry
  std::array<std::uint8_t, 4> utf8_buf_{};
  std::size_t utf8_len_ = 0;
  std::size_t utf8_expected_ = 0;
  std::uint64_t utf8_start_offset_ = 0;

  // Newline state
  NewlineCounts nl_counts_{};
  bool pending_cr_ = false;
  std::uint64_t pending_cr_offset_ = 0;
  int first_nl_cat_ = 0;  // 0=none, 1=lf, 2=crlf, 3=cr
  bool mixed_emitted_ = false;

  std::vector<FindingRecord> findings_;
};

}  // namespace bytecheck

#endif  // BYTECHECK_SCANNER_HPP
