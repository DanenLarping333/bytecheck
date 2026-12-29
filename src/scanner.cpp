#include "scanner.hpp"

#include <algorithm>

namespace bytecheck {

namespace {

std::string format_code_point(std::uint32_t cp) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string digits;
  std::uint32_t v = cp;
  while (v > 0) {
    digits.push_back(kHex[v & 0xFU]);
    v >>= 4U;
  }
  while (digits.size() < 4U) {
    digits.push_back('0');
  }
  std::reverse(digits.begin(), digits.end());
  return "U+" + digits;
}

bool is_valid_utf8_cont(std::uint8_t lead, std::size_t index, std::uint8_t b) noexcept {
  if (index == 1U) {
    if (lead == 0xE0U) return b >= 0xA0U && b <= 0xBFU;
    if (lead == 0xEDU) return b >= 0x80U && b <= 0x9FU;
    if (lead == 0xF0U) return b >= 0x90U && b <= 0xBFU;
    if (lead == 0xF4U) return b >= 0x80U && b <= 0x8FU;
  }
  return b >= 0x80U && b <= 0xBFU;
}

std::uint32_t decode_valid_utf8(const std::array<std::uint8_t, 4>& buf, std::size_t len) noexcept {
  if (len == 2U) {
    return (static_cast<std::uint32_t>(buf[0] & 0x1FU) << 6U) |
           static_cast<std::uint32_t>(buf[1] & 0x3FU);
  }
  if (len == 3U) {
    return (static_cast<std::uint32_t>(buf[0] & 0x0FU) << 12U) |
           (static_cast<std::uint32_t>(buf[1] & 0x3FU) << 6U) |
           static_cast<std::uint32_t>(buf[2] & 0x3FU);
  }
  if (len == 4U) {
    return (static_cast<std::uint32_t>(buf[0] & 0x07U) << 18U) |
           (static_cast<std::uint32_t>(buf[1] & 0x3FU) << 12U) |
           (static_cast<std::uint32_t>(buf[2] & 0x3FU) << 6U) |
           static_cast<std::uint32_t>(buf[3] & 0x3FU);
  }
  return static_cast<std::uint32_t>(buf[0]);
}

}  // namespace

ByteScanner::ByteScanner(std::size_t remaining_finding_quota)
    : remaining_quota_(remaining_finding_quota) {}

bool ByteScanner::feed(std::span<const std::uint8_t> bytes) {
  if (stopped()) {
    return false;
  }
  for (std::uint8_t b : bytes) {
    if (!bom_decided_) {
      header_buf_[header_len_++] = b;
      if (header_len_ == 4U) {
        decide_bom(false);
        if (stopped()) {
          return false;
        }
      }
      continue;
    }
    const std::uint64_t offset = logical_offset_++;
    process_content_byte(b, offset);
    if (stopped()) {
      return false;
    }
  }
  return !stopped();
}

void ByteScanner::decide_bom(bool /*at_eof*/) {
  bom_decided_ = true;

  // Longest-first BOM detection
  if (header_len_ >= 4U && header_buf_[0] == 0xFFU && header_buf_[1] == 0xFEU &&
      header_buf_[2] == 0x00U && header_buf_[3] == 0x00U) {
    encoding_ = Encoding::Utf32Le;
    bom_ = BomKind::Utf32Le;
    stop_reason_ = ScanStopReason::UnsupportedEncoding;
    stop_byte_offset_ = 0U;
    findings_.clear();
    return;
  }
  if (header_len_ >= 4U && header_buf_[0] == 0x00U && header_buf_[1] == 0x00U &&
      header_buf_[2] == 0xFEU && header_buf_[3] == 0xFFU) {
    encoding_ = Encoding::Utf32Be;
    bom_ = BomKind::Utf32Be;
    stop_reason_ = ScanStopReason::UnsupportedEncoding;
    stop_byte_offset_ = 0U;
    findings_.clear();
    return;
  }
  if (header_len_ >= 3U && header_buf_[0] == 0xEFU && header_buf_[1] == 0xBBU &&
      header_buf_[2] == 0xBFU) {
    encoding_ = Encoding::Utf8;
    bom_ = BomKind::Utf8;
    logical_offset_ = 3U;
    if (!emit_finding(RuleId::EncodingUtf8Bom, ReviewLevel::Notice, 0U, 3U)) {
      return;
    }
    for (std::size_t i = 3U; i < header_len_; ++i) {
      const std::uint64_t offset = logical_offset_++;
      process_content_byte(header_buf_[i], offset);
      if (stopped()) {
        return;
      }
    }
    return;
  }
  if (header_len_ >= 2U && header_buf_[0] == 0xFFU && header_buf_[1] == 0xFEU) {
    encoding_ = Encoding::Utf16Le;
    bom_ = BomKind::Utf16Le;
    stop_reason_ = ScanStopReason::UnsupportedEncoding;
    stop_byte_offset_ = 0U;
    findings_.clear();
    return;
  }
  if (header_len_ >= 2U && header_buf_[0] == 0xFEU && header_buf_[1] == 0xFFU) {
    encoding_ = Encoding::Utf16Be;
    bom_ = BomKind::Utf16Be;
    stop_reason_ = ScanStopReason::UnsupportedEncoding;
    stop_byte_offset_ = 0U;
    findings_.clear();
    return;
  }

  // No recognized BOM -> UTF-8 analysis path
  encoding_ = Encoding::Utf8;
  bom_ = BomKind::None;
  logical_offset_ = 0U;
  for (std::size_t i = 0U; i < header_len_; ++i) {
    const std::uint64_t offset = logical_offset_++;
    process_content_byte(header_buf_[i], offset);
    if (stopped()) {
      return;
    }
  }
}

bool ByteScanner::emit_finding(RuleId rule, ReviewLevel level, std::uint64_t offset,
                               std::uint64_t length, std::optional<std::string> code_point,
                               std::optional<MarkerClass> marker_class) {
  if (findings_.size() >= remaining_quota_) {
    stop_reason_ = ScanStopReason::FindingLimit;
    stop_byte_offset_ = offset;
    findings_.clear();
    return false;
  }
  FindingRecord rec;
  rec.rule_id = rule;
  rec.review_level = level;
  rec.byte_offset = offset;
  rec.byte_length = length;
  rec.code_point = std::move(code_point);
  rec.marker_class = marker_class;
  findings_.push_back(std::move(rec));
  return true;
}

void ByteScanner::record_newline(int category, std::uint64_t offset, std::uint64_t length) {
  if (category == 1) {
    ++nl_counts_.lf;
  } else if (category == 2) {
    ++nl_counts_.crlf;
  } else if (category == 3) {
    ++nl_counts_.cr;
  }
  if (first_nl_cat_ == 0) {
    first_nl_cat_ = category;
  } else if (first_nl_cat_ != category && !mixed_emitted_) {
    mixed_emitted_ = true;
    emit_finding(RuleId::TextMixedNewlines, ReviewLevel::ReviewRequired, offset, length);
  }
}

void ByteScanner::check_marker(std::uint32_t cp, std::uint64_t offset, std::uint64_t length) {
  // bidi-control: U+202A..U+202E, U+2066..U+2069
  if ((cp >= 0x202AU && cp <= 0x202EU) || (cp >= 0x2066U && cp <= 0x2069U)) {
    emit_finding(RuleId::TextDirectionalMarker, ReviewLevel::ReviewRequired, offset, length,
                 format_code_point(cp), MarkerClass::BidiControl);
    return;
  }
  // invisible-format: U+200B, U+2060, U+FEFF (non-initial BOM)
  if (cp == 0x200BU || cp == 0x2060U || cp == 0xFEFFU) {
    emit_finding(RuleId::TextInvisibleMarker, ReviewLevel::ReviewRequired, offset, length,
                 format_code_point(cp), MarkerClass::InvisibleFormat);
    return;
  }
  // joiner: U+200C, U+200D
  if (cp == 0x200CU || cp == 0x200DU) {
    emit_finding(RuleId::TextInvisibleMarker, ReviewLevel::Notice, offset, length,
                 format_code_point(cp), MarkerClass::Joiner);
    return;
  }
  // invisible-tag (UCD 16.0.0 allocated): U+E0001, U+E0020..U+E007F
  if (cp == 0xE0001U || (cp >= 0xE0020U && cp <= 0xE007FU)) {
    emit_finding(RuleId::TextInvisibleMarker, ReviewLevel::ReviewRequired, offset, length,
                 format_code_point(cp), MarkerClass::InvisibleTag);
    return;
  }
}

void ByteScanner::flush_pending_utf8() {
  if (utf8_len_ > 0U) {
    const std::uint64_t start = utf8_start_offset_;
    const std::uint64_t len = static_cast<std::uint64_t>(utf8_len_);
    utf8_len_ = 0U;
    utf8_expected_ = 0U;
    emit_finding(RuleId::EncodingInvalidUtf8, ReviewLevel::ReviewRequired, start, len);
  }
}

void ByteScanner::process_content_byte(std::uint8_t b, std::uint64_t offset) {
  // NUL on the currently processed byte takes priority over pending invalid UTF-8
  // or pending CR triggered by this byte.
  if (b == 0x00U) {
    stop_reason_ = ScanStopReason::NulBytePresent;
    stop_byte_offset_ = offset;
    findings_.clear();
    return;
  }

  if (utf8_len_ > 0U) {
    if (is_valid_utf8_cont(utf8_buf_[0], utf8_len_, b)) {
      utf8_buf_[utf8_len_++] = b;
      has_content_ = true;
      last_content_byte_ = b;
      if (utf8_len_ == utf8_expected_) {
        const std::uint32_t cp = decode_valid_utf8(utf8_buf_, utf8_expected_);
        const std::uint64_t start = utf8_start_offset_;
        const std::uint64_t len = static_cast<std::uint64_t>(utf8_expected_);
        utf8_len_ = 0U;
        utf8_expected_ = 0U;
        check_marker(cp, start, len);
      }
      return;
    }
    // Emit maximal subpart for the pending ill-formed prefix, then re-evaluate b.
    flush_pending_utf8();
    if (stopped()) {
      return;
    }
  }

  if (pending_cr_) {
    pending_cr_ = false;
    if (b == 0x0AU) {
      has_content_ = true;
      last_content_byte_ = b;
      record_newline(2, pending_cr_offset_, 2U);
      return;
    }
    record_newline(3, pending_cr_offset_, 1U);
    if (stopped()) {
      return;
    }
  }

  has_content_ = true;
  last_content_byte_ = b;

  if (b == 0x0DU) {
    pending_cr_ = true;
    pending_cr_offset_ = offset;
    return;
  }
  if (b == 0x0AU) {
    record_newline(1, offset, 1U);
    return;
  }
  if (b < 0x80U) {
    return;
  }
  if (b >= 0xC2U && b <= 0xDFU) {
    utf8_buf_[0] = b;
    utf8_len_ = 1U;
    utf8_expected_ = 2U;
    utf8_start_offset_ = offset;
    return;
  }
  if (b >= 0xE0U && b <= 0xEFU) {
    utf8_buf_[0] = b;
    utf8_len_ = 1U;
    utf8_expected_ = 3U;
    utf8_start_offset_ = offset;
    return;
  }
  if (b >= 0xF0U && b <= 0xF4U) {
    utf8_buf_[0] = b;
    utf8_len_ = 1U;
    utf8_expected_ = 4U;
    utf8_start_offset_ = offset;
    return;
  }

  // Standalone invalid byte (0x80..0xC1, 0xF5..0xFF): maximal subpart of length 1.
  emit_finding(RuleId::EncodingInvalidUtf8, ReviewLevel::ReviewRequired, offset, 1U);
}

StreamScanResult ByteScanner::finish() {
  if (!stopped() && !bom_decided_) {
    decide_bom(true);
  }
  if (!stopped()) {
    flush_pending_utf8();
  }
  if (!stopped() && pending_cr_) {
    pending_cr_ = false;
    record_newline(3, pending_cr_offset_, 1U);
  }

  StreamScanResult res;
  res.stop_reason = stop_reason_;
  res.encoding = encoding_;
  res.bom = bom_;
  res.stop_byte_offset = stop_byte_offset_;

  if (stop_reason_ == ScanStopReason::None) {
    res.newline_counts = nl_counts_;
    if (has_content_) {
      res.ends_with_newline = (last_content_byte_ == 0x0AU || last_content_byte_ == 0x0DU);
    } else {
      res.ends_with_newline = std::nullopt;
    }
    res.provisional_findings = std::move(findings_);
  } else {
    res.newline_counts = std::nullopt;
    res.ends_with_newline = std::nullopt;
    res.provisional_findings.clear();
  }
  return res;
}

}  // namespace bytecheck
