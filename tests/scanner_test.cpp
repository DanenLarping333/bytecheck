#include "scanner.hpp"
#include "test_framework.hpp"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

using namespace bytecheck;

namespace {

std::vector<std::uint8_t> bytes_of(std::initializer_list<int> vals) {
  std::vector<std::uint8_t> out;
  out.reserve(vals.size());
  for (int v : vals) out.push_back(static_cast<std::uint8_t>(v));
  return out;
}

std::vector<std::uint8_t> str_bytes(std::string_view s) {
  std::vector<std::uint8_t> out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c)));
  return out;
}

StreamScanResult scan_all(const std::vector<std::uint8_t>& data,
                          std::size_t chunk_size = 65536,
                          std::size_t quota = kDefaultMaxFindings) {
  ByteScanner s(quota);
  for (std::size_t i = 0; i < data.size(); i += chunk_size) {
    const std::size_t len = std::min(chunk_size, data.size() - i);
    if (!s.feed(std::span<const std::uint8_t>(data.data() + i, len))) {
      break;
    }
  }
  return s.finish();
}

void assert_results_equal(const StreamScanResult& a, const StreamScanResult& b) {
  BC_ASSERT_EQ(static_cast<int>(a.stop_reason), static_cast<int>(b.stop_reason));
  BC_ASSERT_EQ(static_cast<int>(a.encoding), static_cast<int>(b.encoding));
  BC_ASSERT_EQ(static_cast<int>(a.bom), static_cast<int>(b.bom));
  BC_ASSERT_EQ(a.newline_counts.has_value(), b.newline_counts.has_value());
  if (a.newline_counts.has_value()) {
    BC_ASSERT_EQ(a.newline_counts->lf, b.newline_counts->lf);
    BC_ASSERT_EQ(a.newline_counts->crlf, b.newline_counts->crlf);
    BC_ASSERT_EQ(a.newline_counts->cr, b.newline_counts->cr);
  }
  BC_ASSERT_EQ(a.ends_with_newline.has_value(), b.ends_with_newline.has_value());
  if (a.ends_with_newline.has_value()) {
    BC_ASSERT_EQ(*a.ends_with_newline, *b.ends_with_newline);
  }
  BC_ASSERT_EQ(a.stop_byte_offset.has_value(), b.stop_byte_offset.has_value());
  if (a.stop_byte_offset.has_value()) {
    BC_ASSERT_EQ(*a.stop_byte_offset, *b.stop_byte_offset);
  }
  BC_ASSERT_EQ(a.provisional_findings.size(), b.provisional_findings.size());
  for (std::size_t i = 0; i < a.provisional_findings.size(); ++i) {
    const auto& fa = a.provisional_findings[i];
    const auto& fb = b.provisional_findings[i];
    BC_ASSERT_EQ(static_cast<int>(fa.rule_id), static_cast<int>(fb.rule_id));
    BC_ASSERT_EQ(static_cast<int>(fa.review_level), static_cast<int>(fb.review_level));
    BC_ASSERT_EQ(fa.byte_offset, fb.byte_offset);
    BC_ASSERT_EQ(fa.byte_length, fb.byte_length);
    BC_ASSERT_EQ(fa.code_point.value_or(""), fb.code_point.value_or(""));
    BC_ASSERT_EQ(fa.marker_class.has_value(), fb.marker_class.has_value());
    if (fa.marker_class.has_value()) {
      BC_ASSERT_EQ(static_cast<int>(*fa.marker_class), static_cast<int>(*fb.marker_class));
    }
  }
}

void assert_all_single_splits_match(const std::vector<std::uint8_t>& data,
                                    std::size_t quota = kDefaultMaxFindings) {
  const auto full = scan_all(data, data.size() + 1, quota);
  for (std::size_t split = 0; split <= data.size(); ++split) {
    ByteScanner s(quota);
    bool cont = s.feed(std::span<const std::uint8_t>(data.data(), split));
    if (cont) {
      s.feed(std::span<const std::uint8_t>(data.data() + split, data.size() - split));
    }
    const auto r = s.finish();
    assert_results_equal(full, r);
  }
  for (std::size_t cs : {std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{4}, std::size_t{7}}) {
    assert_results_equal(full, scan_all(data, cs, quota));
  }
}

}  // namespace

// BC-T01: Empty, ASCII, valid 1/2/3/4-byte UTF-8, EOF without newline
BC_TEST("BC-T01 empty and basic ascii") {
  auto empty = scan_all({});
  BC_ASSERT_EQ(static_cast<int>(empty.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(static_cast<int>(empty.encoding), static_cast<int>(Encoding::Utf8));
  BC_ASSERT_EQ(static_cast<int>(empty.bom), static_cast<int>(BomKind::None));
  BC_ASSERT(empty.newline_counts.has_value());
  BC_ASSERT_EQ(empty.newline_counts->lf, 0ULL);
  BC_ASSERT_EQ(empty.newline_counts->crlf, 0ULL);
  BC_ASSERT_EQ(empty.newline_counts->cr, 0ULL);
  BC_ASSERT(!empty.ends_with_newline.has_value());
  BC_ASSERT_EQ(empty.provisional_findings.size(), 0U);

  auto no_nl = scan_all(str_bytes("hello"));
  BC_ASSERT(no_nl.ends_with_newline.has_value());
  BC_ASSERT_EQ(*no_nl.ends_with_newline, false);
  BC_ASSERT_EQ(no_nl.provisional_findings.size(), 0U);

  // 0x1A mid-file must not terminate binary scanning
  auto with_sub = scan_all(bytes_of({0x41, 0x1A, 0x42, 0x0A}));
  BC_ASSERT_EQ(static_cast<int>(with_sub.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(with_sub.newline_counts->lf, 1ULL);
  BC_ASSERT_EQ(*with_sub.ends_with_newline, true);
}

// BC-T02: BOM longest-first, BOM-only, FF FE 00, 00 00, EF BB BF 00, EF BB, repeated BOM
BC_TEST("BC-T02 BOM classification and edge prefixes") {
  // UTF-8 BOM only
  auto bom_only = scan_all(bytes_of({0xEF, 0xBB, 0xBF}));
  BC_ASSERT_EQ(static_cast<int>(bom_only.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(static_cast<int>(bom_only.encoding), static_cast<int>(Encoding::Utf8));
  BC_ASSERT_EQ(static_cast<int>(bom_only.bom), static_cast<int>(BomKind::Utf8));
  BC_ASSERT(!bom_only.ends_with_newline.has_value());
  BC_ASSERT_EQ(bom_only.provisional_findings.size(), 1U);
  BC_ASSERT_EQ(static_cast<int>(bom_only.provisional_findings[0].rule_id), static_cast<int>(RuleId::EncodingUtf8Bom));
  BC_ASSERT_EQ(static_cast<int>(bom_only.provisional_findings[0].review_level), static_cast<int>(ReviewLevel::Notice));
  BC_ASSERT_EQ(bom_only.provisional_findings[0].byte_offset, 0ULL);
  BC_ASSERT_EQ(bom_only.provisional_findings[0].byte_length, 3ULL);
  assert_all_single_splits_match(bytes_of({0xEF, 0xBB, 0xBF}));

  // UTF-32LE before UTF-16LE
  auto u32le = scan_all(bytes_of({0xFF, 0xFE, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00}));
  BC_ASSERT_EQ(static_cast<int>(u32le.stop_reason), static_cast<int>(ScanStopReason::UnsupportedEncoding));
  BC_ASSERT_EQ(static_cast<int>(u32le.encoding), static_cast<int>(Encoding::Utf32Le));
  BC_ASSERT_EQ(static_cast<int>(u32le.bom), static_cast<int>(BomKind::Utf32Le));
  assert_all_single_splits_match(bytes_of({0xFF, 0xFE, 0x00, 0x00}));

  // UTF-32BE
  auto u32be = scan_all(bytes_of({0x00, 0x00, 0xFE, 0xFF}));
  BC_ASSERT_EQ(static_cast<int>(u32be.stop_reason), static_cast<int>(ScanStopReason::UnsupportedEncoding));
  BC_ASSERT_EQ(static_cast<int>(u32be.encoding), static_cast<int>(Encoding::Utf32Be));
  BC_ASSERT_EQ(static_cast<int>(u32be.bom), static_cast<int>(BomKind::Utf32Be));

  // 3-byte FF FE 00 -> UTF-16LE unsupported, NOT UTF-32LE and NOT NUL
  auto fffe00 = scan_all(bytes_of({0xFF, 0xFE, 0x00}));
  BC_ASSERT_EQ(static_cast<int>(fffe00.stop_reason), static_cast<int>(ScanStopReason::UnsupportedEncoding));
  BC_ASSERT_EQ(static_cast<int>(fffe00.encoding), static_cast<int>(Encoding::Utf16Le));
  BC_ASSERT_EQ(static_cast<int>(fffe00.bom), static_cast<int>(BomKind::Utf16Le));
  assert_all_single_splits_match(bytes_of({0xFF, 0xFE, 0x00}));

  // UTF-16BE
  auto u16be = scan_all(bytes_of({0xFE, 0xFF, 0x00, 0x41}));
  BC_ASSERT_EQ(static_cast<int>(u16be.stop_reason), static_cast<int>(ScanStopReason::UnsupportedEncoding));
  BC_ASSERT_EQ(static_cast<int>(u16be.encoding), static_cast<int>(Encoding::Utf16Be));
  BC_ASSERT_EQ(static_cast<int>(u16be.bom), static_cast<int>(BomKind::Utf16Be));

  // 2-byte 00 00 -> incomplete UTF-32BE prefix -> UTF-8 path -> NUL at offset 0
  auto z00 = scan_all(bytes_of({0x00, 0x00}));
  BC_ASSERT_EQ(static_cast<int>(z00.stop_reason), static_cast<int>(ScanStopReason::NulBytePresent));
  BC_ASSERT_EQ(static_cast<int>(z00.encoding), static_cast<int>(Encoding::Utf8));
  BC_ASSERT_EQ(static_cast<int>(z00.bom), static_cast<int>(BomKind::None));
  BC_ASSERT_EQ(*z00.stop_byte_offset, 0ULL);

  // EF BB BF 00 -> keeps utf8/utf8 header facts, discards provisional notice, stops with NUL offset 3
  auto bom_nul = scan_all(bytes_of({0xEF, 0xBB, 0xBF, 0x00}));
  BC_ASSERT_EQ(static_cast<int>(bom_nul.stop_reason), static_cast<int>(ScanStopReason::NulBytePresent));
  BC_ASSERT_EQ(static_cast<int>(bom_nul.encoding), static_cast<int>(Encoding::Utf8));
  BC_ASSERT_EQ(static_cast<int>(bom_nul.bom), static_cast<int>(BomKind::Utf8));
  BC_ASSERT_EQ(*bom_nul.stop_byte_offset, 3ULL);
  BC_ASSERT_EQ(bom_nul.provisional_findings.size(), 0U);
  assert_all_single_splits_match(bytes_of({0xEF, 0xBB, 0xBF, 0x00}));

  // Truncated EF BB -> invalid UTF-8 maximal subpart len 2, NOT BOM
  auto efbb = scan_all(bytes_of({0xEF, 0xBB}));
  BC_ASSERT_EQ(static_cast<int>(efbb.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(static_cast<int>(efbb.bom), static_cast<int>(BomKind::None));
  BC_ASSERT_EQ(efbb.provisional_findings.size(), 1U);
  BC_ASSERT_EQ(static_cast<int>(efbb.provisional_findings[0].rule_id), static_cast<int>(RuleId::EncodingInvalidUtf8));
  BC_ASSERT_EQ(efbb.provisional_findings[0].byte_offset, 0ULL);
  BC_ASSERT_EQ(efbb.provisional_findings[0].byte_length, 2ULL);

  // Repeated UTF-8 BOM: offset 0 is notice BOM, offset 3 is review-required invisible-format U+FEFF
  auto dbl = scan_all(bytes_of({0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF}));
  BC_ASSERT_EQ(dbl.provisional_findings.size(), 2U);
  BC_ASSERT_EQ(static_cast<int>(dbl.provisional_findings[0].rule_id), static_cast<int>(RuleId::EncodingUtf8Bom));
  BC_ASSERT_EQ(static_cast<int>(dbl.provisional_findings[1].rule_id), static_cast<int>(RuleId::TextInvisibleMarker));
  BC_ASSERT_EQ(static_cast<int>(dbl.provisional_findings[1].review_level), static_cast<int>(ReviewLevel::ReviewRequired));
  BC_ASSERT_EQ(dbl.provisional_findings[1].byte_offset, 3ULL);
  BC_ASSERT_EQ(dbl.provisional_findings[1].code_point.value_or(""), std::string("U+FEFF"));
  BC_ASSERT_EQ(static_cast<int>(*dbl.provisional_findings[1].marker_class), static_cast<int>(MarkerClass::InvisibleFormat));
}

// BC-T03: Valid UTF-8 boundary scalar values (1/2/3/4 bytes including noncharacters)
BC_TEST("BC-T03 valid UTF-8 boundaries") {
  // U+007F (7F), U+0080 (C2 80), U+07FF (DF BF), U+0800 (E0 A0 80),
  // U+D7FF (ED 9F BF), U+E000 (EE 80 80), U+FFFF (EF BF BF),
  // U+10000 (F0 90 80 80), U+10FFFF (F4 8F BF BF)
  const auto data = bytes_of({
      0x7F,
      0xC2, 0x80,
      0xDF, 0xBF,
      0xE0, 0xA0, 0x80,
      0xED, 0x9F, 0xBF,
      0xEE, 0x80, 0x80,
      0xEF, 0xBF, 0xBF,
      0xF0, 0x90, 0x80, 0x80,
      0xF4, 0x8F, 0xBF, 0xBF,
  });
  auto r = scan_all(data);
  BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(r.provisional_findings.size(), 0U);
  assert_all_single_splits_match(data);
}

// BC-T04: Invalid UTF-8 maximal subpart independent vectors (Unicode 16 Ch 3.9.6)
BC_TEST("BC-T04 UTF-8 maximal subpart vectors") {
  // C0 AF -> 2 subparts of length 1
  {
    auto v = bytes_of({0xC0, 0xAF});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 2U);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 0ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 1ULL);
    BC_ASSERT_EQ(r.provisional_findings[1].byte_offset, 1ULL);
    BC_ASSERT_EQ(r.provisional_findings[1].byte_length, 1ULL);
    assert_all_single_splits_match(v);
  }
  // E1 80 EOF -> 1 subpart length 2
  {
    auto v = bytes_of({0xE1, 0x80});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 1U);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 0ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 2ULL);
    assert_all_single_splits_match(v);
  }
  // E1 80 41 -> 1 subpart (0, 2) and valid ASCII 0x41 processed
  {
    auto v = bytes_of({0xE1, 0x80, 0x41, 0x0A});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 1U);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 0ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 2ULL);
    BC_ASSERT_EQ(r.newline_counts->lf, 1ULL);
    assert_all_single_splits_match(v);
  }
  // ED A0 80 -> 3 subparts length 1 (surrogate)
  {
    auto v = bytes_of({0xED, 0xA0, 0x80});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 3U);
    for (std::uint64_t i = 0; i < 3; ++i) {
      BC_ASSERT_EQ(r.provisional_findings[i].byte_offset, i);
      BC_ASSERT_EQ(r.provisional_findings[i].byte_length, 1ULL);
    }
    assert_all_single_splits_match(v);
  }
  // E0 9F 80 -> 3x len 1 (3-byte overlong)
  {
    auto v = bytes_of({0xE0, 0x9F, 0x80});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 3U);
    for (std::uint64_t i = 0; i < 3; ++i) {
      BC_ASSERT_EQ(r.provisional_findings[i].byte_offset, i);
      BC_ASSERT_EQ(r.provisional_findings[i].byte_length, 1ULL);
    }
    assert_all_single_splits_match(v);
  }
  // F0 8F 80 80 -> 4x len 1 (4-byte overlong)
  {
    auto v = bytes_of({0xF0, 0x8F, 0x80, 0x80});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 4U);
    for (std::uint64_t i = 0; i < 4; ++i) {
      BC_ASSERT_EQ(r.provisional_findings[i].byte_offset, i);
      BC_ASSERT_EQ(r.provisional_findings[i].byte_length, 1ULL);
    }
    assert_all_single_splits_match(v);
  }
  // F4 90 80 80 -> 4x len 1 (> U+10FFFF)
  {
    auto v = bytes_of({0xF4, 0x90, 0x80, 0x80});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 4U);
    for (std::uint64_t i = 0; i < 4; ++i) {
      BC_ASSERT_EQ(r.provisional_findings[i].byte_offset, i);
      BC_ASSERT_EQ(r.provisional_findings[i].byte_length, 1ULL);
    }
    assert_all_single_splits_match(v);
  }
  // F0 90 80 41 -> 1 subpart (0, 3) + valid ASCII 0x41
  {
    auto v = bytes_of({0xF0, 0x90, 0x80, 0x41});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.provisional_findings.size(), 1U);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 0ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 3ULL);
    assert_all_single_splits_match(v);
  }
}

// BC-T05: Newlines, CRCRLF, 0D 0A 0D + EOF, 0D + NUL across chunks
BC_TEST("BC-T05 newline counts and mixed offsets") {
  // 0D 0D 0A -> 1 CR (offset 0) + 1 CRLF (offset 1, len 2)
  {
    auto v = bytes_of({0x0D, 0x0D, 0x0A});
    auto r = scan_all(v);
    BC_ASSERT(r.newline_counts.has_value());
  BC_ASSERT_EQ(r.newline_counts->cr, 1ULL);
    BC_ASSERT_EQ(r.newline_counts->crlf, 1ULL);
    BC_ASSERT_EQ(r.newline_counts->lf, 0ULL);
    BC_ASSERT_EQ(*r.ends_with_newline, true);
    BC_ASSERT_EQ(r.provisional_findings.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(r.provisional_findings[0].rule_id), static_cast<int>(RuleId::TextMixedNewlines));
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 1ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 2ULL);
    assert_all_single_splits_match(v);
  }
  // 0D 0A 0D + EOF -> CRLF (0,2) then pending CR flushed at EOF -> mixed offset 2, len 1
  {
    auto v = bytes_of({0x0D, 0x0A, 0x0D});
    auto r = scan_all(v);
    BC_ASSERT_EQ(r.newline_counts->crlf, 1ULL);
    BC_ASSERT(r.newline_counts.has_value());
  BC_ASSERT_EQ(r.newline_counts->cr, 1ULL);
    BC_ASSERT_EQ(r.newline_counts->lf, 0ULL);
    BC_ASSERT_EQ(*r.ends_with_newline, true);
    BC_ASSERT_EQ(r.provisional_findings.size(), 1U);
    BC_ASSERT_EQ(static_cast<int>(r.provisional_findings[0].rule_id), static_cast<int>(RuleId::TextMixedNewlines));
    BC_ASSERT_EQ(r.provisional_findings[0].byte_offset, 2ULL);
    BC_ASSERT_EQ(r.provisional_findings[0].byte_length, 1ULL);
    assert_all_single_splits_match(v);
  }
  // 0D then 00 across chunk boundary -> NUL unsupported, null facts
  {
    auto v = bytes_of({0x0D, 0x00});
    auto r = scan_all(v, 1);
    BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::NulBytePresent));
    BC_ASSERT_EQ(*r.stop_byte_offset, 1ULL);
    BC_ASSERT(!r.newline_counts.has_value());
    BC_ASSERT(!r.ends_with_newline.has_value());
    BC_ASSERT_EQ(r.provisional_findings.size(), 0U);
  }
}

// BC-T06: Marker catalog boundaries (in-catalog vs adjacent out-of-catalog)
BC_TEST("BC-T06 marker catalog and neighbors") {
  // U+202E (E2 80 AE, bidi-control review-required)
  // U+200C (E2 80 8C, joiner notice)
  // U+200D (E2 80 8D, joiner notice)
  // U+200B (E2 80 8B, invisible-format review-required)
  // U+200E (E2 80 8E, LRM - excluded!)
  // U+E0000 (F3 A0 80 80, unallocated tag slot - excluded!)
  // U+E0001 (F3 A0 80 81, LANGUAGE TAG - invisible-tag review-required)
  // U+E001F (F3 A0 80 9F, unallocated - excluded!)
  // U+E0020 (F3 A0 80 A0, TAG SPACE - invisible-tag review-required)
  // U+E007F (F3 A0 81 BF, CANCEL TAG - invisible-tag review-required)
  // U+E0080 (F3 A0 82 80, outside tag block - excluded!)
  const auto data = bytes_of({
      0xE2, 0x80, 0xAE,
      0xE2, 0x80, 0x8C,
      0xE2, 0x80, 0x8D,
      0xE2, 0x80, 0x8B,
      0xE2, 0x80, 0x8E,
      0xF3, 0xA0, 0x80, 0x80,
      0xF3, 0xA0, 0x80, 0x81,
      0xF3, 0xA0, 0x80, 0x9F,
      0xF3, 0xA0, 0x80, 0xA0,
      0xF3, 0xA0, 0x81, 0xBF,
      0xF3, 0xA0, 0x82, 0x80,
  });
  auto r = scan_all(data);
  BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::None));
  BC_ASSERT_EQ(r.provisional_findings.size(), 7U);
  BC_ASSERT_EQ(r.provisional_findings[0].code_point.value_or(""), std::string("U+202E"));
  BC_ASSERT_EQ(static_cast<int>(r.provisional_findings[0].rule_id), static_cast<int>(RuleId::TextDirectionalMarker));
  BC_ASSERT_EQ(static_cast<int>(r.provisional_findings[1].review_level), static_cast<int>(ReviewLevel::Notice));
  BC_ASSERT_EQ(r.provisional_findings[1].code_point.value_or(""), std::string("U+200C"));
  BC_ASSERT_EQ(static_cast<int>(r.provisional_findings[2].review_level), static_cast<int>(ReviewLevel::Notice));
  BC_ASSERT_EQ(r.provisional_findings[2].code_point.value_or(""), std::string("U+200D"));
  BC_ASSERT_EQ(r.provisional_findings[3].code_point.value_or(""), std::string("U+200B"));
  BC_ASSERT_EQ(r.provisional_findings[4].code_point.value_or(""), std::string("U+E0001"));
  BC_ASSERT_EQ(r.provisional_findings[5].code_point.value_or(""), std::string("U+E0020"));
  BC_ASSERT_EQ(r.provisional_findings[6].code_point.value_or(""), std::string("U+E007F"));
  BC_ASSERT_EQ(r.provisional_findings[6].byte_length, 4ULL);
  assert_all_single_splits_match(data);
}

// BC-T07 & BC-T10 logical priority: NUL before pending invalid vs cap before unread NUL
BC_TEST("BC-T07 NUL priority and finding quota") {
  // E1 80 00 with quota=0 -> NUL wins over pending invalid E1 80 (must be NulBytePresent, NOT FindingLimit)
  {
    auto v = bytes_of({0xE1, 0x80, 0x00});
    auto r = scan_all(v, 1, 0);
    BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::NulBytePresent));
    BC_ASSERT_EQ(*r.stop_byte_offset, 2ULL);
    BC_ASSERT_EQ(r.provisional_findings.size(), 0U);
  }
  // Valid marker hitting cap BEFORE a later NUL in the same read-ahead chunk -> FindingLimit wins!
  {
    // Two U+200B (6 bytes) followed by NUL at byte 6, with quota=1 -> 2nd U+200B triggers FindingLimit!
    auto v = bytes_of({0xE2, 0x80, 0x8B, 0xE2, 0x80, 0x8B, 0x00});
    auto r = scan_all(v, 64, 1);
    BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::FindingLimit));
    BC_ASSERT_EQ(r.provisional_findings.size(), 0U);
  }
  // Exact quota (2 findings with quota=2) succeeds cleanly
  {
    auto v = bytes_of({0xE2, 0x80, 0x8B, 0xE2, 0x80, 0x8B});
    auto r = scan_all(v, 2, 2);
    BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::None));
    BC_ASSERT_EQ(r.provisional_findings.size(), 2U);
  }
  // EOF pending CR flush triggers FindingLimit when quota=0
  {
    auto v = bytes_of({0x0A, 0x0D});
    auto r = scan_all(v, 64, 0);
    BC_ASSERT_EQ(static_cast<int>(r.stop_reason), static_cast<int>(ScanStopReason::FindingLimit));
    BC_ASSERT_EQ(r.provisional_findings.size(), 0U);
  }
}

// BC-T08: Metamorphic BOM +3 shift property (for complete UTF-8 without leading BOM/NUL/limit)
BC_TEST("BC-T08 metamorphic BOM offset shift") {
  const auto base = bytes_of({0x41, 0xE2, 0x80, 0xAE, 0x0D, 0x0A, 0x0A});
  std::vector<std::uint8_t> with_bom = {0xEF, 0xBB, 0xBF};
  with_bom.insert(with_bom.end(), base.begin(), base.end());
  auto r1 = scan_all(base);
  auto r2 = scan_all(with_bom);
  BC_ASSERT_EQ(r2.provisional_findings.size(), r1.provisional_findings.size() + 1U);
  BC_ASSERT_EQ(static_cast<int>(r2.provisional_findings[0].rule_id), static_cast<int>(RuleId::EncodingUtf8Bom));
  for (std::size_t i = 0; i < r1.provisional_findings.size(); ++i) {
    BC_ASSERT_EQ(r2.provisional_findings[i + 1].byte_offset, r1.provisional_findings[i].byte_offset + 3ULL);
    BC_ASSERT_EQ(static_cast<int>(r2.provisional_findings[i + 1].rule_id),
                 static_cast<int>(r1.provisional_findings[i].rule_id));
  }
  assert_all_single_splits_match(with_bom);
}

int main() {
  return bctest::run_all("scanner_test");
}
