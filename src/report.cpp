#include "report.hpp"

#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>

namespace bytecheck {

namespace {

void append_hex4_lower(std::string& out, std::uint32_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back(kHex[(v >> 12U) & 0xFU]);
  out.push_back(kHex[(v >> 8U) & 0xFU]);
  out.push_back(kHex[(v >> 4U) & 0xFU]);
  out.push_back(kHex[v & 0xFU]);
}

void append_hex2_lower(std::string& out, std::uint8_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back(kHex[(v >> 4U) & 0xFU]);
  out.push_back(kHex[v & 0xFU]);
}

// Decode one UTF-8 scalar from s[i..]; advances i. Assumes valid UTF-8, falls back safely.
std::uint32_t decode_utf8_step(std::string_view s, std::size_t& i) noexcept {
  const std::uint8_t b0 = static_cast<std::uint8_t>(s[i]);
  if (b0 < 0x80U) {
    ++i;
    return b0;
  }
  if ((b0 & 0xE0U) == 0xC0U && i + 1U < s.size()) {
    const std::uint32_t cp =
        (static_cast<std::uint32_t>(b0 & 0x1FU) << 6U) |
        static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 1U]) & 0x3FU);
    i += 2U;
    return cp;
  }
  if ((b0 & 0xF0U) == 0xE0U && i + 2U < s.size()) {
    const std::uint32_t cp =
        (static_cast<std::uint32_t>(b0 & 0x0FU) << 12U) |
        (static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 1U]) & 0x3FU) << 6U) |
        static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 2U]) & 0x3FU);
    i += 3U;
    return cp;
  }
  if ((b0 & 0xF8U) == 0xF0U && i + 3U < s.size()) {
    const std::uint32_t cp =
        (static_cast<std::uint32_t>(b0 & 0x07U) << 18U) |
        (static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 1U]) & 0x3FU) << 12U) |
        (static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 2U]) & 0x3FU) << 6U) |
        static_cast<std::uint32_t>(static_cast<std::uint8_t>(s[i + 3U]) & 0x3FU);
    i += 4U;
    return cp;
  }
  ++i;
  return 0xFFFDU;
}

std::string json_string(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2U);
  out.push_back('"');
  std::size_t i = 0U;
  while (i < s.size()) {
    const std::uint32_t cp = decode_utf8_step(s, i);
    switch (cp) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (cp < 0x20U || cp == 0x7FU) {
          out += "\\u";
          append_hex4_lower(out, cp);
        } else if (cp < 0x7FU) {
          out.push_back(static_cast<char>(cp));
        } else if (cp <= 0xFFFFU) {
          out += "\\u";
          append_hex4_lower(out, cp);
        } else {
          const std::uint32_t v = cp - 0x10000U;
          const std::uint32_t hi = 0xD800U + (v >> 10U);
          const std::uint32_t lo = 0xDC00U + (v & 0x3FFU);
          out += "\\u";
          append_hex4_lower(out, hi);
          out += "\\u";
          append_hex4_lower(out, lo);
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string escape_text_label(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  std::size_t i = 0U;
  while (i < s.size()) {
    const std::size_t start = i;
    const std::uint32_t cp = decode_utf8_step(s, i);
    const bool is_ctrl = (cp < 0x20U) || (cp >= 0x7FU && cp <= 0x9FU);
    const bool is_bidi_or_inv =
        (cp == 0x061CU) || (cp >= 0x200BU && cp <= 0x200FU) ||
        (cp >= 0x2028U && cp <= 0x202EU) || (cp == 0x2060U) ||
        (cp >= 0x2066U && cp <= 0x2069U) || (cp == 0xFEFFU) ||
        (cp == 0xE0001U) || (cp >= 0xE0020U && cp <= 0xE007FU);
    if (is_ctrl && cp <= 0xFFU) {
      out += "\\x";
      append_hex2_lower(out, static_cast<std::uint8_t>(cp));
    } else if (is_bidi_or_inv) {
      if (cp <= 0xFFFFU) {
        out += "\\u";
        append_hex4_lower(out, cp);
      } else {
        out += "\\U000";
        static constexpr char kHex[] = "0123456789abcdef";
        out.push_back(kHex[(cp >> 16U) & 0xFU]);
        append_hex4_lower(out, cp & 0xFFFFU);
      }
    } else {
      out.append(s.data() + start, i - start);
    }
  }
  return out;
}

void append_string_array(std::string& out, const std::vector<std::string>& items,
                         std::string_view item_indent, std::string_view close_indent) {
  if (items.empty()) {
    out += "[]";
    return;
  }
  out += "[\n";
  for (std::size_t i = 0U; i < items.size(); ++i) {
    out += item_indent;
    out += json_string(items[i]);
    if (i + 1U < items.size()) out += ",";
    out += "\n";
  }
  out += close_indent;
  out += "]";
}

}  // namespace

std::string render_json(const Report& rep) {
  std::string out;
  out.reserve(4096U);

  out += "{\n";
  out += "  \"schemaVersion\": " + std::to_string(rep.schema_version) + ",\n";
  out += "  \"policyVersion\": " + json_string(rep.policy_version) + ",\n";
  out += "  \"toolVersion\": " + json_string(rep.tool_version) + ",\n";

  // inputs
  out += "  \"inputs\": ";
  if (rep.inputs.empty()) {
    out += "[],\n";
  } else {
    out += "[\n";
    for (std::size_t i = 0U; i < rep.inputs.size(); ++i) {
      const auto& in = rep.inputs[i];
      out += "    {\n";
      out += "      \"id\": " + json_string(in.id) + ",\n";
      out += "      \"inputIndex\": " + std::to_string(in.input_index) + ",\n";
      out += "      \"path\": " + (in.path.has_value() ? json_string(*in.path) : std::string("null")) + ",\n";
      out += "      \"fileId\": " + json_string(in.file_id) + "\n";
      out += "    }";
      if (i + 1U < rep.inputs.size()) out += ",";
      out += "\n";
    }
    out += "  ],\n";
  }

  // files
  out += "  \"files\": ";
  if (rep.files.empty()) {
    out += "[],\n";
  } else {
    out += "[\n";
    for (std::size_t i = 0U; i < rep.files.size(); ++i) {
      const auto& f = rep.files[i];
      out += "    {\n";
      out += "      \"id\": " + json_string(f.id) + ",\n";
      out += "      \"inputId\": " + json_string(f.input_id) + ",\n";
      out += "      \"status\": " + json_string(to_string(f.status)) + ",\n";
      out += "      \"encoding\": " + json_string(to_string(f.encoding)) + ",\n";
      out += "      \"bom\": " + json_string(to_string(f.bom)) + ",\n";
      out += "      \"bytesRead\": " + std::to_string(f.bytes_read) + ",\n";
      if (f.newline_counts.has_value()) {
        out += "      \"newlineCounts\": {\n";
        out += "        \"lf\": " + std::to_string(f.newline_counts->lf) + ",\n";
        out += "        \"crlf\": " + std::to_string(f.newline_counts->crlf) + ",\n";
        out += "        \"cr\": " + std::to_string(f.newline_counts->cr) + "\n";
        out += "      },\n";
      } else {
        out += "      \"newlineCounts\": null,\n";
      }
      if (f.ends_with_newline.has_value()) {
        out += "      \"endsWithNewline\": " + std::string(*f.ends_with_newline ? "true" : "false") + ",\n";
      } else {
        out += "      \"endsWithNewline\": null,\n";
      }
      out += "      \"issueIds\": ";
      append_string_array(out, f.issue_ids, "        ", "      ");
      out += "\n    }";
      if (i + 1U < rep.files.size()) out += ",";
      out += "\n";
    }
    out += "  ],\n";
  }

  // findings
  out += "  \"findings\": ";
  if (rep.findings.empty()) {
    out += "[],\n";
  } else {
    out += "[\n";
    for (std::size_t i = 0U; i < rep.findings.size(); ++i) {
      const auto& fn = rep.findings[i];
      out += "    {\n";
      out += "      \"id\": " + json_string(fn.id) + ",\n";
      out += "      \"fileId\": " + json_string(fn.file_id) + ",\n";
      out += "      \"ruleId\": " + json_string(to_string(fn.rule_id)) + ",\n";
      out += "      \"reviewLevel\": " + json_string(to_string(fn.review_level)) + ",\n";
      out += "      \"byteOffset\": " + std::to_string(fn.byte_offset) + ",\n";
      out += "      \"byteLength\": " + std::to_string(fn.byte_length) + ",\n";
      out += "      \"codePoint\": " +
             (fn.code_point.has_value() ? json_string(*fn.code_point) : std::string("null")) + ",\n";
      out += "      \"markerClass\": " +
             (fn.marker_class.has_value() ? json_string(to_string(*fn.marker_class)) : std::string("null")) + "\n";
      out += "    }";
      if (i + 1U < rep.findings.size()) out += ",";
      out += "\n";
    }
    out += "  ],\n";
  }

  // issues
  out += "  \"issues\": ";
  if (rep.issues.empty()) {
    out += "[],\n";
  } else {
    out += "[\n";
    for (std::size_t i = 0U; i < rep.issues.size(); ++i) {
      const auto& iss = rep.issues[i];
      out += "    {\n";
      out += "      \"id\": " + json_string(iss.id) + ",\n";
      out += "      \"inputId\": " +
             (iss.input_id.has_value() ? json_string(*iss.input_id) : std::string("null")) + ",\n";
      out += "      \"fileId\": " +
             (iss.file_id.has_value() ? json_string(*iss.file_id) : std::string("null")) + ",\n";
      out += "      \"code\": " + json_string(to_string(iss.code)) + ",\n";
      out += "      \"byteOffset\": " +
             (iss.byte_offset.has_value() ? std::to_string(*iss.byte_offset) : std::string("null")) + ",\n";
      out += "      \"message\": " + json_string(iss.message) + "\n";
      out += "    }";
      if (i + 1U < rep.issues.size()) out += ",";
      out += "\n";
    }
    out += "  ],\n";
  }

  // coverage
  out += "  \"coverage\": {\n";
  out += "    \"complete\": " + std::string(rep.coverage.complete ? "true" : "false") + ",\n";
  out += "    \"reasonCodes\": ";
  append_string_array(out, rep.coverage.reason_codes, "      ", "    ");
  out += ",\n";
  out += "    \"exclusions\": ";
  append_string_array(out, rep.coverage.exclusions, "      ", "    ");
  out += "\n  },\n";

  // summary
  out += "  \"summary\": {\n";
  out += "    \"inputCount\": " + std::to_string(rep.summary.input_count) + ",\n";
  out += "    \"acceptedInputCount\": " + std::to_string(rep.summary.accepted_input_count) + ",\n";
  out += "    \"omittedInputCount\": " + std::to_string(rep.summary.omitted_input_count) + ",\n";
  out += "    \"filesScanned\": " + std::to_string(rep.summary.files_scanned) + ",\n";
  out += "    \"filesIncomplete\": " + std::to_string(rep.summary.files_incomplete) + ",\n";
  out += "    \"findingCount\": " + std::to_string(rep.summary.finding_count) + ",\n";
  out += "    \"reviewRequiredCount\": " + std::to_string(rep.summary.review_required_count) + ",\n";
  out += "    \"issueCount\": " + std::to_string(rep.summary.issue_count) + ",\n";
  out += "    \"bytesRead\": " + std::to_string(rep.summary.bytes_read) + "\n";
  out += "  },\n";

  // fatalError
  if (rep.fatal_error.has_value()) {
    out += "  \"fatalError\": {\n";
    out += "    \"code\": " + json_string(to_string(rep.fatal_error->code)) + ",\n";
    out += "    \"stage\": " + json_string(rep.fatal_error->stage) + ",\n";
    out += "    \"message\": " + json_string(rep.fatal_error->message) + "\n";
    out += "  },\n";
  } else {
    out += "  \"fatalError\": null,\n";
  }

  out += "  \"exitCode\": " + std::to_string(rep.exit_code) + "\n";
  out += "}\n";
  return out;
}

std::string render_text(const Report& rep) {
  std::ostringstream os;
  if (rep.fatal_error.has_value()) {
    os << "bytecheck fatal [" << to_string(rep.fatal_error->code) << "] ("
       << rep.fatal_error->stage << "): " << rep.fatal_error->message << "\n";
    return os.str();
  }

  os << "bytecheck " << rep.tool_version << " (policy " << rep.policy_version << ")\n";
  os << "coverage: " << (rep.coverage.complete ? "complete" : "incomplete") << "\n";
  os << "summary: inputs=" << rep.summary.input_count
     << " accepted=" << rep.summary.accepted_input_count
     << " omitted=" << rep.summary.omitted_input_count
     << " scanned=" << rep.summary.files_scanned
     << " incomplete=" << rep.summary.files_incomplete
     << " findings=" << rep.summary.finding_count
     << " review_required=" << rep.summary.review_required_count
     << " issues=" << rep.summary.issue_count
     << " bytes=" << rep.summary.bytes_read << "\n";

  for (std::size_t i = 0U; i < rep.files.size(); ++i) {
    const auto& f = rep.files[i];
    const auto& in = rep.inputs[i];
    const std::string label = in.path.has_value()
                                  ? escape_text_label(*in.path)
                                  : ("<unrepresentable inputIndex=" + std::to_string(in.input_index) + ">");
    os << "file " << f.id << " [" << to_string(f.status) << "] " << label
       << " encoding=" << to_string(f.encoding)
       << " bom=" << to_string(f.bom)
       << " bytes=" << f.bytes_read << "\n";
  }

  for (const auto& fn : rep.findings) {
    os << "finding " << fn.id << " " << fn.file_id << " [" << to_string(fn.review_level) << "] "
       << to_string(fn.rule_id) << " offset=" << fn.byte_offset << " len=" << fn.byte_length;
    if (fn.code_point.has_value()) {
      os << " cp=" << *fn.code_point;
    }
    if (fn.marker_class.has_value()) {
      os << " class=" << to_string(*fn.marker_class);
    }
    os << "\n";
  }

  for (const auto& iss : rep.issues) {
    os << "issue " << iss.id << " "
       << (iss.file_id.has_value() ? *iss.file_id : std::string("global"))
       << " [" << to_string(iss.code) << "]";
    if (iss.byte_offset.has_value()) {
      os << " offset=" << *iss.byte_offset;
    }
    os << " " << iss.message << "\n";
  }

  return os.str();
}

std::string render_help() {
  return
      "Usage: bytecheck [--json] [--] <file>...\n"
      "       bytecheck --help\n"
      "       bytecheck --version\n"
      "\n"
      "Read-only byte representation inspector for explicit regular files.\n"
      "\n"
      "Options:\n"
      "  --json      Emit canonical JSON report (schemaVersion 1).\n"
      "  --          End option parsing; remaining arguments are file paths.\n"
      "  --help      Show this help message and exit 0.\n"
      "  --version   Show version information and exit 0.\n"
      "\n"
      "Exit codes:\n"
      "  0  Complete inspection with no review-required findings.\n"
      "  1  Complete inspection with one or more review-required findings.\n"
      "  2  Incomplete or partial inspection (issues recorded).\n"
      "  3  Application fatal error or output failure.\n";
}

std::string render_version() {
  return "bytecheck " + std::string(kToolVersion) + " (policy " +
         std::string(kPolicyVersion) + ", schema " + std::to_string(kSchemaVersion) + ")\n";
}

bool write_all_and_flush(OutputWriter& writer, std::string_view payload) {
  const auto* ptr = reinterpret_cast<const std::uint8_t*>(payload.data());
  std::size_t total = 0U;
  while (total < payload.size()) {
    const std::ptrdiff_t n =
        writer.write_some(std::span<const std::uint8_t>(ptr + total, payload.size() - total));
    if (n <= 0) {
      return false;
    }
    total += static_cast<std::size_t>(n);
  }
  return writer.flush();
}

}  // namespace bytecheck
