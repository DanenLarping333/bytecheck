#include "path_policy.hpp"

#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>

namespace bytecheck {

namespace {

bool is_ascii_alpha(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

char to_upper_ascii(char c) noexcept {
  if (c >= 'a' && c <= 'z') {
    return static_cast<char>(c - 'a' + 'A');
  }
  return c;
}

bool is_valid_utf8_no_nul(std::string_view s) noexcept {
  std::size_t i = 0U;
  while (i < s.size()) {
    const std::uint8_t b0 = static_cast<std::uint8_t>(s[i]);
    if (b0 == 0x00U) {
      return false;
    }
    if (b0 < 0x80U) {
      ++i;
      continue;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
      if (i + 1U >= s.size()) return false;
      const std::uint8_t b1 = static_cast<std::uint8_t>(s[i + 1U]);
      if (b1 < 0x80U || b1 > 0xBFU) return false;
      i += 2U;
      continue;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
      if (i + 2U >= s.size()) return false;
      const std::uint8_t b1 = static_cast<std::uint8_t>(s[i + 1U]);
      const std::uint8_t b2 = static_cast<std::uint8_t>(s[i + 2U]);
      if (b0 == 0xE0U && (b1 < 0xA0U || b1 > 0xBFU)) return false;
      if (b0 == 0xEDU && (b1 < 0x80U || b1 > 0x9FU)) return false;
      if (b0 != 0xE0U && b0 != 0xEDU && (b1 < 0x80U || b1 > 0xBFU)) return false;
      if (b2 < 0x80U || b2 > 0xBFU) return false;
      i += 3U;
      continue;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
      if (i + 3U >= s.size()) return false;
      const std::uint8_t b1 = static_cast<std::uint8_t>(s[i + 1U]);
      const std::uint8_t b2 = static_cast<std::uint8_t>(s[i + 2U]);
      const std::uint8_t b3 = static_cast<std::uint8_t>(s[i + 3U]);
      if (b0 == 0xF0U && (b1 < 0x90U || b1 > 0xBFU)) return false;
      if (b0 == 0xF4U && (b1 < 0x80U || b1 > 0x8FU)) return false;
      if (b0 != 0xF0U && b0 != 0xF4U && (b1 < 0x80U || b1 > 0xBFU)) return false;
      if (b2 < 0x80U || b2 > 0xBFU) return false;
      if (b3 < 0x80U || b3 > 0xBFU) return false;
      i += 4U;
      continue;
    }
    return false;
  }
  return true;
}

std::optional<std::string> utf16_to_utf8_strict(std::u16string_view u16) {
  std::string out;
  out.reserve(u16.size());
  for (std::size_t i = 0U; i < u16.size(); ++i) {
    const std::uint32_t u = static_cast<std::uint32_t>(u16[i]);
    if (u == 0x0000U) {
      return std::nullopt;
    }
    std::uint32_t cp = u;
    if (u >= 0xD800U && u <= 0xDBFFU) {
      if (i + 1U >= u16.size()) {
        return std::nullopt;
      }
      const std::uint32_t low = static_cast<std::uint32_t>(u16[i + 1U]);
      if (low < 0xDC00U || low > 0xDFFFU) {
        return std::nullopt;
      }
      cp = 0x10000U + (((u - 0xD800U) << 10U) | (low - 0xDC00U));
      ++i;
    } else if (u >= 0xDC00U && u <= 0xDFFFU) {
      return std::nullopt;
    }

    if (cp < 0x80U) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
      out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000U) {
      out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
      out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
  }
  return out;
}

bool starts_with_ci(std::string_view s, std::string_view prefix) noexcept {
  if (s.size() < prefix.size()) return false;
  for (std::size_t i = 0U; i < prefix.size(); ++i) {
    if (to_upper_ascii(s[i]) != to_upper_ascii(prefix[i])) return false;
  }
  return true;
}

bool is_windows_reserved_component(std::string_view comp) noexcept {
  if (comp.empty() || comp == "." || comp == "..") {
    return false;
  }
  // Take stem before first '.' or ':'
  std::size_t cut = comp.find_first_of(".:");
  std::string_view stem = (cut == std::string_view::npos) ? comp : comp.substr(0U, cut);
  while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
    stem.remove_suffix(1U);
  }
  if (stem.empty()) {
    return false;
  }

  std::string upper;
  upper.reserve(stem.size());
  for (char c : stem) {
    upper.push_back(to_upper_ascii(c));
  }

  if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL" ||
      upper == "CONIN$" || upper == "CONOUT$") {
    return true;
  }
  if (upper.size() == 4U && (upper.starts_with("COM") || upper.starts_with("LPT"))) {
    const char d = upper[3];
    if (d >= '1' && d <= '9') {
      return true;
    }
  }
  // COM/LPT + UTF-8 superscript 1 (U+00B9 = C2 B9), 2 (U+00B2 = C2 B2), 3 (U+00B3 = C2 B3)
  if (upper.size() == 5U && (upper.starts_with("COM") || upper.starts_with("LPT"))) {
    const std::uint8_t b0 = static_cast<std::uint8_t>(upper[3]);
    const std::uint8_t b1 = static_cast<std::uint8_t>(upper[4]);
    if (b0 == 0xC2U && (b1 == 0xB9U || b1 == 0xB2U || b1 == 0xB3U)) {
      return true;
    }
  }
  return false;
}

}  // namespace

std::optional<std::string> extract_bounded_label(const NativeArg& arg, std::size_t max_units) {
  if (arg.is_windows) {
    if (arg.utf16_units.size() > max_units) {
      return std::nullopt;
    }
    return utf16_to_utf8_strict(arg.utf16_units);
  }
  if (arg.raw_bytes.size() > max_units) {
    return std::nullopt;
  }
  if (!is_valid_utf8_no_nul(arg.raw_bytes)) {
    return std::nullopt;
  }
  return arg.raw_bytes;
}

PathCheckResult classify_path(const NativeArg& arg, std::size_t max_units) {
  PathCheckResult res;

  // 1. Path length limit
  const std::size_t native_len = arg.is_windows ? arg.utf16_units.size() : arg.raw_bytes.size();
  if (native_len > max_units) {
    res.issue_code = IssueCode::PathLengthLimit;
    return res;
  }

  // 2. Lossless representability
  auto label = extract_bounded_label(arg, max_units);
  if (!label.has_value()) {
    res.issue_code = IssueCode::UnsupportedPathEncoding;
    return res;
  }
  res.display_label = *label;

  if (label->empty()) {
    res.issue_code = IssueCode::UnsupportedPathForm;
    return res;
  }

  if (!arg.is_windows) {
    res.ok = true;
    res.normalized_utf8 = *label;
    return res;
  }

  // Windows lexical checks (normalize '/' -> '\' for classification ONLY; do not collapse '..')
  std::string norm = *label;
  for (char& c : norm) {
    if (c == '/') c = '\\';
  }

  // 3. Network paths: extended-length UNC (\\?\UNC\...) and standard UNC (\\server\...)
  if (starts_with_ci(norm, "\\\\?\\UNC\\") ||
      (norm.size() == 7U && starts_with_ci(norm, "\\\\?\\UNC"))) {
    res.issue_code = IssueCode::NetworkPathSkipped;
    return res;
  }
  if (norm.size() >= 2U && norm[0] == '\\' && norm[1] == '\\') {
    const bool is_dot_ns = (norm.size() == 3U && norm[2] == '.') ||
                           (norm.size() >= 4U && norm[2] == '.' && norm[3] == '\\');
    const bool is_q_ns = (norm.size() == 3U && norm[2] == '?') ||
                         (norm.size() >= 4U && norm[2] == '?' && norm[3] == '\\');
    if (!is_dot_ns && !is_q_ns) {
      res.issue_code = IssueCode::NetworkPathSkipped;
      return res;
    }
  }

  // 4. Device namespace and reserved names
  if ((norm.size() == 3U && norm == "\\\\.") || norm.starts_with("\\\\.\\")) {
    res.issue_code = IssueCode::DeviceNameSkipped;
    return res;
  }
  if (starts_with_ci(norm, "\\\\?\\GLOBALROOT\\") ||
      (norm.size() == 14U && starts_with_ci(norm, "\\\\?\\GLOBALROOT"))) {
    res.issue_code = IssueCode::DeviceNameSkipped;
    return res;
  }

  // Check reserved device names across all path components
  {
    std::size_t start = 0U;
    if (norm.starts_with("\\\\?\\")) {
      start = 4U;
    }
    if (norm.size() >= start + 2U && is_ascii_alpha(norm[start]) && norm[start + 1U] == ':') {
      start += 2U;
    }
    std::size_t pos = start;
    while (pos <= norm.size()) {
      const std::size_t sep = norm.find('\\', pos);
      const std::size_t end = (sep == std::string::npos) ? norm.size() : sep;
      const std::string_view comp(norm.data() + pos, end - pos);
      if (is_windows_reserved_component(comp)) {
        res.issue_code = IssueCode::DeviceNameSkipped;
        return res;
      }
      if (sep == std::string::npos) break;
      pos = sep + 1U;
    }
  }

  // 5. Unsupported path forms
  // Extended-length non-UNC (\\?\...)
  if (norm == "\\\\?" || norm.starts_with("\\\\?\\")) {
    res.issue_code = IssueCode::UnsupportedPathForm;
    return res;
  }
  // Rooted without drive (\foo)
  if (norm[0] == '\\') {
    res.issue_code = IssueCode::UnsupportedPathForm;
    return res;
  }
  // Drive prefix validation and ADS colon rejection
  std::size_t comp_start = 0U;
  if (norm.size() >= 2U && norm[1] == ':') {
    if (!is_ascii_alpha(norm[0])) {
      res.issue_code = IssueCode::UnsupportedPathForm;
      return res;
    }
    if (norm.size() < 3U || norm[2] != '\\') {
      // Drive-relative like C:foo or bare C:
      res.issue_code = IssueCode::UnsupportedPathForm;
      return res;
    }
    comp_start = 3U;
  }
  if (norm.find(':', comp_start) != std::string::npos) {
    res.issue_code = IssueCode::UnsupportedPathForm;
    return res;
  }

  // Component trailing space or dot (excluding "." and "..")
  {
    std::size_t pos = comp_start;
    while (pos <= norm.size()) {
      const std::size_t sep = norm.find('\\', pos);
      const std::size_t end = (sep == std::string::npos) ? norm.size() : sep;
      const std::string_view comp(norm.data() + pos, end - pos);
      if (!comp.empty() && comp != "." && comp != "..") {
        if (comp.back() == ' ' || comp.back() == '.') {
          res.issue_code = IssueCode::UnsupportedPathForm;
          return res;
        }
      }
      if (sep == std::string::npos) break;
      pos = sep + 1U;
    }
  }

  res.ok = true;
  res.normalized_utf8 = std::move(norm);
  return res;
}

}  // namespace bytecheck
