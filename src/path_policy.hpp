#ifndef BYTECHECK_PATH_POLICY_HPP
#define BYTECHECK_PATH_POLICY_HPP

#include "types.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace bytecheck {

struct NativeArg {
  // On Windows, utf16_units holds exact raw argv wchar_t/char16_t code units.
  // On POSIX, raw_bytes holds exact raw argv bytes.
  std::string raw_bytes;
  std::u16string utf16_units;
  bool is_windows = false;
};

struct PathCheckResult {
  bool ok = false;
  std::optional<IssueCode> issue_code;
  std::optional<std::string> display_label;  // nullopt if >4096 or non-representable
  std::string normalized_utf8;
};

// Bounded lossless label extraction (also used when budget-0 guard stops before lexical diagnosis).
std::optional<std::string> extract_bounded_label(const NativeArg& arg,
                                                 std::size_t max_units = kDefaultMaxPathUnits);

// Full lexical check in canonical order:
// path-length-limit -> unsupported-path-encoding -> network-path-skipped ->
// device-name-skipped -> unsupported-path-form.
PathCheckResult classify_path(const NativeArg& arg,
                              std::size_t max_units = kDefaultMaxPathUnits);

}  // namespace bytecheck

#endif  // BYTECHECK_PATH_POLICY_HPP
