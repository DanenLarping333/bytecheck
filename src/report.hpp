#ifndef BYTECHECK_REPORT_HPP
#define BYTECHECK_REPORT_HPP

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace bytecheck {

class OutputWriter {
 public:
  virtual ~OutputWriter() = default;
  // Returns bytes written (>0), 0 on stalled/unavailable write, or -1 on error.
  virtual std::ptrdiff_t write_some(std::span<const std::uint8_t> data) = 0;
  virtual bool flush() = 0;
};

std::string render_json(const Report& report);
std::string render_text(const Report& report);
std::string render_help();
std::string render_version();
bool write_all_and_flush(OutputWriter& writer, std::string_view payload);

}  // namespace bytecheck

#endif  // BYTECHECK_REPORT_HPP
