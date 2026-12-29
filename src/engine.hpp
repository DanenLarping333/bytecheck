#ifndef BYTECHECK_ENGINE_HPP
#define BYTECHECK_ENGINE_HPP

#include "fs_adapter.hpp"
#include "path_policy.hpp"
#include "types.hpp"

#include <optional>
#include <string>
#include <vector>

namespace bytecheck {

struct CliParseResult {
  bool show_help = false;
  bool show_version = false;
  bool json_mode = false;
  bool valid = false;
  std::vector<NativeArg> file_args;
};

CliParseResult parse_cli_args(const std::vector<NativeArg>& args);
Report make_fatal_report(FatalCode code);
Report run_inspection(const std::vector<NativeArg>& file_args,
                      FsAdapter& adapter,
                      const Limits& limits = Limits{});

}  // namespace bytecheck

#endif  // BYTECHECK_ENGINE_HPP
