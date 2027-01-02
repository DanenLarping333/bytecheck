# bytecheck

Read-only C++20 CLI tool for inspecting file byte representations across operating systems.

`bytecheck` inspects explicit regular files for BOM headers, UTF-8 validity (Unicode maximal subparts), mixed line endings, NUL bytes, and a fixed catalog of directional and invisible Unicode markers. It reports exact 0-based byte offsets and distinguishes complete scans from partial or unsupported inputs.

## Development and Validation Status

The v0.1 MVP is published source-only on GitHub (no prebuilt binary releases).
Hosted GitHub Actions CI run `#52738626944` on commit `b92a97b` passed all five
jobs (`Ubuntu GCC / Debug`, `Windows GCC / Debug`, `Ubuntu GCC / Release`,
`Windows GCC / Release`, and `Ubuntu GCC / ASan-UBSan`). That run predates later
commits, whose hosted status is not recorded here. See
[CI scope and verification](docs/ci.md) for job details and local preparation
evidence.

| Environment | Configuration | Total cases | Pass | Fail | Skip |
| --- | --- | --- | --- | --- | --- |
| Windows 11, MSYS2 UCRT64 GCC 16.2.0 | Debug and Release, each | 19 | 18 | 0 | 1 |
| WSL2 Ubuntu 24.04.5, GCC 13.3.0 | Debug and Release, each | 18 | 17 | 0 | 1 |
| WSL2 Ubuntu 24.04.5, GCC 13.3.0 | Debug with ASan/UBSan | 18 | 17 | 0 | 1 |

CTest runs three executable groups containing the cases above. Windows skips
file-symlink creation when privilege is unavailable; WSL skips the permission
denial test when running as root. The year-2400 timestamp regression passed.

The reviewed fixes cover Windows pipe completion, lossless filesystem timestamp
comparison, and complete G0 stdout/stderr/exit comparisons against independent
frozen oracles. The three G0 cases match 3481 findings in total; they are technical
upstream/derived controls, not three field incidents.

MSVC, non-root Linux permission denial, privileged Windows file symlinks, and
long fuzz campaigns remain unverified.
The suite does not exhaust the planned marker, chunk-boundary, default-limit,
EINTR, failure-injection, or alias cases.

## Scope and Non-Goals

In scope (v0.1, `policyVersion: "0.1"`, `schemaVersion: 1`):
- Explicit regular file arguments only (`bytecheck [--json] [--] <file>...`).
- Longest-first BOM detection (UTF-32LE/BE, UTF-8, UTF-16LE/BE). UTF-16/UTF-32 files are reported as `unsupported-encoding` without UTF-8 decoding.
- UTF-8 streaming validation using Unicode maximal subparts (`encoding.invalid-utf8`).
- Line ending counts (`lf`, `crlf`, `cr`), `endsWithNewline`, and first mixed-newline terminator offset (`text.mixed-newlines`).
- Fixed marker catalog pinned to UCD 16.0.0:
  - `bidi-control` (`review-required`): `U+202A..U+202E`, `U+2066..U+2069`
  - `invisible-format` (`review-required`): `U+200B`, `U+2060`, non-initial `U+FEFF`
  - `joiner` (`notice`): `U+200C`, `U+200D`
  - `invisible-tag` (`review-required`): `U+E0001`, `U+E0020..U+E007F`
- NUL policy: NUL bytes stop inspection with `unsupported` / `nul-byte-present` (a text-policy boundary, not a UTF-16 claim).
- No-follow component walks on POSIX (`openat` + `O_NOFOLLOW`, using `O_PATH` for intermediate directories on Linux so execute-only parent directories remain traversable for non-root users) and Windows (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`), plus pre-probe lexical filtering for Windows UNC, extended-length (`\\?\`), device namespaces, reserved names, ADS, and trailing spaces/dots. On Windows without OS long-path enablement, paths exceeding `MAX_PATH` (260 characters) are not prefixed with `\\?\` and fail closed as `read-failed` (exit `2`).
- Bounded resources: 32 MiB/file, 512 MiB total physical read budget, 4096 accepted inputs, 10000 retained findings (including notices).
- Output safety: ASCII-escaped canonical JSON, control/bidi-escaped text output, zero content snippets, and zero execution of target files.

Out of scope (explicit exclusions):
- Directory traversal, wildcard expansion, stdin, archives, or network scanning.
- Editing, autofix, normalization, transcoding, or language parsing.
- Confusables, variation selectors, LRM/RLM/ALM, soft hyphen, or contextual intent classification.
- Atomic filesystem sandboxing (concurrent hostile mutation, hard links, mapped drives, and OS filter drivers remain documented residual risks).

## Usage

```text
bytecheck [--json] [--] <file>...
bytecheck --help
bytecheck --version
```

Exit codes (precedence `3 > 2 > 1 > 0`):
- `0`: Complete inspection with no `review-required` findings (`notice` findings allowed).
- `1`: Complete inspection with one or more `review-required` findings.
- `2`: Incomplete or partial inspection (one or more issues recorded).
- `3`: Application fatal error (`invalid-arguments`, `initialization-failed`, `internal-error`) or output write/flush failure.

## Building (Source-Only CMake)

Requirements:
- C++20 compiler with zero third-party library dependencies (OS APIs used only in `fs_adapter_win.cpp` / `fs_adapter_posix.cpp` and `main.cpp`).
- CMake 3.28+ and Ninja (or another CMake generator).

Windows (verified locally with MSYS2 UCRT64 GCC 16.2.0, CMake 4.5.2, Ninja 1.13.2):

```powershell
cmake -S . -B build-win-release -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_CXX_COMPILER=C:/msys64/ucrt64/bin/g++.exe
cmake --build build-win-release
ctest --test-dir build-win-release --output-on-failure --timeout 45
```

Note for Windows MSYS2 UCRT64 builds: runtime DLLs (`libstdc++-6.dll`, `libgcc_s_seh-1.dll`, `libwinpthread-1.dll`) from `C:\msys64\ucrt64\bin` must be on `PATH` when running the executable. MSVC is not yet verified.

Linux / WSL (verified locally on Ubuntu 24.04.5 with GCC 13.3.0, CMake 3.28.3, Ninja 1.11.1):

```bash
cmake -S . -B build-wsl-release -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_COMPILER=/usr/bin/g++
cmake --build build-wsl-release
ctest --test-dir build-wsl-release --output-on-failure --timeout 45
```

Optional ASan/UBSan build on supported GCC/Clang toolchains:

```bash
cmake -S . -B build-wsl-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBYTECHECK_ENABLE_SANITIZERS=ON -DCMAKE_CXX_COMPILER=/usr/bin/g++
cmake --build build-wsl-asan
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
ctest --test-dir build-wsl-asan --output-on-failure --timeout 45
```

Use a dedicated temporary directory for each test run (TEMP/TMP on Windows,
TMPDIR on Linux). On WSL, choose the native Linux filesystem, such as a new
directory under /tmp; FIFO tests are not supported on every /mnt/c filesystem.
Do not run concurrent configurations against the same temporary directory.

## License and Third-Party Test Data

Product source code is licensed under the MIT License (see `LICENSE`).
Inert regression inputs under `tests/fixtures/g0/` retain their original upstream licenses and provenance metadata (`tests/fixtures/g0/PROVENANCE.json` and `tests/fixtures/g0/licenses/`); the MIT license of product code does not replace upstream data notices.

The original G0 oracle retains historical `actualBytecheckResult: null` fields
from before implementation. Current execution results are summarized above;
those historical fields are not the current validation status. Git attributes
preserve the original G0 evidence bytes, including mixed line endings. The frozen
canonical output files under `tests/fixtures/expected/` use LF and derive from the
independent oracle rather than the production serializer.
