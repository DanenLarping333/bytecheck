# Continuous integration

Status: published on GitHub (`DanenLarping333/bytecheck`, source-only).
Hosted GitHub Actions run `#52738626944` on commit `b92a97b` completed with
all five jobs succeeding (`Ubuntu GCC / Debug`, `Windows GCC / Debug`,
`Ubuntu GCC / Release`, `Windows GCC / Release`, `Ubuntu GCC / ASan-UBSan`).
Historical local preparation notes are preserved below.

The workflow in `.github/workflows/ci.yml` defines five jobs:

| Runner | Compiler | Build |
| --- | --- | --- |
| windows-2022 | Preinstalled x64 MinGW GCC | Debug and Release |
| ubuntu-24.04 | g++-13 | Debug and Release |
| ubuntu-24.04 | g++-13 | Debug with ASan/UBSan |

Windows prepends the selected compiler directory to PATH so matching MinGW
runtime DLLs are found. MSVC is not part of this workflow. Runner images can
change their preinstalled tool versions; each job prints the actual versions.
Ubuntu uses a runner-owned temporary directory on its native Linux filesystem
so FIFO tests work. Each job receives an isolated temporary directory.

Each job configures CMake with explicit test targets, builds with Ninja and runs
CTest with verbose case output, --no-tests=error, and a 45-second per-executable timeout. The job
limit is 20 minutes. The sanitizer job stops on sanitizer diagnostics. CTest has
three executable groups; its group count is not the harness case count. Capability
skips remain visible in verbose logs and must not be described as passes.

The trigger set is push to main, pull_request and workflow_dispatch. The workflow
uses contents:read permissions, a full-SHA checkout pin, and disabled credential
persistence. It has no install, release, deployment, package publishing, cache or
artifact-upload step. Fixture data is never selected as a compilation target or
executed.

Local command checks validate build/test behavior using installed Windows GCC
and WSL Ubuntu toolchains. They cannot validate GitHub's token/event handling,
Windows Server image, native hosted Ubuntu or checkout execution. A hosted green
result must be recorded separately after an authorized push. Workflow structure
was checked statically; actionlint and a general YAML parser were not available
locally, so these checks do not prove GitHub workflow acceptance.

References checked while preparing the workflow:
- [Checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1), pinned
  to `3d3c42e5aac5ba805825da76410c181273ba90b1`.
- [Windows Server 2022 runner image](https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md).
- [Ubuntu 24.04 runner image](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md).

## Local preparation check

The configure/build/test commands extracted from this workflow passed locally:
Windows Debug/Release each ran 19 cases (18 pass, 0 fail, 1 capability skip), and
WSL Debug/Release/ASan-UBSan each ran 18 cases (17 pass, 0 fail, 1 root permission
skip). These counts are local results, not expectations for hosted capability
availability. The Windows compiler path was adapted to the installed MSYS2 GCC;
GitHub's preinstalled MinGW path and checkout step remain untested locally.
The tracked-file guard compares final tracked content against HEAD. It was
exercised on an isolated scratch clone, including staged and unstaged mutations.
Local content hashes also verified the workflow and documentation during their
uncommitted preparation stage.

## CI guard behavior

Both job templates use `git diff --exit-code HEAD` after testing. The command
rejects final tracked working-tree content changes relative to HEAD, including
the same changes after staging. A plain `git diff`
can miss changes already staged in the index. Untracked and ignored build files
are outside this tracked-content check; this command is not a security sandbox.

Both CTest commands use `--no-tests=error` so missing test discovery fails the
job. Scratch regression checks demonstrated that the original commands returned
0 for staged changes and an empty test directory. The updated commands returned
1 and 8 respectively, while a clean tracked tree returned 0.

The updated CTest command was rerun against the five existing local builds:
Windows Debug/Release each passed 18 cases with 1 capability skip; WSL
Debug/Release/ASan-UBSan each passed 17 cases with 1 root permission skip. There
were no failures. Both Windows and Linux CTest rejected an empty directory with
exit 8; the clean Git control returned 0 and staged/unstaged content changes
returned 1 against HEAD. These checks reused the already validated binaries;
no rebuild or hosted GitHub run was claimed for this guard-only change.
