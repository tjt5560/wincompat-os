# Contributing to WCOS (outline)

Clean-room, IP, asset, trademark and contribution-certification rules:
[docs/CLEAN_ROOM_AND_IP_GUIDELINES.md](docs/CLEAN_ROOM_AND_IP_GUIDELINES.md) (canonical). Open PRs
with the [PR template](.github/pull_request_template.md), which includes the provenance checkboxes.

## 1. Before you start
- Read and accept the clean-room rules: [docs/CLEAN_ROOM_AND_IP_GUIDELINES.md](docs/CLEAN_ROOM_AND_IP_GUIDELINES.md).
  Contributors who have seen Microsoft source (leaked, Shared Source, WRK or other) or disassembled
  Microsoft binaries must not implement or review in the affected area (compat/, kernel/ or drivers/).
- File the declaration of taint before your first contribution.
- Read the team spec for the area (`<team>/M1_SPEC.md`) and [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
- Larger or cross-team changes: open an RFC first (`docs/rfcs/`, template TBD).

## 2. Sign-off (DCO)
Every commit carries `Signed-off-by: Name <email>` (use `git commit -s`), certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). No CLA. Commits without
sign-off fail CI (DevEx M1 adds the check).

## 3. Sources and citations
- Cite the public document or black-box test for any Windows behaviour you implement, in the commit
  message or a code comment.
- Never paste code from proprietary sources or from projects with incompatible licenses.
- New files start with an SPDX header (see [docs/OPEN_SOURCE.md](docs/OPEN_SOURCE.md)).

## 4. Code style
| Language | Style | Tooling |
|---|---|---|
| C (compat, kernel userland) | Wine style for compat (4-space indent, C11, no C++ comments in Wine-derived files); Linux style for kernel patches (`scripts/checkpatch.pl`) | `clang-format` config (DevEx M1) |
| Rust (if adopted) | `rustfmt` defaults, `clippy -D warnings` | |
| Python (tools/tests) | PEP 8, type hints for new modules | `ruff` |
| Shell scripts | `set -euo pipefail`, `shellcheck` clean | |
| Commits | imperative subject ≤ 72 chars prefixed by area (`compat:`, `kernel:`, `shell:`…), body explains why | |

## 5. Pull request workflow
1. Branch from `main`; keep PRs small (≤ 400 changed lines where possible).
2. Run `make test` and `make smoke` locally (and `make smoke-all` for kernel/boot changes).
3. Add or update tests: every bug fix gets a regression test; every new Win32 function gets a
   fixture or conformance test; every new smoke test goes into `testing/smoke/suite.toml`.
4. Open the PR with the PR template: what/why, provenance (sources cited, third-party code/assets,
   AI assistance), DCO, originality certification, and test evidence (paste the smoke summary line).
5. Review: one approval from the owning team (CODEOWNERS); two for kernel ABI, security, or
   clean-room-sensitive areas; Legal spot-checks.
6. CI must be green; red main blocks merges except reverts.
7. Squash or rebase merge; no merge commits on main.

## 6. Testing expectations
- Unit tests next to the code (`<component>/tests/`), sanitizer builds for C parsers.
- Smoke tests: TOML entries with expected exit code and output; tag `fast` if < 30 s.
- Never mark a feature done unless a test shows it working.

## 7. Reporting bugs and security issues
- Bugs: issue template with app name/version, AppDB entry, logs (`testing/results/` format).
- Security: private disclosure address (to be set up by Security M2); never in public issues.
