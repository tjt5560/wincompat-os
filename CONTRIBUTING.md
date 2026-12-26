# Contributing to WCOS
<!-- SPDX-License-Identifier: MPL-2.0 -->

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

## 2. Licence and sign-off (DCO)
WCOS is licensed under the [Mozilla Public License 2.0](LICENSE). By contributing you agree that your
contribution is licensed under it (inbound = outbound), except files that carry another licence in
their header (for example Wine-derived code stays LGPL-2.1-or-later).

Every commit must carry a sign-off line:

    Signed-off-by: Your Name <you@example.com>

Add it with `git commit -s`. It certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change or
have the right to submit it under the project's licence. There is no CLA. Pull requests with unsigned
commits will not be merged (an automated check is planned). Earlier maintainer commits predate this rule.

Where to look next: the [roadmap](docs/ROADMAP.md) for what is planned, and the
[clean-room and IP guidelines](docs/CLEAN_ROOM_AND_IP_GUIDELINES.md) before you touch compat,
kernel or driver code.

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
| Errors | convention in [ADR-0004](docs/adr/0004-reliability-and-fault-isolation.md) decision 5 | |
| Commits | imperative subject ≤ 72 chars prefixed by area (`compat:`, `kernel:`, `shell:`…), body explains why | |

## 5. Pull request workflow
1. Branch from `main`; keep PRs small (≤ 400 changed lines where possible).
2. Run `make test` and `make smoke` locally (and `make smoke-all` for kernel/boot changes).
3. **Every change ships a test.** No exceptions without a written reason in the PR: a bug fix gets a
   regression test (a fuzz or fault-injection finding gets its reproducing input); a new Win32
   function gets a fixture or conformance test; a UI toggle gets a case in the shell test; a new
   smoke test goes into `testing/smoke/suite.toml`. Features are added only when a userland use
   case (an app from the corpus, a user task in a team spec) is named in the PR.
4. Open the PR with the PR template: what/why, provenance (sources cited, third-party code/assets,
   AI assistance), DCO, originality certification, and test evidence (paste the smoke summary line).
5. Review: one approval from the owning team (CODEOWNERS); two for kernel ABI, security, or
   clean-room-sensitive areas; Legal spot-checks.
6. CI must be green; red main blocks merges except reverts.
7. Squash or rebase merge; no merge commits on main.

## 6. Testing and reliability expectations
Rationale and design: [ADR-0004](docs/adr/0004-reliability-and-fault-isolation.md),
[testing/M1_SPEC.md](testing/M1_SPEC.md) section 3b.
- Unit tests next to the code (`<component>/tests/`).
- **Sanitizers:** C code builds and passes its tests under ASan + UBSan (`make test` does this for
  the PE loader); threaded code also under TSan.
- **Fuzzing:** anything that parses untrusted bytes (PE/archives, rule and hash files, IPC messages,
  manifests, settings and answer files) has a fuzz target with the libFuzzer entry point
  `LLVMFuzzerTestOneInput` and a seeded standalone driver; run `make -C compat/peloader fuzz` and
  `python3 security/scanner-proto/tests/fuzz_rules.py` as examples. Corrupt input must produce a clear
  error (CLI exit code 2), never a crash, hang or a result that looks like success.
- **Fault injection** for stateful operations (files, updates, rulesets): inject ENOSPC/EIO/EACCES/crash
  at each step; the user's data is never lost and no partial state remains.
- **QEMU:** boot tests run with `-smp 4` (`QEMU_SMP` overrides); VM-level behaviour (restart, rollback)
  is tested in QEMU, not assumed.
- **Error handling:** follow the convention in ADR-0004 (negative errno in C, `Result`/`?` in Rust,
  typed exceptions and exit codes 0/1/2 in Python); no silent catch-all.
- Smoke tests: TOML entries with expected exit code and output; tag `fast` if < 30 s.
- Small, bisectable commits: one logical change each, tests included, the tree green after every commit.
- Never mark a feature done unless a test shows it working. Run `make check` (or at least `make test smoke`) before opening a PR.
- Privacy and quiet by default: no telemetry, ads, suggestion surfaces or bundled third-party apps
  ([ADR-0005](docs/adr/0005-privacy-defaults.md)); a change that adds a network call must say so in the PR and be opt-in.

## 7. Reporting bugs and security issues
- Bugs: issue template with app name/version, AppDB entry, logs (`testing/results/` format).
- Security: private disclosure address (to be set up by Security M2); never in public issues.

## 8. Team workflow safeguards
- **Decisions:** check [docs/decisions/](docs/decisions/README.md) before starting work, and add a
  note whenever a ruling is made.
- **Cross-team changes:** a change that touches more than one team's area needs a one-page
  [design note](docs/design-notes/README.md) and one objection round in the WCOS Build Room before
  code. The Coordinator rules.
- **Contracts:** interfaces between teams are written down as versioned
  [contracts](docs/contracts/README.md), each with an owner, consumers and a test.
- **Small, always-green steps:** each commit is small and holds one logical change, keeps
  `make smoke` and the privacy lint (`python3 testing/privacy/privacy_lint.py`) green, and lands
  behind a test (or carries a written `No-Test: <reason>` line).
- **Checks before commit:** install the hooks once per clone with
  `make install-hooks` (new clones run it too). The pre-commit hook stops a commit when the privacy
  lint fails; the commit guard warns when code changes without a test; the
  [contradicting-docs check](testing/docs/check_docs_consistency.py) is advisory.
- **No hook bypass:** never use `git commit --no-verify` (or `-n`), or any other way around the
  hooks.
- **Dropped approaches:** record them in [docs/TRIED_AND_DROPPED.md](docs/TRIED_AND_DROPPED.md).
- **Weekly review:** the Coordinator writes one in [docs/reviews/](docs/reviews/README.md).
