<!-- SPDX-License-Identifier: MPL-2.0 -->
# DevEx / Tooling / Infrastructure — Milestone 1 (stub, due M1 (month 1), ongoing)

**Goal:** every engineer can build, test and debug any component with one command, and CI gates every merge.

- **Now (M0):** top-level `Makefile` (`make test / smoke / kernel / boot / smoke-all / check`), `tools/install-deps.sh`, `.github/workflows/ci.yml` (CI is GitHub Actions on the public GitHub mirror, run by the nightly public sync; it has run there, and runs 49462928740 and 49664281901 both failed on `build-test`, Compat's peloader CLI test, which is being fixed; only the new `rust` job hasn't run yet, first run after tonight's push, 2026-12-15; the private repo stays local with no remote).
- **M1 deliverables:** hosted git + code review; CI with KVM-capable self-hosted runners; build cache (ccache/sccache, kernel and Wine artifacts); reproducible build containers; `reuse lint`, DCO check, clang-format/shellcheck/ruff; symbol server + crash report collection; GDB-over-QEMU recipe (`qemu -s -S`) documented.
- **Acceptance (draft):** clean clone → `make check` green in ≤ 30 min on an 8-core machine; incremental PE loader rebuild + tests ≤ 10 s; CI p90 ≤ 20 min.
- **Staffing:** 4.
