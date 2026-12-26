# Testing references: Wine and Proton test and CI setups
<!-- SPDX-License-Identifier: MPL-2.0 -->

Owner: Testing. Written 2026-12-15 (ET). Ideas and architecture only; no code copied. Sources read 2026-12-15.

## Sources and licenses

| Source | License (as stated) | Could WCOS reuse it? |
|---|---|---|
| Wine ([LICENSE](https://gitlab.winehq.org/wine/wine/-/blob/master/LICENSE)), incl. its tests and `winetest` | LGPL-2.1-or-later | Yes, under LGPL terms (clean-room guide 4.5): keep notices, mark changes, ship source. Running Wine's tests unmodified needs no relicensing. |
| Wine Testing ([wiki](https://gitlab.winehq.org/wine/wine/-/wikis/Wine-Testing)) | Wiki says "licensed as LGPL"; exact version not checked | Probably yes under LGPL; confirm the version in [winehq/tools](https://gitlab.winehq.org/winehq/tools/-/tree/HEAD/testbot) first. |
| Proton top level ([LICENSE](https://github.com/ValveSoftware/Proton/blob/master/LICENSE), [LICENSE.proton](https://github.com/ValveSoftware/Proton/blob/master/LICENSE.proton)) | Multi-licensed; top-level files are BSD-3-Clause | Yes, with the copyright notice and disclaimer kept. Bundled parts (Wine, DXVK, ...) keep their own licenses. |
| steam-runtime-tools ([Debian copyright file](https://repo.steampowered.com/pressure-vessel/snapshots/0.20261110.0/sources/steam-runtime-tools_0.20261110.0.txt)) | Mixed: BSD-2-Clause, MIT, Apache-2.0, LGPL-2.1+, Zlib (some build files GPL) | Per file only; check each file's license before reuse. |

## What Wine does

- **Conformance tests** are PE unit tests of the Windows API. They document Windows behaviour, check that Wine matches it, and catch regressions ([Conformance tests](https://gitlab.winehq.org/wine/wine/-/wikis/Conformance-Tests)).
- **Expected failures:** `todo_wine` marks checks expected to fail on Wine. They are counted separately, and a todo check that starts passing fails the test, so fixes are noticed ([Developer's Guide](https://dl.winehq.org/wine/docs/en/winedev-guide.html)). `broken()` is true only off Wine, for quirks of Windows itself. `skip`/`win_skip` skip tests that do not apply. `flaky`/`flaky_wine` mark checks known to be intermittent ([test.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/wine/test.h)).
- **One runner, many platforms:** `winetest` bundles all tests, can write JUnit XML (`-J`), has a per-test timeout (default 120 s), and uploads results ([main.c](https://gitlab.winehq.org/wine/wine/-/blob/master/programs/winetest/main.c)).
- **Aggregated results:** [test.winehq.org/data](https://test.winehq.org/data/) lists builds as rows and Windows versions and Linux as columns, with failure counts. The [failure patterns](https://test.winehq.org/data/patterns.html) page shows each test configuration across builds and highlights failure modes not seen before.
- **CI on GitLab:** [.gitlab-ci.yml](https://gitlab.winehq.org/wine/wine/-/blob/master/.gitlab-ci.yml) includes [tools/gitlab/test.yml](https://gitlab.winehq.org/wine/wine/-/blob/master/tools/gitlab/test.yml). Merge requests run winetest on Linux (32- and 64-bit) and on Windows 10 21H2 runners (32- and 64-bit); the Windows MR jobs run only the tests whose directories the MR changed (`winetest.args`, built in [build.yml](https://gitlab.winehq.org/wine/wine/-/blob/master/tools/gitlab/build.yml)). Triggered runs on the default branch cover 32-bit, WoW64 and 64-bit on Debian and Windows. Logs and JUnit XML are kept as artifacts.
- **Test correctness gate:** merge requests that modify a test are run on a set of Windows machines using the Testing, and tests that fail there are not committed. VMs are reset to a clean snapshot before each run.
- **Regressions:** [regression testing](https://gitlab.winehq.org/wine/wine/-/wikis/Regression-Testing) uses `git bisect`, and points first to the automated results.

## What Proton does

- Proton is Wine plus extras, built mostly inside a container (the Proton SDK) ([README](https://github.com/ValveSoftware/Proton/blob/master/README.md)).
- The public repo has no `.github/workflows` (only issue templates), so we found no public Proton CI or test-harness configuration. Valve's internal testing was not verified.
- The build disables tests in bundled components (for example `--disable-tests` in [Makefile.in](https://github.com/ValveSoftware/Proton/blob/master/Makefile.in)).
- Proton's [AGENTS.md](https://github.com/ValveSoftware/Proton/blob/master/AGENTS.md) says it accepts no LLM/AI contributions, including to its Wine submodule. Do not send AI-written patches upstream to Proton.

## Ideas for WCOS (small, our own implementation)

1. **Expected-failure field** in `suite.toml` (for example `expect_fail = "reason, owner, commit"`): a known failure does not turn main red, but an unexpected pass fails so the entry gets updated. Like `todo_wine`, count these apart from passes.
2. **Flaky marking per entry or per runner** (for example `flaky_on = ["minipc-kvm"]`), linked to the row in `testing/regression/FLAKES.md`. Report flaky results separately instead of retrying silently.
3. **Results matrix for the future AppDB/corpus report:** one row per commit or image hash, one column per runner (box TCG, test mini PC KVM/WHPX), built from the existing `summary.json` runner and `machine.qemu_accel` fields.
4. **Failure-pattern view:** highlight a status or failure text not seen in earlier runs of the same entry, to spot new regressions and new flakes.
5. **Changed-area selection in CI:** like Wine's MR runs, map changed paths to suite tags so `.github/workflows/ci.yml` runs the affected entries first, then the full `fast` set.
6. **Clean-state rule:** record the image sha256 and a fresh overlay per QEMU run (smoke.py already records image hashes), as the Testing resets its VMs.
7. Optionally run Wine's own conformance tests unmodified on WCOS as a compatibility measure. Record the Wine version and keep the LGPL notices.

## Not reusable / clean-room notes

- Take ideas and architecture only. Any reused Wine code keeps LGPL-2.1+ notices; Proton top-level code keeps its BSD notice.
- ReactOS is reading-only for architecture (clean-room guide). It was not used for this file.
- Wine's tests describe Windows behaviour from black-box testing, which the guide allows as a source. Do not copy Microsoft test code.
