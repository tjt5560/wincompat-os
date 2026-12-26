<!-- SPDX-License-Identifier: MPL-2.0 -->
# CI

- `.github/workflows/ci.yml` is the GitHub Actions pipeline. CI is GitHub Actions on the public GitHub
  mirror, run by the nightly public sync. **It has run there**: runs 49462928740 and 49664281901 both
  failed on `build-test`, which is Compat's peloader CLI test and is being fixed. Only the new `rust`
  job hasn't run yet; its first run comes after tonight's push (2026-12-15). The private repo stays
  local with no remote.
- The same steps run locally with `make check` (unit + ASan + CLI tests, fast and slow smoke suites,
  QEMU boots of the distro kernel and the WCOS kernel).
- Planned (DevEx M1): self-hosted runner with KVM so boot tests run on every change; nightly kernel
  rebuild; retention of smoke results (JUnit XML) and boot logs.
