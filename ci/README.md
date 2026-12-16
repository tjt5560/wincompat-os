# CI

- `.github/workflows/ci.yml` is the GitHub Actions pipeline. CI is GitHub Actions on the public GitHub
  mirror, run by the nightly public sync. **It has not run there yet**: the first run comes after
  tonight's push (2026-12-15), so the workflow file itself is unverified on GitHub Actions. The private
  repo stays local with no remote.
- The same steps run locally with `make check` (unit + ASan + CLI tests, fast and slow smoke suites,
  QEMU boots of the distro kernel and the WCOS kernel).
- Planned (DevEx M1): self-hosted runner with KVM so boot tests run on every change; nightly kernel
  rebuild; retention of smoke results (JUnit XML) and boot logs.
