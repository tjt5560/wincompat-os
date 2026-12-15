# CI

- `.github/workflows/ci.yml` is the intended GitHub Actions pipeline. **It has never run**: the repo
  has no remote yet (by instruction), so the workflow file itself is unverified.
- The same steps run locally with `make check` (unit + ASan + CLI tests, fast and slow smoke suites,
  QEMU boots of the distro kernel and the WCOS kernel).
- Planned (DevEx M1): self-hosted runner with KVM so boot tests run on every change; nightly kernel
  rebuild; retention of smoke results (JUnit XML) and boot logs.
