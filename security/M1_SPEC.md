# Security & Trust — Milestone 1 (stub, due M10)

**Goal:** Secure Boot and code signing for every boot component and package.

- **Design direction:** shim (Microsoft-signed, standard Linux path) → systemd-boot → signed unified kernel image (UKI); kernel module signing; package/image signing keys in HSM; user-enrolled keys (MOK) supported so users can run their own builds (also an LGPL/GPL user-freedom requirement, see docs/OPEN_SOURCE.md).
- **Acceptance (draft):** boots with Secure Boot enabled on both reference PCs; unsigned kernel/module refused; key-rotation drill done; signing in CI without exposing private keys to runners.
- **Also from day one:** secrets never in the repo (.gitignore + secret scanning in CI), dependency SBOM per build.
- **Staffing:** 4.
