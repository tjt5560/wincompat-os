# Next actions and blockers (as of Dec 14, 2026)

## Top recommended next steps
1. **Import Wine as `compat/wine` and run one corpus app through it on the WCOS kernel in QEMU.**
   Build Wine (WoW64 mode) on the box, add it to the initramfs or a small disk image, point
   binfmt_misc at it, and boot-test a console app. This turns the M0 demo into the real M1 path.
2. **Get KVM-capable compute and set up CI with a remote** (needs tjt5560's choice of host and
   budget). Without KVM, VM tests run under TCG; acceptable for tiny initramfs boots (≈4 s) but not
   for a full desktop image or stress tests.
3. **Decide licenses, DCO and name** ([OPEN_SOURCE.md](OPEN_SOURCE.md) `6) so SPDX headers and a
   `LICENSES/` folder can be added before any outside contribution.
4. **Shell toolkit spike (ADR-0003)** against an existing wlroots compositor (labwc) in a QEMU
   image with virtio-gpu: render a real taskbar + Start menu as layer-shell clients.
5. **Seed the M1 app corpus (Testing):** `testing/corpus/m1.toml` with 10 redistributable apps
   (URL + SHA-256), and extend `wcos-peload --coverage` to output JSON and to read Wine `.spec`
   files so coverage reflects Wine rather than the prototype shim.

## Further actions (by team)
| Team | Next action |
|---|---|
| Kernel | systemd-based disk image booted via OVMF/UEFI in QEMU; pstore; ntsync selftests in smoke |
| Compat | PE loader: JSON output, export directory, delay imports, TLS directory parsing (for the AppDB scanner) |
| Graphics | evaluate wlroots compositor base; virtio-gpu boot to a Wayland session in QEMU |
| Shell | turn the mockup into a click-through prototype for a first 5-user hallway test |
| Testing | add UEFI boot test; nightly kernel rebuild; flaky tracking in summary.json |
| Security | secret scanning + SBOM in CI; Secure Boot plan with MOK enrolment |
| Installer | paper prototype of the ≤ 6-click flow; systemd-repart layout with A/B slots |
| DevEx | clang-format/shellcheck/ruff configs; DCO check; ccache for kernel |
| Legal | counsel review of LEGAL_CLEANROOM.md; trademark search |

## Blockers and constraints (honest)
| Blocker | Impact | Unblock by |
|---|---|---|
| **One shared box, no team.** The charter assumes ~60 engineers; today there is one AI assistant working on a shared Linux box that also runs tjt5560's other projects. | M1 dates (M4–M12) are not achievable at this staffing; work is limited to foundations, prototypes and specs | hiring/contracting plan, or re-baselining the milestones around a small team |
| **No real hardware.** Everything ran in QEMU on a VM. | Drivers M1, Graphics on real GPUs, Secure Boot, installer tests impossible | 2 reference PCs + remote-management kit (tjt5560's mini PC could be a test machine only if he agrees; it's currently dedicated to AI work) |
| **No KVM** on the box (`/dev/kvm` absent). | slow emulation for anything bigger than an initramfs | KVM-capable runner or cloud bare-metal |
| **Compute limits:** 8 vCPU, 15 GB RAM, ~70 GB free disk shared with other work. | kernel build 4 min is fine; Wine + Mesa + full images will strain disk and time; parallel farm impossible | dedicated build machine |
| **No git remote / CI host** (by instruction). | CI workflow is untested; no code review | tjt5560 picks a host (e.g. private GitHub repo) |
| **Legal review not done.** | no external contributions should be accepted yet | counsel engagement |
| **Licensing undecided.** | M0 files lack SPDX headers | tjt5560's decision on OPEN_SOURCE.md |
