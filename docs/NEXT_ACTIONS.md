# Next actions and blockers (as of Dec 14, 2026)

## Top recommended next steps
1. **Wine bring-up: DONE as a harness (Dec 14, 21:08).** Debian's Wine 10.0 runs real apps on the
   7.3.9-wcos kernel in QEMU: 7-Zip 26.06 7zr.exe (32-bit) compress/extract with matching SHA-256,
   the 7-Zip x64 installer (silent), installed 64-bit 7z.exe, cmd, reg, and notepad/winemine under
   Xvfb ([compat/WINE_BRINGUP.md](compat/WINE_BRINGUP.md)). Next, in order (CompatBot):
   1. TestBot adds the proposed `boot.qemu.wine-7zip` smoke entry (text in WINE_BRINGUP.md).
   2. Grow `compat/apps/corpus.toml` to 10 redistributable apps (console + GUI + 3 installers), each
      with a scripted check in `kernel/boot/guest/wcos-wine-tests.sh` (or one script per app).
   3. Check and enable ntsync use in Wine and record a wait-latency benchmark.
   4. Build Wine from source as `compat/wine` (WoW64 mode, no i386 multiarch) and swap it into the
      rootfs; compare results with the Debian package.
   5. Point binfmt_misc at Wine in the guest so `./app.exe` works directly.
   6. Run GUI apps under a real compositor (labwc + Wine Wayland driver) with input automation.
   7. Optionally pre-create the Wine prefix at image build time to cut the 56 s wineboot from
      every TCG run (keep one test that creates it from scratch).
2. **Get KVM-capable compute and set up CI with a remote** (needs tjt5560's choice of host and
   budget). Without KVM, VM tests run under TCG; acceptable for tiny initramfs boots (≈4 s) but not
   for a full desktop image or stress tests.
3. **Decide licenses, DCO and name** ([OPEN_SOURCE.md](OPEN_SOURCE.md) section 6) so SPDX headers and a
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

## Built-in security suite (added Dec 14, 2026)

Done: architecture ([security/SECURITY_SUITE_ARCHITECTURE.md](security/SECURITY_SUITE_ARCHITECTURE.md)),
full M1 spec and M2–M4 roadmap ([../security/M1_SPEC.md](../security/M1_SPEC.md),
[../security/M2_M4_ROADMAP.md](../security/M2_M4_ROADMAP.md)), kernel config proposal
([security/KERNEL_CONFIG_PROPOSAL.md](security/KERNEL_CONFIG_PROPOSAL.md)), on-demand scanner
prototype with EICAR detection and quarantine ([../security/scanner-proto/](../security/scanner-proto/)).

| # | Next action (suite) | Owner | Depends on |
|---|---|---|---|
| S1 | Decide the engine base: ClamAV (GPL-2.0, broad signatures), YARA (BSD-3-Clause, own rules), or both | tjt5560 | — |
| S2 | Kernel team reviews `security-suite.proposed.config` and merges it after the Wine bring-up kernel work settles; rebuild and boot-test | Kernel | Wine bring-up |
| S3 | Extend the prototype: bounded zip/7z/cab unpacking so EICAR inside archives is detected; JSON verdict format frozen | Security | — |
| S4 | nftables firewall baseline prototype in a QEMU guest (inbound default deny, per-app cgroup rules) | Security | nftables in kernel config (S2) |
| S5 | Privilege-separated skeleton: unprivileged seccomp-sandboxed engine worker + minimal broker over a Unix socket; choose D-Bus vs varlink for the UI API | Security | — |
| S6 | Signed definition format (manifest + signature), A/B slots and rollback prototype | Security, Installer/Updates | signing decision |
| S7 | Assemble a licence-checked clean corpus (≥ 10,000 files) for false-positive measurement | Security, Testing | — |
| S8 | Malware-sample lab design and isolation policy (no network, snapshots, no samples in git/CI) | Testing, Security | tjt5560's budget decision |
| S9 | Security Center UI mockup in the shell mockup style, original icons and layout | Shell, Security | — |
| S10 | Counsel review of signature licensing and of section 13 of the clean-room guidelines | Legal | counsel engagement |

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
