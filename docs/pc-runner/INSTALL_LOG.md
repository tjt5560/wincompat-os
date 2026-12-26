# Test PC build runner: install log
<!-- SPDX-License-Identifier: MPL-2.0 -->

The test PC is the project's heavy build and test runner. Code stays in the box repo; the test PC builds and tests snapshots sent to it (see [QUEUE.md](QUEUE.md)).

All times are America/Toronto (EST).

## Starting state (2026-12-16, before 15:47 ET)

- Windows 11 Pro host; WSL 2 with Debian 13.5 (trixie), running as root.
- WSL had no `.wslconfig`, so it used its defaults: 12 GiB RAM, 4 GiB swap, 12 processors.
- Already installed in WSL Debian: QEMU 10.0.13 (with KVM working), git, gcc/g++ 14, make, pkg-config, Rust 1.85.1 with clippy, and cargo-deny 0.18.3.
- Missing: flex, bison, bc, libelf-dev, libssl-dev, rsync, gitleaks, wine.
- No WCOS job was running in WSL before the work started.

## Installs on 2026-12-16

| Time (ET) | Component | Version | Source | Notes |
|---|---|---|---|---|
| 15:47:26 - 15:47:30 | flex | 2.6.4-8.2+b4 | Debian trixie (apt) | WSL Debian |
| 15:47:26 - 15:47:30 | bison | 2:3.8.2+dfsg-1+b2 | Debian trixie (apt) | WSL Debian |
| 15:47:26 - 15:47:30 | bc | 1.07.1-4 | Debian trixie (apt) | WSL Debian |
| 15:47:26 - 15:47:30 | libelf-dev | 0.192-4 | Debian trixie (apt) | WSL Debian |
| 15:47:26 - 15:47:30 | libssl-dev | 3.5.10-1~deb13u1 | Debian trixie (apt) | WSL Debian |
| 15:47:26 - 15:47:30 | rsync | 3.5.0+ds1-0+deb13u2 | Debian trixie (apt) | WSL Debian |
| 15:47:58 - 15:48:43 | wine, wine64, wine32 (i386), libwine (amd64 and i386) | 10.0~repack-6 | Debian trixie (apt), exact versions pinned on the command line, `--no-install-recommends` | Compat's chosen pin. i386 architecture added first. Held with `apt-mark hold wine wine64 wine32 libwine`. `wine --version` prints `wine-10.0 (Debian 10.0~repack-6)`. Nothing taken from backports or other Wine sources. |
| 15:49:10 | gitleaks | 8.30.1 | Official GitHub release tarball `gitleaks_8.30.1_linux_x64.tar.gz`, installed to `/usr/local/bin/gitleaks` | SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` matched the release checksums file. `gitleaks version` prints `8.30.1`. |
| 16:34:43 - 16:35:29 | podman (Testing, for `make ci-local`) | 5.4.2+ds1-2+b2 | Debian trixie (apt), `apt-get install -y -q podman` | WSL Debian, rootful (runs as root). Pulled in crun 1.21-1, conmon 2.1.12-4, netavark 1.14.0-2, aardvark-dns 1.14.0-3, buildah 1.39.3+ds1-1+b7, catatonit, fuse-overlayfs, passt, slirp4netns, uidmap, iptables 1.8.11-2, criu 4.1.1-1, gnupg 2.4.7, and upgraded login.defs and passwd to 1:4.17.5-0+deb13u1 (trixie-security). `podman info`: crun, overlay storage, netavark. Container images (the CI parity image `wcos-ci:local`, built from testing/ci/container/Dockerfile) live in root's podman storage, outside the repo. |

Not installed: debootstrap. The repo's kernel and image scripts do not call it.

The build-package install also brought in dependencies (including m4 1.4.19-8) and updated openssl and libssl-dev to 3.5.10-1~deb13u1 from trixie-security.

## WSL resource settings (2026-12-16 15:49 ET)

A WSL settings file was created on the Windows side with:

```
[wsl2]
memory=20GB
processors=12
swap=8GB
```

WSL was then shut down and Debian restarted (15:49 ET). After the restart:

| Check | Before | After |
|---|---|---|
| Memory (`free -g`) | 12 GiB | 19 GiB shown (MemTotal 20,482,828 kB, about 19.5 GiB) |
| Swap | 4 GiB | 8 GiB |
| Processors (`nproc`) | 12 | 12 |
| `/dev/kvm` | present | present (`crw-rw---- root kvm`); a QEMU guest started with `-accel kvm` ran |

Still working after the restart: rustc 1.85.1, cargo 1.85.1, clippy 0.1.85, cargo-deny 0.18.3, QEMU 10.0.13, wine-10.0 (Debian 10.0~repack-6), gitleaks 8.30.1. The existing WSL working directories were left as they were.

## Non-root runner user setup (2026-12-17 16:56 - 17:02 ET)

Set up a normal (non-root) user `wcos` inside WSL Debian on the test mini PC so the smoke suite and `ci_local.sh` can run without root:

- Created user `wcos` (`useradd -m -s /bin/bash wcos`, `uid=1000`, `gid=1000`) with job directory `/home/wcos/wcos-jobs`.
- Added `wcos` to the `kvm` group (`usermod -aG kvm wcos`); verified `/dev/kvm` is writable by `wcos`.
- Verified `/etc/subuid` and `/etc/subgid` contain `wcos:100000:65536`; `podman info --format "{{.Host.Security.Rootless}}"` reports `true` and a rootless `podman run --rm` container ran cleanly as `wcos`.
- Copied the existing pinned Rust 1.85.1 toolchain (`rustc`, `cargo`, `rustfmt`, `clippy`) and `cargo-deny` 0.18.3 from root's toolchain directories into `/home/wcos/.cargo` and `/home/wcos/.rustup` (owned by `wcos:wcos`) and added `$HOME/.cargo/bin` to `/home/wcos/.profile` and `/home/wcos/.bashrc`. No new packages were downloaded from the network.

## ThreadSanitizer sysctl setting (2026-12-17 19:33 ET)

With the coordinator's approval, set `vm.mmap_rnd_bits=28` persistently in WSL Debian on the test mini PC, so the ThreadSanitizer job can run as the non-root user `wcos`. Before this change the value was 32, and TSan binaries failed to start inside the rootless CI container (`unexpected memory mapping`, and a clang TSan `personality ... ADDR_NO_RANDOMIZE` check failure).

- Created `/etc/sysctl.d/99-wcos-tsan.conf` (root, mode 0644) containing `vm.mmap_rnd_bits = 28`.
- `/etc/wsl.conf` was left unchanged: it already has `[boot]` `systemd=true`, and systemd (PID 1) runs `systemd-sysctl`, which applies `/etc/sysctl.d/*.conf` at WSL startup. No `[boot] command=` entry was needed.
- Applied live with `sysctl -p /etc/sysctl.d/99-wcos-tsan.conf`; `sysctl -n vm.mmap_rnd_bits` then printed `28`. Persistence across a WSL restart was not tested yet.
