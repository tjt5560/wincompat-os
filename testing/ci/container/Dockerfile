# SPDX-License-Identifier: MPL-2.0
# WCOS CI parity image (testing/ci/container/). One image for every job in .github/workflows/ci.yml.
# GitHub builds it from this file in each job (no registry, no login; buildx GHA layer cache), and
# 'make ci-local' / testing/ci/ci_local.sh builds the same file with podman or docker.
#
# Pins:
#  - base: debian:trixie-20261218 (Debian 13 Trixie, matching the box and WCOS guest rootfs so
#    libgtk-4-dev 4.18 and libgtk4-layer-shell-dev 1.0.4 are native distro packages), pinned by its
#    multi-arch index digest.
#  - apt: every package comes from the Debian snapshot archive at DEBIAN_SNAPSHOT, so a rebuild gets
#    the same package versions (gcc, mingw-w64, clang, QEMU, GTK 4.18, Python) instead of "latest".
#    The resolved versions are written to /etc/wcos-ci/versions.txt and printed by every job.
#  - Rust 1.85.1 (rustfmt, clippy) and cargo-deny 0.18.3, the pins of the ci.yml rust job.
#  - Python packages: testing/ci/requirements-ci.txt (exact pins), the list build-test installs from.
# Bump a pin by editing this file; testing/ci/test_ci_container.py checks that the pins stay exact.
FROM docker.io/library/debian:trixie-20261218@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c

ARG DEBIAN_SNAPSHOT=20261223T082556Z
ARG RUST_VERSION=1.85.1
ARG CARGO_DENY_VERSION=0.18.3
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8 \
    RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/cargo-deny/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    WCOS_CI_CONTAINER=1
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Point apt at the snapshot of the Debian archive (debian + debian-security) for reproducible versions.
# snapshot.debian.org uses https, and the base image has no CA bundle, so ca-certificates is
# installed first from the regular archive (the only package not taken from the snapshot).
RUN set -eux; apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends ca-certificates; \
    sed -i -E "s#^URIs: https?://deb\.debian\.org/(debian(-security)?)/?#URIs: https://snapshot.debian.org/archive/\1/${DEBIAN_SNAPSHOT}/#" \
        /etc/apt/sources.list.d/debian.sources; \
    grep -n '^URIs:' /etc/apt/sources.list.d/debian.sources; \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99wcos-snapshot; \
    rm -rf /var/lib/apt/lists/*

# Union of the ci.yml apt lists, plus what those jobs take from the GitHub runner image:
#   build-test: build-essential gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 python3
#               python3-dbus-next dbus (dbus-daemon) for compat.launcher-scan-step (WCOS_REQUIRE_DBUS=1)
#   boot:       build-essential qemu-system-x86 busybox-static cpio xz-utils flex bison bc libelf-dev libssl-dev
#   fuzz:       build-essential clang-19 libclang-rt-19-dev make python3 python3-venv
#   tsan:       build-essential clang python3 ('clang' on trixie is clang-19)
#   rust:       g++ + libgtk-4-dev libgtk4-layer-shell-dev libgtk4-layer-shell0 pkg-config (for shell/native)
#               + the rustup toolchain below
#   runner baseline the scripts use: git curl wget ca-certificates rsync zstd file python3-pip sudo kmod procps
RUN set -eux; apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends \
      build-essential gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 python3 python3-pip python3-venv python3-dev \
      qemu-system-x86 busybox-static cpio openssl python3-yara 7zip xz-utils flex bison bc libelf-dev libssl-dev \
      clang clang-18 libclang-rt-18-dev clang-19 libclang-rt-19-dev \
      libgtk-4-dev libgtk4-layer-shell-dev libgtk4-layer-shell0 pkg-config \
      python3-dbus-next dbus \
      git curl wget ca-certificates rsync zstd file sudo kmod procps; \
    rm -rf /var/lib/apt/lists/*; \
    git config --system --add safe.directory '*'

# Pinned 7za.exe for the CI-only pre-run gate check (testing/ci/check_prerun_gate_strict.py): the
# official 7-Zip 26.06 extra archive and its x64/7za.exe member, both checked against the pins in
# compat/apps/corpus.toml (id 7zip-7za-x64-26.06). Fetched only at image build time, like rustup.
RUN set -eux; mkdir -p /opt/wcos-ci/apps; cd /tmp; \
    curl --proto '=https' --tlsv1.2 -fsSL -o 7z2606-extra.7z https://github.com/ip7z/7zip/releases/download/26.06/7z2606-extra.7z; \
    echo "396c180f12d2247c24b0b1fcd482c6fc2a2700f61211ffede1061dd971f5e104  7z2606-extra.7z" | sha256sum -c -; \
    7zz e -y -o/opt/wcos-ci/apps 7z2606-extra.7z x64/7za.exe; \
    echo "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa  /opt/wcos-ci/apps/7za.exe" | sha256sum -c -; \
    chmod 0644 /opt/wcos-ci/apps/7za.exe; rm -f 7z2606-extra.7z

# Pinned Rust toolchain + cargo-deny (ci.yml rust job), installed with the official rustup-init.
RUN set -eux; \
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh; \
    sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
       --component rustfmt --component clippy; \
    rm /tmp/rustup-init.sh; \
    # cargo-deny gets its own bin dir, as on the runner where it is not next to cargo: the change-gate
    # tests (test_make_test_rust_optout.MissingCargoDeny) hide it by dropping its PATH dir and must keep cargo.
    cargo install --locked --root /usr/local/cargo-deny --version "${CARGO_DENY_VERSION}" cargo-deny; \
    rm -rf "${CARGO_HOME}/registry" "${CARGO_HOME}/git"; \
    chmod -R a+rwX "${RUSTUP_HOME}" "${CARGO_HOME}"; test -x /usr/local/cargo-deny/bin/cargo-deny; test ! -e "${CARGO_HOME}/bin/cargo-deny"

# Python dependencies: the single pinned list (build-test installs from the same file).
COPY requirements-ci.txt /etc/wcos-ci/requirements-ci.txt
RUN set -eux; \
    if grep -qvE '^[[:space:]]*(#|$)' /etc/wcos-ci/requirements-ci.txt; then \
      python3 -m pip install --no-cache-dir --break-system-packages -r /etc/wcos-ci/requirements-ci.txt; \
    else echo "requirements-ci.txt: no active requirements"; fi

# Record the toolchain versions (printed at the start of every job, saved with ci-local results).
RUN set -eux; { \
      echo "image: wcos-ci (testing/ci/container/Dockerfile)"; \
      echo "base: debian:trixie-20261218@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c"; \
      echo "apt snapshot: ${DEBIAN_SNAPSHOT}"; \
      . /etc/os-release; echo "os: ${PRETTY_NAME}"; \
      echo "gcc: $(gcc -dumpfullversion)"; \
      echo "x86_64-w64-mingw32-gcc: $(x86_64-w64-mingw32-gcc -dumpversion)"; \
      echo "i686-w64-mingw32-gcc: $(i686-w64-mingw32-gcc -dumpversion)"; \
      echo "clang: $(clang --version | head -1)"; \
      echo "clang-19: $(clang-19 --version | head -1)"; \
      echo "python3: $(python3 --version 2>&1)"; \
      echo "dbus-next: $(python3 -c 'import importlib.metadata as m; print(m.version("dbus-next"))')"; \
      echo "dbus-daemon: $(dbus-daemon --version | head -1)"; \
      echo "gtk4: $(pkg-config --modversion gtk4)"; \
      echo "gtk4-layer-shell-0: $(pkg-config --modversion gtk4-layer-shell-0)"; \
      echo "qemu: $(qemu-system-x86_64 --version | head -1)"; \
      echo "rustc: $(rustc --version)"; echo "cargo: $(cargo --version)"; \
      echo "clippy: $(cargo clippy --version)"; echo "rustfmt: $(cargo fmt --version)"; \
      echo "cargo-deny: $(cargo-deny --version)"; \
      echo "--- dpkg (selected)"; \
      dpkg-query -W -f '${Package} ${Version}\n' build-essential gcc g++ gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 \
        binutils-mingw-w64-x86-64 mingw-w64-common clang clang-18 clang-19 libclang-rt-18-dev libclang-rt-19-dev \
        libgtk-4-dev libgtk4-layer-shell-dev libgtk4-layer-shell0 pkg-config \
        python3 python3-dbus-next python3-yara dbus qemu-system-x86 busybox-static cpio openssl libssl-dev libelf-dev flex bison make; \
      echo "--- pip freeze (system)"; python3 -m pip freeze --break-system-packages 2>/dev/null || true; \
    } > /etc/wcos-ci/versions.txt; cat /etc/wcos-ci/versions.txt
# Jobs run as an unprivileged user, like the hosted runner's 'runner' account (uid 1001): ci.yml passes
# --user "$(id -u):$(id -g)" and ci_local.sh uses this 'ci' user. Some tests skip as root (compat.launcher-unit).
RUN useradd -m -u 1001 -U -s /bin/bash ci
WORKDIR /work
