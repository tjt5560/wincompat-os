# SPDX-License-Identifier: MPL-2.0
"""Contract tests for the CI parity image and ci-local (testing/ci/container/, testing/ci/ci_local.sh).

They keep the pins exact and the job lists in step: every .github/workflows/ci.yml job runs its steps
through testing/ci/container/run-job.sh inside the image built from testing/ci/container/Dockerfile,
and ci_local.sh knows the same jobs.
"""
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CI = ROOT / "testing" / "ci"
DOCKERFILE = CI / "container" / "Dockerfile"
RUN_JOB = CI / "container" / "run-job.sh"
CI_LOCAL = CI / "ci_local.sh"
REQS = CI / "requirements-ci.txt"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def workflow_jobs():
    text = WORKFLOW.read_text()
    body = text.split("\njobs:\n", 1)[1]
    names = re.findall(r"^  ([a-z][a-z0-9-]*):\s*$", body, re.M)
    blocks = re.split(r"^  [a-z][a-z0-9-]*:\s*$", body, flags=re.M)[1:]
    return dict(zip(names, blocks))


class ContainerPins(unittest.TestCase):
    def test_base_image_pinned_by_digest(self):
        froms = re.findall(r"^FROM\s+(\S+)", DOCKERFILE.read_text(), re.M)
        self.assertEqual(len(froms), 1, froms)
        self.assertRegex(froms[0], r"^docker\.io/library/debian:trixie-\d{8}@sha256:[0-9a-f]{64}$")

    def test_apt_snapshot_and_toolchain_pins(self):
        text = DOCKERFILE.read_text()
        self.assertRegex(text, r"(?m)^ARG DEBIAN_SNAPSHOT=\d{8}T\d{6}Z$")
        self.assertIn("ARG RUST_VERSION=1.85.1\n", text)
        self.assertIn("ARG CARGO_DENY_VERSION=0.18.3\n", text)
        self.assertIn("snapshot.debian.org/archive/\\1/${DEBIAN_SNAPSHOT}", text)
        self.assertIn("/etc/wcos-ci/versions.txt", text)
        # cargo-deny lives apart from cargo, so MissingCargoDeny can hide it without hiding cargo
        self.assertIn("cargo install --locked --root /usr/local/cargo-deny", text)
        self.assertRegex(text, r"PATH=/usr/local/cargo/bin:/usr/local/cargo-deny/bin:")
        # the rust job refuses to run on any other toolchain
        self.assertIn(r'grep -q "^rustc 1\.85\.1 "', RUN_JOB.read_text())


    def test_image_installs_gtk4_and_layer_shell_for_shell_native(self):
        apt = " ".join(re.findall(r"apt-get install -y --no-install-recommends(.*?);", DOCKERFILE.read_text(), re.S)).split()
        for pkg in ("libgtk-4-dev", "libgtk4-layer-shell-dev", "libgtk4-layer-shell0", "pkg-config"):
            self.assertIn(pkg, apt)

    def test_requirements_are_exact_pins(self):
        active = [l.strip() for l in REQS.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
        for line in active:
            self.assertRegex(line, r"^[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][A-Za-z0-9.+!-]*$", line)
        self.assertIn("dbus-next==0.2.3", active)
        self.assertIn("COPY requirements-ci.txt", DOCKERFILE.read_text())


class BuildTestDbus(unittest.TestCase):
    """build-test needs D-Bus (compat.launcher-scan-step) and must fail, not skip, without it."""

    def test_ci_yml_build_test_requires_dbus(self):
        block = workflow_jobs()["build-test"]
        self.assertRegex(block, r"(?m)^    env:\n      WCOS_REQUIRE_DBUS: \"1\"$")
        run = [l for l in block.splitlines() if "run-job.sh build-test" in l]
        self.assertEqual(len(run), 1, run)
        self.assertIn("-e WCOS_REQUIRE_DBUS ", run[0])  # passed into the container

    def test_build_test_image_installs_dbus_next_and_dbus_daemon(self):
        block = workflow_jobs()["build-test"]
        self.assertIn("file: testing/ci/container/Dockerfile", block)  # deps come from the image
        apt = " ".join(re.findall(r"apt-get install -y --no-install-recommends(.*?);", DOCKERFILE.read_text(), re.S)).split()
        for pkg in ("python3-dbus-next", "dbus"):
            self.assertIn(pkg, apt)

    def test_run_job_defaults_require_dbus_for_ci_local(self):
        text = RUN_JOB.read_text()
        section = text.split("  build-test)\n", 1)[1].split("    ;;", 1)[0]
        self.assertIn('export WCOS_REQUIRE_DBUS="${WCOS_REQUIRE_DBUS:-1}"', section)
        self.assertIn("dbus-daemon --version", section)


class JobLists(unittest.TestCase):
    def run_job_jobs(self):
        m = re.search(r'case "\$JOB" in ([a-z|-]+)\) ;;', RUN_JOB.read_text())
        return set(m.group(1).split("|"))

    def test_same_jobs_everywhere(self):
        wf = set(workflow_jobs())
        self.assertEqual(wf, self.run_job_jobs())
        m = re.search(r'^ALL_JOBS="([a-z -]+)"', CI_LOCAL.read_text(), re.M)
        self.assertEqual(wf, set(m.group(1).split()))

    def test_every_workflow_job_runs_in_the_image(self):
        for name, block in workflow_jobs().items():
            with self.subTest(job=name):
                self.assertIn("runs-on: ubuntu-24.04", block)
                self.assertIn("file: testing/ci/container/Dockerfile", block)
                self.assertRegex(block, r"testing/ci/container/run-job\.sh " + re.escape(name) + r"\b")
                # unprivileged, like the runner account before the container (some tests skip as root)
                self.assertIn('docker run --rm --user "$(id -u):$(id -g)" ', block)

    def test_no_registry_login(self):
        text = WORKFLOW.read_text()
        self.assertNotIn("docker/login-action", text)
        self.assertNotRegex(text, r"(?m)^\s*push:\s*true")


class Scripts(unittest.TestCase):
    def test_shell_syntax(self):
        for p in (RUN_JOB, CI_LOCAL):
            with self.subTest(script=p.name):
                subprocess.run(["bash", "-n", str(p)], check=True)

    def test_run_job_rejects_unknown_job(self):
        r = subprocess.run(["bash", str(RUN_JOB), "nope"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)

    def test_ci_local_runs_jobs_unprivileged(self):
        self.assertIn("RUN useradd -m -u 1001 -U -s /bin/bash ci", DOCKERFILE.read_text())
        self.assertEqual(self.user_opts("podman", 0), ["--user", "1001:1001", "-e", "HOME=/home/ci"])
        self.assertIn('container_user_opts "$ENGINE" "$(id -u)" "$(id -g)"', CI_LOCAL.read_text())

    @staticmethod
    def user_opts(engine, uid, gid=None):
        """Run container_user_opts from ci_local.sh without running ci-local itself."""
        text = CI_LOCAL.read_text()
        start = text.index("container_user_opts() {")
        end = text.index("\n}\n", start) + 3
        gid = uid if gid is None else gid
        r = subprocess.run(["bash", "-c", text[start:end] + '\ncontainer_user_opts "$1" "$2" "$3"', "_",
                            engine, str(uid), str(gid)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return r.stdout.split()

    def test_ci_local_rootless_podman_keeps_host_uid(self):
        # Rootless podman: --userns=keep-id so the process is the host uid and owns the bind-mounted checkout.
        for engine in ("podman", "/usr/bin/podman"):
            opts = self.user_opts(engine, 1000)
            self.assertIn("--userns=keep-id", opts, engine)
            self.assertEqual(opts[opts.index("--user") + 1], "1000:1000", engine)
            self.assertLess(opts.index("--userns=keep-id"), opts.index("--user"), engine)
        opts = self.user_opts("podman", 1000, 1001)
        self.assertEqual(opts[opts.index("--user") + 1], "1000:1001")

    def test_ci_local_no_keep_id_for_docker_or_root_podman(self):
        for engine in ("docker", "/usr/bin/docker"):
            for uid in (0, 1000):
                self.assertNotIn("--userns=keep-id", self.user_opts(engine, uid), (engine, uid))
        self.assertEqual(self.user_opts("docker", 1000), ["--user", "1000:1000", "-e", "HOME=/tmp"])
        for engine in ("podman", "docker"):
            self.assertNotIn("--userns=keep-id", self.user_opts(engine, 0), engine)
            self.assertEqual(self.user_opts(engine, 0), ["--user", "1001:1001", "-e", "HOME=/home/ci"])

    def test_ci_local_prints_commit_verdict(self):
        text = CI_LOCAL.read_text()
        self.assertIn('f"ci-local: PASS {sha}"', text)
        self.assertIn("f\"ci-local: FAIL {sha} ({', '.join(failed)})\"", text)

    def test_run_job_prints_full_versions_header_and_checks_gtk4(self):
        text = RUN_JOB.read_text()
        self.assertIn("sed -n '/^--- /q;p' /etc/wcos-ci/versions.txt", text)
        self.assertNotIn("sed -n '1,16p'", text)
        rust_section = text.split("  rust)\n", 1)[1].split("    ;;", 1)[0]
        self.assertIn("pkg-config --modversion gtk4", rust_section)
        self.assertIn("pkg-config --modversion gtk4-layer-shell-0", rust_section)


if __name__ == "__main__":
    unittest.main()
