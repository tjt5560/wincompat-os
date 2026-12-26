# SPDX-License-Identifier: MPL-2.0
# WCOS top-level build/test entry points.
#   make            build the PE loader
#   make test       PE loader unit + ASan + CLI tests
#   make smoke      fast smoke suite (testing/smoke/suite.toml, tag "fast")
#   make boot       build initramfs and boot it in QEMU (WCOS kernel if built, else distro)
#   make smoke-all  fast + slow suites (includes QEMU boots)
#   make smoke-trend  offline smoke trend and flake report (TREND_ARGS passes options through)
#   make phase2-check offline Phase 2 automated exit-criteria check (PHASE2_ARGS passes options)
#   make kernel     build the WCOS kernel from kernel.org sources (~4 min on 8 cores)
#   make mockup     re-render the shell mockup screenshots
#   make fixtures   rebuild PE fixtures (needs mingw-w64)
#   make check      everything verifiable on one box (test + test-ci + smoke-all)
#   make fuzz       seeded ASan/UBSan fuzz of the PE loader (compat/peloader)
#   make fuzz-libfuzzer  coverage-guided libFuzzer run (needs clang + libclang-rt-dev; FUZZ_SECONDS=60)
#   make tsan       ThreadSanitizer job (testing/ci/tsan.sh) incl. a seeded-race self-test
#   make test-ci    unit tests of the CI helpers (testing/ci/)
#   make change-gate  "every change ships a test" gate; GATE_ARGS="--base origin/main --per-commit"
#   make fuzz-tools  hypothesis + atheris in the git-ignored venv .venv-fuzz/ (no sudo; PyPI)
#   make fuzz-python  hypothesis check + atheris runs of the Python fuzz targets (SKIP, exit 77, if absent)
#   make rust-check  Rust gates (ADR-0004): cargo fmt --check, clippy -D warnings, cargo test, cargo-deny licences
#                    against docs/LICENSE_ALLOWLIST.md, fuzz targets build + corpus replay; offline + locked;
#                    prints "no Rust crates found" and passes while the tree has no crate
#   make rust-fuzz   short timed libFuzzer run of the Rust fuzz targets on stable (RUST_FUZZ_SECONDS=30 per target)
#   make ci-local    every ci.yml job in the pinned CI parity image at HEAD (podman/docker; else prints the test
#                    mini PC route). CI_LOCAL_ARGS="local <rev> --base <ref>" etc.; see testing/ci/README.md

all:
	$(MAKE) -C compat/peloader all
rust-check:
	python3 testing/ci/rust_check.py
rust-fuzz:
	python3 testing/ci/rust_check.py --libfuzzer
# Rust gates run first (ADR-0004); a no-op until the first crate lands.
# Opt-out: WCOS_TEST_RUST=skip makes 'make test' leave the Rust gates to the CI rust job, which
# runs 'make rust-check' with the pinned toolchain and cargo-deny. Only the CI build-test job
# sets it. Any other value (or unset) runs the gates, and a missing tool then fails clearly.
# Only the 'test' target looks at it: 'make rust-check', 'make rust-fuzz' and the
# testing.rust-check smoke entry always run the gates and still require "rust-check: PASS".
WCOS_TEST_RUST ?= run
test:
ifeq ($(WCOS_TEST_RUST),skip)
	@echo "rust-check: SKIPPED by 'make test' because WCOS_TEST_RUST=skip (Rust gates run in the CI rust job via 'make rust-check')"
else
	$(MAKE) rust-check
endif
	$(MAKE) -C compat/peloader test
smoke: all
	python3 testing/smoke/smoke.py --tags fast
# Offline smoke trend and flake report over testing/results (testing/smoke/trend_report.py).
# TREND_ARGS="--recent 50 --runner box --format json" etc.
smoke-trend:
	python3 testing/smoke/trend_report.py --results-dir testing/results $(TREND_ARGS)
# Offline Phase 2 automated exit-criteria verifier (testing/smoke/trend_report.py --phase2-check).
# PHASE2_ARGS="--format md" or "--format json" etc.
phase2-check:
	python3 testing/smoke/trend_report.py --phase2-check --results-dir testing/results $(PHASE2_ARGS)
# Offline Phase 7 exit-criteria & strict SPDX dry-run verifier (testing/phase7/check_phase7_exits.py).
# PHASE7_ARGS="--json" etc.
phase7-check:
	python3 testing/phase7/check_phase7_exits.py --dry-run --strict-spdx $(PHASE7_ARGS)
smoke-all: all
	python3 testing/smoke/smoke.py --tags fast,slow
boot:
	kernel/boot/boot-test.sh
kernel:
	kernel/boot/build-kernel.sh
mockup:
	python3 shell/mockup/screenshot.py
fixtures:
	$(MAKE) -C compat/peloader/fixtures
check: test test-ci smoke-all
fuzz:
	$(MAKE) -C compat/peloader fuzz
fuzz-libfuzzer:
	$(MAKE) -C compat/peloader fuzz-libfuzzer
tsan:
	testing/ci/tsan.sh
# Also runs the git hook tests (testing/hooks) and the docs-consistency tests (testing/docs).
# Both need only python3 and git, like the change-gate CI job; gitleaks is optional (the lint
# prints "gitleaks: skipped" when the binary is absent).
test-ci:
	python3 -m unittest discover -s testing/ci -p 'test_*.py'
	python3 -m unittest discover -s testing/hooks -p 'test_*.py'
	python3 -m unittest discover -s testing/docs -p 'test_*.py'
# Verifier CLI contract test (docs/contracts/verifier-cli.md). Needs cargo: with
# WCOS_CONTRACT_REQUIRE_CARGO=1 a missing cargo fails instead of skipping the binary checks.
# Run in the CI rust job, which installs the pinned toolchain. Not part of test-ci.
test-contracts:
	WCOS_CONTRACT_REQUIRE_CARGO=1 python3 -m unittest discover -s testing/contracts -p 'test_*.py'
# Install the repo hooks (pre-commit privacy lint, pre-merge-commit lint, advisory commit guard) for this clone.
# core.hooksPath is local config, so fresh clones and separate clones don't have it.
install-hooks:
	@test -x testing/hooks/pre-commit -a -x testing/hooks/pre-merge-commit -a -x testing/hooks/commit-msg || { echo "install-hooks: hooks missing or not executable"; exit 1; }
	git config core.hooksPath testing/hooks
	@echo "install-hooks: core.hooksPath=$$(git config --get core.hooksPath)"
ci-local:
	testing/ci/ci_local.sh $(CI_LOCAL_ARGS)
change-gate:
	python3 testing/ci/check_change_ships_test.py $(GATE_ARGS)
fuzz-tools:
	testing/ci/fuzz_tools.sh
fuzz-python:
	testing/ci/python_fuzz.sh $(PYFUZZ_SECONDS)
deps:
	tools/install-deps.sh
clean:
	$(MAKE) -C compat/peloader clean
	rm -rf testing/results
.PHONY: all rust-check rust-fuzz test smoke smoke-trend phase2-check phase7-check smoke-all boot kernel mockup fixtures check deps clean fuzz fuzz-libfuzzer tsan test-ci change-gate fuzz-tools fuzz-python test-contracts install-hooks ci-local
