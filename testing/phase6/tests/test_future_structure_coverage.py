# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fast host-only coverage guard mapping all 6 FUTURE_STRUCTURE.md areas to suite.toml."""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FUTURE_STRUCTURE = REPO_ROOT / "docs" / "roadmap" / "FUTURE_STRUCTURE.md"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

# Each key matches the exact numbered heading in docs/roadmap/FUTURE_STRUCTURE.md.
FUTURE_STRUCTURE_AREA_TESTS: dict[str, tuple[str, ...]] = {
    "1. Information architecture and discoverability": (
        "shell.native.single-home-theme-fallback-unit",
        "shell.native.start-search-progressive-disclosure-unit",
        "shell.native.breadcrumbs-recents-menu-order-unit",
        "shell.native.neutral-search-local-history-privacy-unit",
        "shell.native.settings-depth-help-search-ranking-unit",
        "compat.app-discovery-shortcuts-unit",
        "compat.search-help-topics-unit",
        "compat.launcher.app-dialog-paths-clean-uninstall-unit",
        "compat.corpus-regression-alternative-parity-unit",
        "compat.compat-center-reporting-copy-unit",
        "compat.browser-pdf-offline-firstboot-parity-unit",
        "compat.launcher.wine-integration-scan-hook-parity-unit",
        "compat.gpu-tier-wayland-pe-coverage-parity-unit",
        "compat.wine-bringup-gaps-d0006-parity-unit",
        "compat.compat-center-status-reporting-parity-unit",
        "compat.child-start-regression-signoff-parity-unit",
        "compat.m1-peloader-adr0002-parity-unit",
        "compat.guest-desktop-installer-gate-child-start-unit",
        "compat.launchscan-standins-peloader-fixtures-unit",
        "compat.bundle-file-manifests-contract-unit",
        "compat.phase6-signoff-demo-alternatives-parity-unit",
        "compat.launcher-scripts-and-hung-helper-contract-unit",
        "compat.peloader-fuzz-and-build-contract-unit",
        "compat.wine-docs-and-integration-parity-contract-unit",
        "compat.desktop-and-installer-gate-guest-units-contract-unit",
        "compat.fetch-apps-compat-center-gen-and-preflight-contract-unit",
        "compat.launcher-shell-harnesses-and-notready-broker-contract-unit",
        "compat.feedback-triage-fixture-and-compat-cli-contract-unit",
        "compat.guest-units-and-firstboot-migrate-contract-unit",
        "compat.desktop-metadata-gpu-tiers-and-firstboot-contract-unit",
        "compat.app-manifests-and-compat-architecture-docs-contract-unit",
        "compat.peloader-sources-and-remaining-compat-docs-contract-unit",
        "compat.peloader-fixtures-and-corpus-coverage-contract-unit",
        "compat.phase7-wave1-unit",
        "compat.phase7-wave2-unit",
        "compat.phase7-wave3-unit",
        "compat.phase7-wave4-unit",
        "compat.phase7-wave5-unit",
        "compat.phase7-setup-and-controller-e2e-contract-unit",
        "compat.phase7-setup-manifest-conflicts-contract-unit",
        "compat.phase7-shell-schema-parity-contract-unit",
        "compat.phase7-corpus24-e2e-contract-unit",
        "compat.phase7-crash-explainer-scenarios-unit",
        "compat.docs-corpus-drift-guard-unit",
        "compat.phase6-exit4-intake-adversarial-unit",
        "compat.phase7-installer-resilience-and-rollback-unit",
        "compat.triage-bridge-unit",
        "compat.compat-cli-triage-bundle-unit",
        "compat.tester-bundle-out-of-tree-triage-unit",
        "compat.multi-tester-feedback-batch-contract-unit",
        "compat.apps.setup-controller-metadata-and-gate-boundary-contract-unit",
        "compat.apps.triage-bundle-and-feedback-boundary-contract-unit",
        "compat.apps.cli-profile-center-gen-and-gpu-tiers-boundary-contract-unit",
        "compat.apps.installer-report-crash-and-prefix-undo-boundary-contract-unit",
    ),
    "2. Resilience and recovery": (
        "installer.recovery-diagnostics-unit",
        "installer.recovery-hw-report-capture-unit",
        "installer.live-usb-persistence-partuuid-lockstep-contract-unit",
        "installer.safe-mode-ab-rollback-unit",
        "kernel.service-supervision-restore-points-unit",
        "kernel.recovery-flow-ab-contract-unit",
        "kernel.troubleshooting-user-data-safety-unit",
        "kernel.boot-menu-rollback-safe-mode-unit",
        "kernel.corrupted-slot-auto-rollback-health-unit",
        "kernel.safe-mode-fault-injection-recovery-unit",
        "kernel.ab-update-rollback-boot-bless-edges-unit",
        "kernel.older-hardware-perf-min-spec-guards-unit",
        "kernel.ab-slot-trust-live-iso-verification-parity-unit",
        "kernel.gpu-driver-packaging-config-parity-unit",
        "kernel.desktop-image-data-partition-pc-runner-parity-unit",
        "kernel.pc-runner-queue-decisions-phase1-closeout-parity-unit",
        "kernel.config-proposal-ab-decisions-parity-unit",
        "kernel.systemd-image-older-hw-docs-parity-unit",
        "kernel.m1-and-subarea-docs-parity-unit",
        "kernel.boot-scripts-stall-watch-open-hook-unit",
        "kernel.wine-boot-guest-init-and-tests-unit",
        "kernel.display-tmpfiles-and-shell-harnesses-contract-unit",
        "kernel.boot-image-live-iso-demo-proof-parity-unit",
        "kernel.preview-minipc-launchers-release-notes-contract-unit",
        "kernel.boot-initramfs-and-nonroot-alignment-contract-unit",
        "kernel.boot-console-initrd-and-prefix-template-contract-unit",
        "kernel.baseline-reports-and-constrained-tuning-contract-unit",
        "kernel.boot-build-scripts-and-config-invariants-contract-unit",
        "kernel.desktop-wine-docs-and-guest-install-scripts-contract-unit",
        "kernel.gpu-sysext-and-guest-hwcheck-units-contract-unit",
        "kernel.guest-data-firewall-boot-units-contract-unit",
        "kernel.extra-units-sysusers-and-manifest-contract-unit",
        "installer.live-usb-dualboot-and-phase6-demo-proof-contract-unit",
        "kernel.qemu-harnesses-and-host-probes-contract-unit",
        "kernel.open-hook-compare-and-handoff-pins-contract-unit",
        "kernel.hardware-driver-matrix-and-fragments-contract-unit",
        "kernel.ab-rollback-cli-unit",
        "kernel.phase7-wave3-unit",
        "kernel.phase7-wave4-unit",
        "kernel.phase7-gaming-hid-udev-contract-unit",
        "kernel.systemd-image.build-image-hardware-modules-unit",
        "kernel.systemd-image.hwcheck-gpu-policy-lockstep-contract-unit",
        "kernel.systemd-image.build-image-firmware-staging-unit",
        "kernel.systemd-image.firmware-handoff-live-iso-parity-contract-unit",
        "kernel.systemd-image.wcos-hw-report-unit",
        "kernel.systemd-image.build-image-hw-report-staging-unit",
        "kernel.systemd-image.udev-and-hotplug-peripheral-contract-unit",
        "kernel.systemd-image.hw-report-live-iso-and-recovery-parity-contract-unit",
        "security.fail-closed-recovery-explanations-unit",
        "security.recovery-mode-fail-closed-unit",
        "security.dbus-ipc-versioning-caller-boundaries-unit",
        "security.quarantine-restore-archive-bounds-unit",
        "security.update-channel-downgrade-signature-pinning-unit",
        "security.phase6-release-security-checklist-parity-unit",
        "security.contracts-event-producer-parity-unit",
        "security.firewall-updates-precompiled-rules-parity-unit",
        "security.precompiled-rules-unit",
        "security.release-security-preflight-unit",
        "security.security-env-preflight-unit",
        "security.diagnostic-and-triage-bundle-security-contract-unit",
        "security.precompiled-yara-quarantine-firewall-integrity-contract-unit",
        "security.installer-trust-architecture-verify-hooks-parity-unit",
        "security.core-decisions-ipc-benchmark-parity-unit",
        "security.docs-verdict-format-parity-unit",
        "security.m1-rust-verifier-firewall-decisions-parity-unit",
        "security.phase1-fw-unit-fuzz-manifest-guest-verifiers-contract-unit",
        "security.rust-verifier-json-contract-unit",
        "security.verifier-cargo-sysusers-fw-example-corpus-contract-unit",
        "security.gitleaks-and-secret-leak-audit-contract-unit",
        "security.firewall-guest-and-dbus-config-contract-unit",
        "security.test-helpers-fuzzers-and-golden-fw-contract-unit",
        "security.rust-verifier-fuzz-corpus-contract-unit",
        "security.guest-desktop-status-and-security-docs-contract-unit",
        "security.verdict-format-packaging-and-roadmap-docs-contract-unit",
        "security.proposed-config-and-trust-update-docs-contract-unit",
        "security.systemd-update-units-and-phase5-verifiers-contract-unit",
        "security.guest-phase4-update-privacy-and-rules-contract-unit",
        "security.firewall-policies-sec3-and-stub-verifier-contract-unit",
        "security.rust-verifier-modules-and-ab-policy-contract-unit",
        "security.core-scanner-modules-and-open-gate-contract-unit",
        "security.release-audit-offline-bundle-and-defs-contract-unit",
        "security.privacy-indicators-unit",
        "security.app-permissions-unit",
        "security.app-receipts-unit",
        "security.disposable-sandbox-unit",
        "security.guest-session-unit",
        "security.phase7-preview-lan-drop-and-clipboard-security-contract-unit",
        "security.phase7-wave5-nearby-archive-and-phone-link-unit",
        "security.phone-link-unit",
        "security.phase7-security-signoff-contract-unit",
        "security.phase7-lan-services-default-off-contract-unit",
        "shell.native.process-isolation-dismissable-hints-unit",
        "compat.apps.system-check-unit",
        "security.system-check-unit",
        "kernel.systemd-image.system-check-contract-unit",
        "security.behavioural-event-consumer-and-worker-boundary-contract-unit",
        "security.sharing-session-and-sandbox-boundary-contract-unit",
        "security.defs-offline-bundle-license-and-leak-audit-boundary-contract-unit",
        "security.ab-slot-receipts-privacy-and-precompiled-boundary-contract-unit",
        "kernel.systemd-image.ab-rollback-hw-report-gids-and-gpu-probe-boundary-contract-unit",
        "kernel.systemd-image.verity-hwmerge-preview-and-gpu-sysext-boundary-contract-unit",
    ),
    "3. Consistency and muscle memory": (
        "compat.launcher.runtime-blocker-preflight-unit",
        "compat.launcher.recovery-guidance-unit",
        "compat.shortcut-dialog-consistency-unit",
        "compat.launcher.app-dialog-paths-clean-uninstall-unit",
        "shell.native.single-home-theme-fallback-unit",
        "shell.native.settings-schema-dialog-components-unit",
        "shell.native.theme-isolation-accessibility-shortcuts-unit",
        "shell.phase7-wave1-palette-snap-and-ontop-contract-unit",
        "shell.phase7-wave2-clipboard-audio-and-night-light-contract-unit",
        "shell.phase7-wave3-capture-quicklook-files-and-privacy-contract-unit",
        "shell.phase7-wave4-window-management-contract-unit",
        "shell.phase7-wave5-gestures-color-files-and-rename-contract-unit",
        "shell.phase7-wave6-tier3-shell-contract-unit",
        "shell.phase7-wave6-ux-a11y-audit-contract-unit",
        "shell.phase7-tier1-tier2-ux-a11y-audit-contract-unit",
        "shell.native.dpi-keyboard-live-resilience-unit",
        "shell.native.panels-keyboard-focus-and-atspi-contract-unit",
        "shell.native.compat-report-export-preview-contract-unit",
        "shell.native.security-status-and-privacy-indicators-contract-unit",
        "shell.native.settings-personalize-and-oobe-privacy-theme-parity-contract-unit",
        "shell.native.ux-anti-patterns-firstboot-neutrality-unit",
        "shell.native.theme-authoring-perf-budget-parity-unit",
        "shell.native.desktop-security-status-themes-doc-parity-unit",
        "shell.native.dn0003-dn0004-dn0005-shell-ui-parity-unit",
        "shell.native.optional-ai-boundary-defaults-parity-unit",
        "shell.native.product-direction-branding-core-decisions-parity-unit",
        "shell.native.readmes-notices-spike-parity-unit",
        "shell.native.m1-adr0003-ux-decisions-parity-unit",
        "shell.native.tooling-and-native-modules-contract-unit",
        "shell.native.explorer-desktop-and-mockup-assets-contract-unit",
        "shell.native.spike-toplevels-gtk-manual-scores-contract-unit",
        "shell.native.spike-qt-contract-unit",
        "shell.native.mockup-baseline-and-renderer-contract-unit",
        "shell.native.test-helpers-and-toplevel-codegen-contract-unit",
        "shell.native.docs-perf-budget-and-theme-authoring-contract-unit",
        "shell.native.session-labwc-and-desktop-entries-contract-unit",
        "shell.native.cargo-lock-and-build-rs-contract-unit",
        "shell.native.wallpapers-assets-and-theme-parity-contract-unit",
        "shell.native.oobe-security-settings-modules-contract-unit",
        "shell.native.explorer-fsops-and-local-files-contract-unit",
        "shell.native.start-tray-launch-and-windows-contract-unit",
        "shell.native.center-events-geometry-and-notice-modules-contract-unit",
        "shell.native.hwcheck-bus-and-spike-harness-contract-unit",
        "shell.native.ux-research-and-differentiators-docs-contract-unit",
    ),
    "4. Progressive disclosure": (
        "security.progressive-disclosure-views-unit",
        "security.privacy-defaults-firewall-quiet-unit",
        "security.update-schedule-blocked-file-ux-unit",
        "security.advanced-view-redaction-boundaries-unit",
        "security.dbus-ipc-versioning-caller-boundaries-unit",
        "shell.native.start-search-progressive-disclosure-unit",
        "compat.app-discovery-shortcuts-unit",
        "testing.phase6.installer-progressive-disclosure-errors-unit",
        "installer.shared-settings-schema-answer-file-fuzz-unit",
    ),
    "5. Contextual help and guidance": (
        "compat.launcher.recovery-guidance-unit",
        "compat.search-help-topics-unit",
        "compat.launcher.core-workflow-regression-guards-unit",
        "compat.outside-tester-feedback-roundtrip-unit",
        "compat.corpus-regression-alternative-parity-unit",
        "security.fail-closed-recovery-explanations-unit",
        "security.dbus-contract-evolution-help-unit",
        "security.update-schedule-blocked-file-ux-unit",
        "installer.recovery-diagnostics-unit",
        "shell.native.contextual-help-settings-fuzz-unit",
        "shell.native.process-isolation-dismissable-hints-unit",
        "testing.phase6.installer-progressive-disclosure-errors-unit",
        "shell.native.system-check-ui-and-launcher-contract-unit",
        "shell.native.launch-install-handoff-controller-and-search-boundary-contract-unit",
        "shell.native.fsops-local-files-oobe-and-capture-boundary-contract-unit",
        "shell.native.setup-migration-quick-look-phone-link-and-wallpaper-boundary-contract-unit",
    ),
    "6. Long-term maintainability": (
        "testing.phase6.exits-unit",
        "testing.phase6.signoff-sync-unit",
        "testing.phase6.extension-points-unit",
        "testing.phase6.offline-telemetry-invariants-unit",
        "testing.phase6.future-structure-coverage-unit",
        "testing.phase6.release-gates-tester-bundle-unit",
        "testing.phase6.spdx-contrib-guardrails-unit",
        "testing.phase6.deprecation-extension-docs-parity-unit",
        "testing.phase6.fast-suite-hygiene-budgets-unit",
        "testing.phase6.exit4-feedback-evidence-gate-unit",
        "testing.phase6.release-readiness-matrix-unit",
        "testing.phase6.tester-bundle-offline-preflight-unit",
        "testing.phase6.public-roadmap-ux-lessons-parity-unit",
        "testing.phase6.clean-room-license-allowlist-parity-unit",
        "testing.phase6.adr-architecture-invariants-parity-unit",
        "testing.phase6.project-plan-deps-decisions-parity-unit",
        "testing.phase6.decision-index-dco-phase-signoffs-parity-unit",
        "testing.phase6.legal-cleanroom-research-refs-parity-unit",
        "testing.phase6.testing-m1-hooks-flakes-decisions-parity-unit",
        "testing.phase6.ci-fuzz-tsan-data-partition-contract-unit",
        "testing.phase6.smoke-shell-desktop-network-corpus-contract-unit",
        "testing.phase6.ci-workflow-pr-template-makefile-parity-unit",
        "testing.phase6.installer-repart-and-allowlist-contract-unit",
        "testing.phase6.smoke-desktop-live-configs-contract-unit",
        "testing.phase6.smoke-corpus-and-regression-evidence-contract-unit",
        "testing.phase6.ci-container-requirements-and-queue-contract-unit",
        "testing.phase6.ci-rust-hypothesis-and-privacy-lint-contract-unit",
        "testing.phase6.smoke-runners-signoff-checks-and-docs-linter-contract-unit",
        "testing.phase6.phase5-phase6-exit-checkers-and-preview-contents-contract-unit",
        "testing.phase6.hooks-install-deps-and-ci-readme-contract-unit",
        "testing.phase6.appdb-fuzz-and-pr-template-contract-unit",
        "testing.phase6.adrs-phase-signoffs-and-flakes-contract-unit",
        "testing.phase6.core-top-level-docs-contract-unit",
        "testing.phase6.smoke-desktop-network-and-shell-scripts-contract-unit",
        "testing.phase6.next-actions-and-funding-licence-decisions-contract-unit",
        "testing.phase7.check-exits-unit",
        "testing.phase7.makefile-and-ci-contract-unit",
        "testing.phase7.cross-component-integration-unit",
        "testing.phase7.generate-signoff-unit",
        "testing.docs.phase-signoff-and-workflow-safeguards-unit",
        "testing.phase6.outside-tester-kit-contract-unit",
        "testing.phase6.outside-tester-e2e-pipeline-contract-unit",
        "testing.ci.python-fuzz-script-unit",
        "testing.smoke.trend-report-regression-diff-contract-unit",
        "testing.ci.public-push-repo-hygiene-preflight-contract-unit",
        "testing.ci.container-and-suite-parity-contract-unit",
        "testing.ci.privacy-lint-and-spdx-fail-closed-contract-unit",
        "shell.native.file-ops-and-local-state-recovery-banner-contract-unit",
        "compat.app-installer-prefix-undo-and-profile-resilience-contract-unit",
        "security.update-check-install-and-defs-fail-closed-contract-unit",
        "compat.uninstaller-prefix-migration-and-compat-center-parity-contract-unit",
        "security.broker-ipc-fanotify-ebpf-and-mitigations-contract-unit",
        "testing.ci.subprocess-and-offline-module-hygiene-contract-unit",
        "testing.ci.shell-script-and-makefile-hygiene-contract-unit",
        "testing.ci.pc-queue-and-change-gate-boundary-contract-unit",
        "compat.shader-cache-wayland-and-launcher-preflight-boundary-contract-unit",
        "shell.native.lan-drop-phone-link-and-backup-consent-parity-contract-unit",
        "security.archive-hook-receipts-and-status-boundary-contract-unit",
        "kernel.systemd-image.display-caps-file-history-and-live-persistence-boundary-contract-unit",
        "compat.peloader-malformed-bounds-and-symlink-contract-unit",
        "shell.native.files-tabs-archive-rename-and-tags-parity-contract-unit",
        "security.crash-rollback-usb-trust-and-installer-gate-boundary-contract-unit",
        "compat.launcher.core-modules-boundary-contract-unit",
        "kernel.systemd-image.sleep-firmware-manifest-and-hwcheck-boundary-contract-unit",
        "installer.answer-file-repart-and-install-plan-boundary-contract-unit",
        "installer.recovery-usb-dualboot-and-demo-boundary-contract-unit",
        "installer.answer-install-repart-and-gpu-build-boundary-contract-unit",
            "shell.snippets-clipboard-privacy-tray-and-security-panel-boundary-contract-unit",
            "kernel.baseline-and-watchdog-boundary-contract-unit",
            "compat.demo-sys-check-live-and-corpus-coverage-boundary-contract-unit",
            "security.fw-policy-and-update-check-install-boundary-contract-unit",
            "shell.settings-personalize-pinned-and-compat-report-boundary-contract-unit",
            "testing.commit-guard-rust-check-and-trend-report-boundary-contract-unit",
            "shell.address-apps-compat-and-theme-boundary-contract-unit",
            "testing.hypothesis-phase45-and-shell-quiet-boundary-contract-unit",
        "shell.native.audio-mixer-night-light-privacy-tray-and-quick-settings-parity-contract-unit",
        "shell.native.productivity-tools-privacy-and-a11y-parity-contract-unit",
        "kernel.systemd-image.ab-slot-and-rollback-state-machine-parity-contract-unit",
        "shell.native.window-mgmt-tiling-and-virtual-desktops-parity-contract-unit",
        "compat.compat-lifecycle-and-crash-explainer-parity-contract-unit",
        "security.sandbox-guest-and-app-permissions-isolation-contract-unit",
        "testing.ci.phase6-parity-unit",
        "testing.ci.suites-hygiene-and-suite-parity-unit",
        "testing.appdb.phase6-parity-unit",
        "testing.privacy.lint-unit",
        "security.secret-leak-audit-unit",
        "security.redistribution-and-privacy-parity-unit",
        "security.dbus-contract-evolution-help-unit",
        "security.advanced-view-redaction-boundaries-unit",
        "compat.profile-schema-migration-parity-unit",
        "compat.launcher.core-workflow-regression-guards-unit",
        "compat.outside-tester-feedback-roundtrip-unit",
        "shell.native.settings-schema-dialog-components-unit",
        "shell.native.theme-isolation-accessibility-shortcuts-unit",
        "testing.contracts.wcos-system-check-e2e-contract-unit",
        "testing.ci.phase-gates-and-docs-consistency-boundary-contract-unit",
        "testing.ci.appdb-preview-privacy-and-signoff-boundary-contract-unit",
    ),
}

PY_PATH_RE = re.compile(r"([A-Za-z0-9_./-]+\.py)\b")


class FutureStructureCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.future_text = FUTURE_STRUCTURE.read_text(encoding="utf-8")
        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        cls.suite_by_name = {entry["name"]: entry for entry in suite_data.get("test", [])}

    def test_all_six_future_structure_headings_exist(self) -> None:
        self.assertEqual(len(FUTURE_STRUCTURE_AREA_TESTS), 6)
        for heading in FUTURE_STRUCTURE_AREA_TESTS:
            with self.subTest(heading=heading):
                self.assertIn(
                    f"## {heading}",
                    self.future_text,
                    f"Missing heading '## {heading}' in docs/roadmap/FUTURE_STRUCTURE.md",
                )

    def test_every_area_has_registered_fast_smoke_tests_on_disk(self) -> None:
        for area, test_names in FUTURE_STRUCTURE_AREA_TESTS.items():
            with self.subTest(area=area):
                self.assertGreaterEqual(
                    len(test_names),
                    2,
                    f"Area '{area}' should have at least two fast smoke tests",
                )
                for name in test_names:
                    self.assertIn(
                        name,
                        self.suite_by_name,
                        f"Mapped test '{name}' for '{area}' is missing from suite.toml",
                    )
                    entry = self.suite_by_name[name]
                    tags = set(entry.get("tags", []))
                    self.assertIn(
                        "fast",
                        tags,
                        f"Mapped test '{name}' for '{area}' must carry the 'fast' tag",
                    )
                    cmd = str(entry.get("cmd", ""))
                    py_paths = PY_PATH_RE.findall(cmd)
                    self.assertTrue(
                        py_paths,
                        f"Could not find a .py test file path in cmd for '{name}': {cmd}",
                    )
                    for rel in py_paths:
                        full = REPO_ROOT / rel
                        self.assertTrue(
                            full.is_file(),
                            f"Referenced test file '{rel}' for '{name}' does not exist",
                        )
                        head = "\n".join(full.read_text(encoding="utf-8").splitlines()[:5])
                        self.assertIn(
                            "SPDX-License-Identifier:",
                            head,
                            f"Referenced test file '{rel}' is missing an SPDX header",
                        )

    def test_zero_network_imports(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
