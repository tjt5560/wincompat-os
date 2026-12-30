#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract for the outside-tester System Check path at 1366x768.

A keyboard-only tester run (popup -> results -> acknowledge -> export -> save)
under headless labwc in all three themes found three gaps, fixed here:

1. The fail-closed default (Cancel) was not reliably focused and showed no
   focus ring before the first Tab, so Return silently closed the window.
2. A failed report whose six area cards all read PASS/WARN (e.g. CPU or memory
   preflight) still said only "Some checks failed. Review the results below."
3. Export Summary and Save summary locally changed nothing on screen at
   1366x768: the preview and the save message were out of view.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
WINDOW = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
VIEW = (SRC / "system_check_view.rs").read_text(encoding="utf-8")


def build_window_body() -> str:
    start = WINDOW.index("fn build_window(")
    end = WINDOW.index("\npub fn open_from_start", start)
    return WINDOW[start:end]


class TesterPathContract(unittest.TestCase):
    def test_cancel_is_the_visible_default_after_mapping(self) -> None:
        body = build_window_body()
        present = body.index("window.present();")
        tail = body[present:]
        self.assertIn("glib::idle_add_local_once", tail)
        self.assertIn("cancel.grab_focus();", tail)
        self.assertIn("window.set_focus_visible(true);", tail)
        # Run must never become the default focus of the consent popup.
        self.assertNotIn("confirm_run.grab_focus()", WINDOW)
        self.assertNotIn("set_default_widget", WINDOW)

    def test_consent_buttons_always_mark_focus(self) -> None:
        self.assertIn('consent_actions.add_css_class("wcos-consent-actions");', WINDOW)
        self.assertRegex(
            WINDOW,
            r"box\.wcos-consent-actions button:focus \{\{ outline: 2px solid @wcos_accent;",
        )

    def test_failed_headline_points_at_failures_outside_cards(self) -> None:
        self.assertIn("fn failed_outside_cards_headline(", VIEW)
        self.assertRegex(
            VIEW,
            r"subsystems\s*\.iter\(\)\s*\.any\(\|row\| row\.verdict == CheckVerdict::Fail\)",
        )
        self.assertIn("Some checks failed outside the six areas below", VIEW)
        self.assertIn("How to fix these issues", VIEW)
        self.assertIn("fn failed_report_without_failed_card_points_at_how_to_fix()", VIEW)
        helper = VIEW[VIEW.index("fn failed_outside_cards_headline(") :]
        helper = helper[: helper.index("\n}\n")]
        # Only failing hints are named, bounded, de-duplicated, never panicking.
        self.assertIn('eq_ignore_ascii_case("fail")', helper)
        self.assertIn("chars().count() <= 32", helper)
        self.assertIn("!names.contains(&name)", helper)
        self.assertNotRegex(helper, r"\.unwrap\(|\.expect\(|panic!\(|\[\d+\]")

    def test_export_scrolls_to_save_and_save_result_is_near_buttons(self) -> None:
        self.assertIn("export_status: gtk::Label,", WINDOW)
        self.assertIn("trust.append(&export_status);", WINDOW)
        self.assertIn("self.export_status.set_text(&state.message);", WINDOW)
        self.assertIn('self.export_status.set_text("");', WINDOW)
        self.assertIn("fn reveal(scroll: &gtk::ScrolledWindow", WINDOW)
        self.assertIn("fn reveal_after_layout(", WINDOW)
        helper = WINDOW[WINDOW.index("fn reveal_after_layout(") :]
        helper = helper[: helper.index("\n}\n")]
        # Reveal after GTK has allocated the newly shown widget (several frames).
        self.assertIn("glib::timeout_add_local_once", helper)
        self.assertIn("reveal(&scroll, &content, &widget);", helper)
        self.assertRegex(
            WINDOW,
            re.compile(
                r"matches!\(event, SystemCheckViewEvent::Export\)\s*&&\s*me\.export_tools\.is_visible\(\)"
                r".*?first\.grab_focus\(\);.*?reveal_after_layout\(&me\.scroll, &me\.content, me\.export_tools",
                re.S,
            ),
        )
        self.assertRegex(
            WINDOW,
            r"reveal_after_layout\(&me\.scroll, &me\.content, me\.export_status",
        )
        for helper_name in ("fn reveal(", "fn reveal_after_layout("):
            body = WINDOW[WINDOW.index(helper_name) :]
            body = body[: body.index("\n}\n")]
            self.assertNotRegex(body, r"\.unwrap\(|\.expect\(|panic!\(")

    def test_reveal_never_jumps_back_to_the_top(self) -> None:
        body = WINDOW[WINDOW.index("fn reveal(scroll") :]
        body = body[: body.index("\n}\n")]
        # A zero-sized or top-of-content measurement taken mid-relayout is ignored.
        self.assertRegex(body, r"bounds\.height\(\)\s*<=\s*0\.0\s*\|\|\s*bounds\.y\(\)\s*<=\s*0\.0")
        # Only ever scroll down; no branch moves the view up to `top`.
        self.assertNotIn("top < value", body)
        self.assertEqual(body.count("set_value("), 1)

    def test_export_gate_is_unchanged(self) -> None:
        # The fixes must not loosen the acknowledgement gate.
        self.assertIn("snap.export_action.enabled && !state.running", WINDOW)
        self.assertIn("Re-check the export gate at the moment of saving or copying.", WINDOW)


if __name__ == "__main__":
    unittest.main()
