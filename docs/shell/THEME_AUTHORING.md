<!-- SPDX-License-Identifier: MPL-2.0 -->
# Authoring WCOS Desktop Themes

This guide explains how community contributors can design, validate, and preview clean-room desktop themes for the WCOS native Wayland shell alongside the three built-in themes: **Aurora** (dark, default), **Glass Silk** (light), and **Dusk Ridges** (dark).

## 1. Clean-room and offline-only rules

Every WCOS theme must follow the project's clean-room and quiet-shell guarantees:

- **Original assets only:** Colors, gradients, wallpapers, icons, fonts, and layout details must be original work. Never copy or derive from Microsoft Windows themes, wallpapers, cursors, icons, fonts, sounds, or logos, or from any other proprietary desktop.
- **License header:** All first-party theme definitions, helper scripts, and tests must include `SPDX-License-Identifier: MPL-2.0` (or another OSI-approved license compatible with the repository).
- **Strictly offline:** Themes must never reference external URLs, remote fonts, remote wallpapers, telemetry endpoints, or ads. The quiet-shell text scanner (`testing/smoke/shell_quiet.py --scan-only`) rejects network URL schemes and promotional wording across shell source files.

## 2. Theme token schema

All shell surfaces (taskbar, Start menu, Compatibility Center, Settings, notifications, tray flyout, and overlays) share one CSS ruleset in `shell/native/src/theme.rs` parameterized by seven palette fields:

| Field | CSS token | Type | Role |
|---|---|---|---|
| `dark` | *(GTK dark preference)* | `bool` | Sets GTK's dark appearance for scrollbars, menus, and tooltips (`true` for dark themes, `false` for light themes). |
| `base` | `@wcos_base` | `#rrggbb` | Primary surface background for the taskbar, Start menu, notices, tray, and shell windows (rendered at 96% opacity). |
| `raised` | `@wcos_raised` | `#rrggbb` | Elevated surface for text entries, popovers, header bars, badges, and cards sitting above `@wcos_base`. |
| `text` | `@wcos_text` | `#rrggbb` | Primary foreground text color across all shell surfaces. |
| `muted` | `@wcos_muted` | `#rrggbb` | Secondary text color for captions, timestamps, minimized window buttons, and helper notes. |
| `line` | `@wcos_line` | `#rrggbb` | Subtle border and separator color for inputs, cards, popovers, and panels. |
| `accent` | `@wcos_accent` | `#rrggbb` | Interactive highlight, Start mark, active/selected row tint (14% hover / 20% selected), and keyboard focus ring (`2px solid @wcos_accent`). |

### Built-in reference palettes

| Theme ID | Display name | `dark` | `@wcos_base` | `@wcos_raised` | `@wcos_text` | `@wcos_muted` | `@wcos_line` | `@wcos_accent` |
|---|---|---|---|---|---|---|---|---|
| `aurora` | Aurora (default) | `true` | `#0b1a36` | `#172948` | `#eef4fb` | `#b3c0d4` | `#6b80a6` | `#2dd4bf` |
| `glass-silk` | Glass Silk | `false` | `#f8f6f7` | `#ffffff` | `#2a2333` | `#5f5568` | `#94889a` | `#c2414f` |
| `dusk-ridges` | Dusk Ridges | `true` | `#273d67` | `#182c54` | `#f6f1f2` | `#cdd3e2` | `#8b98b8` | `#ffb59c` |

## 3. Wallpapers

- Each built-in theme ships with a procedural CSS gradient in `shell/native/src/wallpaper.rs` so the desktop draws with zero external image decoding on the first frame.
- Users and theme makers can also test a local custom wallpaper in **Settings > Personalize**. Custom wallpaper files must be local regular files in PNG, JPEG, or WebP format (no symlinks, no relative path traversal, and within the shell's size limit).

## 4. Accessibility and contrast requirements (WCAG AA)

Every theme must pass automated WCAG 2.1 AA contrast checks:

- **Normal text (`>= 4.5:1`):**
  - `@wcos_text` on `@wcos_base`
  - `@wcos_text` on `@wcos_raised`
  - `@wcos_text` on selected/active rows (`20% @wcos_accent` blended over `@wcos_base`)
  - `@wcos_muted` on `@wcos_base`
  - `@wcos_muted` on `@wcos_raised`
- **UI components and focus outlines (`>= 3.0:1`):**
  - `@wcos_accent` on `@wcos_base` and `@wcos_raised`
  - `@wcos_line` on `@wcos_base` and `@wcos_raised`
- **Safe fallback on faulty packs:** Community theme pack files that are malformed, empty, oversized (`> 64 KiB`), symlinked, missing required tokens, or below WCAG AA contrast are rejected offline by `theme::load_community_theme_pack()` while keeping the previously active built-in theme unchanged.
- **Reduced motion:** Shell CSS keeps widget transitions off (`transition: none`) so theme switches complete in the first rendered frame and respect the **Reduce motion** preference.

## 5. Previewing and validating your theme

1. **Live preview in the shell:** Open **Start** and search for `Settings: Theme & Wallpaper` (or open **Settings > Personalize**). Switch between **Aurora**, **Glass Silk**, and **Dusk Ridges** or select a local custom wallpaper to preview changes immediately with no restart.
2. **Run the built-in Rust theme unit tests:**
   ```bash
   cd shell/native && cargo test --lib theme
   ```
3. **Run the host theme-pack validator:**
   ```bash
   python3 -W error::ResourceWarning -m unittest shell/native/tests/test_theme_pack_validation.py -v
   ```
4. **Verify quiet-shell and privacy checks before submitting a pull request:**
   ```bash
   python3 testing/smoke/shell_quiet.py --scan-only
   python3 testing/privacy/privacy_lint.py --no-gitleaks
   ```
