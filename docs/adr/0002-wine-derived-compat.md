# ADR-0002: Derive the Win32 layer from Wine
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Status: accepted, Dec 14, 2026
- Context: Compat M1 (M6) requires running simple Windows apps. Wine covers a large part of Win32
  after ~30 years of clean-room work and is LGPL-2.1-or-later.
- Decision: fork Wine (stable branch) as `compat/wine` (git subtree, M1 week 1); keep a rebase
  cadence with upstream; upstream fixes wherever possible. The in-house `wcos-peload` is kept as a
  test/diagnostic tool and is not the product loader.
- Consequences: LGPL obligations (source for modified Wine parts, relinking allowed); our value is
  integration (kernel primitives, shell, installer, app testing) rather than re-implementing Win32.
  See [WINE_INTEGRATION.md](../compat/WINE_INTEGRATION.md).
