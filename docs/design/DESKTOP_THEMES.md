<!-- SPDX-License-Identifier: MPL-2.0 -->
# Desktop themes and feel (owner decision, 2026-12-14)

## Wallpapers / themes
Three original WCOS themes ship in the box (concept art in `wallpapers/`, to be re-rendered at 4K before release):
- **Aurora** (dark): teal/amber light ribbons on midnight navy. Listed first.
- **Glass Silk** (light): coral/lilac/cyan glass folds on pearl white.
- **Dusk Ridges** (dark): layered navy ridges, peach horizon.

Each theme sets wallpaper + accent colour + light/dark mode together.

## Requirements
1. **First-run introduction** shows all three as large live previews; the user picks one (Aurora preselected).
2. **Change any time** in Settings > Personalize, with a live preview of the desktop (taskbar, a window, start menu) before applying. Applying is instant, no restart/log-out.
3. Users can still set their own image as wallpaper.

## Feel
- Smooth scrolling everywhere: 60 fps, inertial/kinetic scroll, no jank.
- Gentle motion: windows fade+scale open ~150 ms; respect a reduce-motion setting.
- Simple layout: one taskbar, start menu with search on top, large touch-friendly targets.
- Frosted-glass taskbar/menus tinted from the active theme.
- Clean-room: no Microsoft wallpapers, icons or UI copying.
