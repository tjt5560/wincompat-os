"""Which fonts the committed mockup baselines were made with, and whether this machine has them.

Without them text gets a different width, so every screenshot differs and it looks like a layout bug."""
import shutil, subprocess

# name the mockup asks for -> family fontconfig must pick for it
# (Arial is what the browser uses for buttons, which do not inherit the page font; DejaVu Sans draws the symbols.)
REQUIRED = {"Inter": "Inter", "Arial": "Arimo", "DejaVu Sans": "DejaVu Sans", "monospace": "DejaVu Sans Mono"}


def fc_match(name):
    out = subprocess.run(["fc-match", "-f", "%{family}", name], capture_output=True, text=True, timeout=30)
    return [f.strip() for f in out.stdout.split(",")]


def problem(match=None):
    """None when every font is there, else one line naming each missing font and what would be used instead."""
    if match is None:
        if not shutil.which("fc-match"):
            return "fc-match (package fontconfig) is not installed, so the fonts cannot be checked"
        match = fc_match
    missing = []
    for name, family in REQUIRED.items():
        got = match(name)
        if family not in got:
            missing.append(f"{family} (would use {got[0] or 'nothing'})")
    return "missing fonts the baselines need: " + ", ".join(missing) if missing else None
