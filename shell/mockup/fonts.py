# SPDX-License-Identifier: MPL-2.0
"""Which font files the committed mockup baselines were made with, and whether this machine has them.

Without them text gets a different width, so every screenshot differs and it looks like a layout bug. The name isn't
enough: Debian's fonts-inter is also called "Inter", but it is another build and made all six screenshots differ."""
import hashlib, shutil, subprocess

# name the mockup asks for -> (family fontconfig must pick for it, SHA-256 of that font file)
# (Arial is what the browser uses for buttons, which do not inherit the page font; DejaVu Sans draws the symbols.)
# Update the hashes together with the baselines.
REQUIRED = {
    "Inter": ("Inter", "0be2399ea925f1f83ff974764761da9860ec50742ed29a5d4c1ffd0c5c7ac3a8"),
    "Arial": ("Arimo", "4ad7cb9f3c49026954eb6a340af040ad8de24d017ecfe94ab43eab6e243c2571"),
    "DejaVu Sans": ("DejaVu Sans", "57f73e11f51999432bf7ab22ce55b6f945d5eca1bf824404cfa9ec2e3718c84e"),
    "monospace": ("DejaVu Sans Mono", "54bf827eb99404e8f430c330ad30f063334f637eba0109b6a18d4f566a8e9dd8"),
}


def fc_match(name):
    """The families and the SHA-256 of the file fontconfig picks for a name."""
    out = subprocess.run(["fc-match", "-f", "%{family}\n%{file}", name], capture_output=True, text=True, timeout=30)
    families, _, path = out.stdout.partition("\n")
    try:
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        digest = ""
    return [f.strip() for f in families.split(",")], digest


def problem(match=None):
    """None when every font is there, else one line naming each missing or different font."""
    if match is None:
        if not shutil.which("fc-match"):
            return "fc-match (package fontconfig) is not installed, so the fonts cannot be checked"
        match = fc_match
    missing, other = [], []
    for name, (family, digest) in REQUIRED.items():
        got, got_digest = match(name)
        if family not in got:
            missing.append(f"{family} (would use {got[0] or 'nothing'})")
        elif got_digest != digest:
            other.append(f"{family} (sha256 {got_digest[:12] or 'unreadable'}, expected {digest[:12]})")
    parts = []
    if missing:
        parts.append("missing fonts the baselines need: " + ", ".join(missing))
    if other:
        parts.append("different font files from the ones the baselines need: " + ", ".join(other))
    return "; ".join(parts) or None
