#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Print the accessibility tree of one running app as JSON, for live_shell_test.py.

It runs as its own process because pyatspi connects once, to the bus in its environment, and each
live check has its own bus. With --press it presses the first button of that name instead, and
exits with 1 if there is none.    atspi_nodes.py APP-NAME [--press BUTTON]
"""
import json
import sys

import pyatspi

out = []
press = sys.argv[3] if sys.argv[2:3] == ["--press"] else None


def walk(node, depth=0):
    if depth > 14:
        return
    item = {"role": node.getRoleName(), "name": node.name, "text": None, "box": None}
    try:
        item["text"] = node.queryText().getText(0, -1)
    except Exception:  # noqa: BLE001
        pass
    try:
        e = node.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
        item["box"] = [e.x, e.y, e.width, e.height]
    except Exception:  # noqa: BLE001
        pass
    out.append(item)
    if press is not None and item["name"] == press and "button" in item["role"]:
        node.queryAction().doAction(0)
        sys.exit(0)
    for child in node:
        if child is not None:
            walk(child, depth + 1)


for app in pyatspi.Registry.getDesktop(0):
    if app is not None and app.name == sys.argv[1]:
        walk(app)
if press is not None:
    sys.exit(1)
json.dump(out, sys.stdout)
