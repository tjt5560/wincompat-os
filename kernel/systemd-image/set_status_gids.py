#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Let the wcos-users group read the security status in a built root folder (DN-0001).

systemd-sysusers picks the group's number, so it is looked up in ROOTFS/etc/group and written to
status_gids in ROOTFS/etc/wcos/security/broker.json. Any doubt stops the build: without the right number
the broker lets only root read the status, and with a wrong one it lets the wrong group in.

Usage: set_status_gids.py ROOTFS   (as root, after systemd-sysusers and install-security.sh)
"""
import json
import os
import sys

GROUP = "wcos-users"
APP = "wcos-app"      # Windows apps run as this account; it must not be able to read the status


def group_id(group_text, passwd_text):
    rows = [x.split(":") for x in group_text.splitlines() if x.strip()]
    if any(len(r) != 4 for r in rows):
        raise ValueError("etc/group has a malformed line")
    found = [r for r in rows if r[0] == GROUP]
    if len(found) != 1:
        raise ValueError(f"expected one {GROUP} group, found {len(found)}")
    number, members = found[0][2], found[0][3].split(",")
    if not (number.isascii() and number.isdigit()) or int(number) == 0:
        raise ValueError(f"{GROUP} has a bad number: {number!r}")
    if [r[0] for r in rows if r[2] == number] != [GROUP]:
        raise ValueError(f"another group shares number {number}")
    app = [x.split(":") for x in passwd_text.splitlines() if x.startswith(APP + ":")]
    if APP in members or any(r[3] == number for r in app):
        raise ValueError(f"{APP} is in {GROUP}")
    return int(number)


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    root = argv[0]
    path = os.path.join(root, "etc/wcos/security/broker.json")
    try:
        with open(os.path.join(root, "etc/group"), encoding="utf-8") as g, \
                open(os.path.join(root, "etc/passwd"), encoding="utf-8") as p:
            gid = group_id(g.read(), p.read())
        with open(path, encoding="utf-8") as f:
            config = json.load(f)
        if not isinstance(config, dict):
            raise ValueError("broker.json isn't a JSON object")
        config["status_gids"] = [gid]
        with open(path, "w", encoding="utf-8") as f:   # in place: keeps root:root 0644
            f.write(json.dumps(config, indent=2) + "\n")
    except (OSError, ValueError) as e:
        print(f"error: can't set status_gids: {e}", file=sys.stderr)
        return 1
    print(f"status_gids: {GROUP} is {gid}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
