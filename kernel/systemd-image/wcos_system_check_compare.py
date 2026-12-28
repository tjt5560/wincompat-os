#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Read-only, host-only comparison of two saved WCOS System Check reports.

Prints scrubbed JSON (default) or a short text summary describing changes in
overall status, checks, drivers, peripherals, and firmware. Missing results are reported as unknown.

Exit codes: 0 = comparison printed, 2 = invalid input.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import re
import stat
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SCHEMA = "wcos-system-check-v1"
MAX_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 64
STANDARD_CHECKS = (
    "hw_report", "hw_preflight", "display_caps", "sleep_check",
    "modules_and_firmware", "dmesg_errors", "compat_check", "security_check",
)
OVERALL = ("pass", "warn", "fail", "unknown")
STATUSES = ("pass", "warn", "fail", "skip", "not_installed", "unknown")
RANK = {"pass": 0, "warn": 1, "fail": 2}
MISSING = object()
EXTRA_SENSITIVE = ("password", "passwd", "secret", "token", "private_key", "api_key")


def _load():
    spec = importlib.util.spec_from_file_location("wcos_system_check_compare_source", HERE / "wcos_system_check.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load System Check scrubber")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SC = _load()


class CompareError(ValueError):
    """Invalid or unsafe input."""


def _sensitive(key: str) -> bool:
    return SC._is_sensitive_key(key) or any(word in key.lower() for word in EXTRA_SENSITIVE)


def _walk_validate(value, depth=0):
    if depth > MAX_DEPTH:
        raise CompareError("report is nested too deeply")
    if isinstance(value, dict):
        for key, item in value.items():
            _walk_validate(key, depth + 1)
            _walk_validate(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk_validate(item, depth + 1)
    elif isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CompareError("report contains invalid Unicode") from exc
    elif isinstance(value, float) and not math.isfinite(value):
        raise CompareError("report contains a non-finite number")


def _obj(value, label):
    if not isinstance(value, dict):
        raise CompareError(f"{label} must be an object")
    return value


def _list(value, label):
    if not isinstance(value, list):
        raise CompareError(f"{label} must be a list")
    return value


def _status(value, label, allowed=STATUSES):
    if not isinstance(value, str) or value not in allowed:
        raise CompareError(f"{label} has an invalid status")


def _validate_devices(devices, label, kind):
    for dev in _list(devices, label):
        _obj(dev, label)
        required = ("subsystem", "vendor", "device") if kind == "pci" else ("vendor", "product")
        for key in required:
            if not isinstance(dev.get(key), str):
                raise CompareError(f"{label} entry needs a text {key}")
        if kind == "pci":
            if "driver" not in dev or not (dev["driver"] is None or isinstance(dev["driver"], str)):
                raise CompareError(f"{label} entry has an invalid driver")
            if not isinstance(dev.get("bound"), bool):
                raise CompareError(f"{label} entry has an invalid bound flag")
            if dev["bound"] != bool(dev["driver"]):
                raise CompareError(f"{label} entry has inconsistent driver information")


def _validate_usb_interface_drivers(data, label):
    _obj(data, label)
    if not isinstance(data.get("available"), bool):
        raise CompareError(f"{label} needs an available flag")
    if data.get("informational") is not True:
        raise CompareError(f"{label} must be informational")
    for key in ("interfaces", "unbound_interfaces"):
        for item in _list(data.get(key), f"{label} {key}"):
            _obj(item, f"{label} {key}")
            for field in ("vendor", "product", "interface", "interface_class"):
                if not isinstance(item.get(field), str):
                    raise CompareError(f"{label} entry needs a text {field}")
            if "driver" not in item or not (item["driver"] is None or isinstance(item["driver"], str)):
                raise CompareError(f"{label} entry has an invalid driver")
            if item["driver"] == "" or not isinstance(item.get("bound"), bool):
                raise CompareError(f"{label} entry has invalid driver information")
            if item["bound"] != (item["driver"] is not None):
                raise CompareError(f"{label} entry has inconsistent driver information")


def validate(report, label):
    _obj(report, label)
    if report.get("schema") != SCHEMA:
        raise CompareError(f"{label} must use schema {SCHEMA}")
    _status(report.get("overall_status"), f"{label} overall_status", OVERALL)
    for key, expected in (("offline_only", True), ("telemetry_enabled", False), ("pii_scrubbed", True)):
        if key in report and report[key] is not expected:
            raise CompareError(f"{label} has an invalid {key}")
    checks = _obj(report.get("checks"), f"{label} checks")
    for name, check in checks.items():
        if not name.strip():
            raise CompareError(f"{label} has an empty check name")
        _obj(check, f"{label} check")
        _status(check.get("status"), f"{label} check")
        if "summary" in check and not isinstance(check["summary"], str):
            raise CompareError(f"{label} check summary must be text")

    overall = report["overall_status"]
    derived = SC._derive_overall_status(checks)
    details = _obj(report.get("details", {}), f"{label} details")
    log = details.get("dmesg_errors", {})
    log_check = checks.get("dmesg_errors", {})
    unavailable_warning = (
        derived == "pass"
        and overall == "warn"
        and isinstance(log, dict)
        and log.get("collection") == "unavailable"
        and log_check.get("status") == "skip"
    )
    if overall in RANK:
        if RANK[derived] > RANK[overall]:
            raise CompareError(f"{label} overall_status disagrees with its checks")
        # Older reports could pass overall when the kernel log was unavailable.
        if all(name in checks for name in STANDARD_CHECKS) and overall != derived and not unavailable_warning:
            raise CompareError(f"{label} overall_status disagrees with its checks")

    for section in ("modules_and_firmware", "ab_driver_readiness", "dmesg_errors", "hw_report"):
        if section in details:
            _obj(details[section], f"{label} {section}")

    mod = details.get("modules_and_firmware", {})
    if "status" in mod:
        _status(mod["status"], f"{label} modules_and_firmware")
    for key in ("loaded_module_count", "firmware_file_count", "usb_device_count", "external_usb_device_count"):
        if key in mod and (type(mod[key]) is not int or mod[key] < 0):
            raise CompareError(f"{label} {key} must be a non-negative integer")
    if "loaded_modules_sample" in mod:
        for item in _list(mod["loaded_modules_sample"], f"{label} loaded_modules_sample"):
            if not isinstance(item, str):
                raise CompareError(f"{label} loaded_modules_sample must contain text")
    for key in ("pci_devices", "unbound_pci_devices"):
        if key in mod:
            _validate_devices(mod[key], f"{label} {key}", "pci")
    if "usb_devices" in mod:
        _validate_devices(mod["usb_devices"], f"{label} usb_devices", "usb")
    if "usb_interface_drivers" in mod:
        _validate_usb_interface_drivers(mod["usb_interface_drivers"], f"{label} usb_interface_drivers")
    if "firmware_root" in mod and not (mod["firmware_root"] is None or isinstance(mod["firmware_root"], str)):
        raise CompareError(f"{label} firmware_root must be text or null")

    ab = details.get("ab_driver_readiness", {})
    if "status" in ab:
        _status(ab["status"], f"{label} ab_driver_readiness")
    if "verified" in ab and not isinstance(ab["verified"], bool):
        raise CompareError(f"{label} ab_driver_readiness verified must be boolean")
    for key in ("readiness", "mode", "active_slot", "inactive_slot", "active_driver",
                "inactive_driver", "kernel_release", "extension", "summary", "remediation"):
        if key in ab and not (ab[key] is None or isinstance(ab[key], str)):
            raise CompareError(f"{label} ab_driver_readiness {key} must be text or null")

    dmesg = details.get("dmesg_errors", {})
    if "source" in dmesg and not isinstance(dmesg["source"], str):
        raise CompareError(f"{label} dmesg source must be text")
    if "by_subsystem" in dmesg:
        by = _obj(dmesg["by_subsystem"], f"{label} dmesg by_subsystem")
        if "firmware" in by:
            for item in _list(by["firmware"], f"{label} firmware errors"):
                if not isinstance(item, str):
                    raise CompareError(f"{label} firmware errors must contain text")

    hw = details.get("hw_report", {})
    sections = _obj(hw.get("sections", {}), f"{label} hw_report sections")
    if "firmware" in sections:
        _obj(sections["firmware"], f"{label} hardware firmware")
    if "hwcheck" in sections:
        hwcheck = _obj(sections["hwcheck"], f"{label} hwcheck")
        if "firmware" in hwcheck:
            _obj(hwcheck["firmware"], f"{label} hwcheck firmware")
    return report


def load_report(raw, label):
    if not isinstance(raw, str) or not raw.strip():
        raise CompareError(f"empty path for {label}")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CompareError(f"invalid path for {label}") from exc
    path = Path(raw)
    SC._assert_no_traversal_or_symlink(path, label)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise CompareError(f"{label} must be a regular file")
        if st.st_size > MAX_BYTES:
            raise CompareError(f"{label} exceeds size limit")
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise CompareError(f"{label} exceeds size limit")
    try:
        report = SC._strict_json_loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise CompareError(f"{label} is not valid JSON") from exc
    _walk_validate(report)
    return validate(report, label)


class Scrubber:
    def __init__(self, reports):
        tokens = set(SC._runtime_pii_tokens())

        def collect(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    if _sensitive(key):
                        collect_private(item)
                    else:
                        collect(item)
            elif isinstance(value, list):
                for item in value:
                    collect(item)

        def collect_private(value):
            if isinstance(value, str):
                if len(value.strip()) >= 3 and not value.startswith("<") and value.strip().lower() not in SC.SAFE_GENERIC_TOKENS:
                    tokens.add(value.strip())
            elif isinstance(value, int) and not isinstance(value, bool):
                collect_private(str(value))
            elif isinstance(value, (dict, list)):
                items = value.values() if isinstance(value, dict) else value
                for item in items:
                    collect_private(item)

        for report in reports:
            collect(report)
        self.tokens = tuple(sorted(tokens, key=lambda t: (-len(t), t)))

    def text(self, value):
        out = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value)
        decoded = SC._decode_pct_ascii(out)
        cleaned = SC.scrub_text(decoded, extra_tokens=self.tokens)
        if cleaned != decoded:
            out = cleaned
        else:
            out = SC.scrub_text(out, extra_tokens=self.tokens)
        # Remove private identifiers even when adjacent to underscores.
        for token in self.tokens:
            out = re.sub(rf"(?i)(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])", "<redacted>", out)
        return out

    def clean(self, value):
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                clean_key = self.text(key)
                if clean_key in result:
                    raise CompareError("report contains fields that become identical after scrubbing")
                result[clean_key] = "<redacted>" if _sensitive(key) else self.clean(item)
            return result
        if isinstance(value, list):
            return [self.clean(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        return value


def _canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)


def _get(obj, *keys):
    for key in keys:
        if not isinstance(obj, dict) or key not in obj:
            return MISSING
        obj = obj[key]
    return obj


def _diff(before, after, **extra):
    if before is MISSING or after is MISSING:
        return {
            "change": "unknown",
            "before": "unknown" if before is MISSING else before,
            "after": "unknown" if after is MISSING else after,
            **extra,
        }
    return {
        "change": "unchanged" if _canon(before) == _canon(after) else "changed",
        "before": before,
        "after": after,
        **extra,
    }


def _transition(before, after):
    if before is MISSING or after is MISSING:
        return "unknown"
    if before not in RANK or after not in RANK:
        if before == after and before in ("skip", "not_installed"):
            return "unchanged"
        return "unknown"
    if before == after:
        return "unchanged"
    if after == "pass":
        return "resolved"
    if RANK[after] > RANK[before]:
        return "regression"
    return "improved"


def _devices(before, after, kind):
    if before is MISSING or after is MISSING:
        return {"change": "unknown", "devices": []}

    def group(devices):
        groups = {}
        for dev in devices:
            if kind == "pci":
                ident = {k: dev[k] for k in ("subsystem", "vendor", "device")}
                value = {"driver": dev["driver"], "bound": dev["bound"]}
            elif kind == "usb_interface":
                ident = {k: dev[k] for k in ("vendor", "product", "interface", "interface_class")}
                value = {"driver": dev["driver"], "bound": dev["bound"]}
            else:
                ident = {k: dev[k] for k in ("vendor", "product")}
                value = {k: v for k, v in dev.items() if k not in ident}
            key = _canon(ident)
            groups.setdefault(key, {"id": ident, "values": []})["values"].append(value)
        return groups

    a, b = group(before), group(after)
    changes = []
    for key in sorted(set(a) | set(b)):
        left = sorted(a.get(key, {}).get("values", []), key=_canon)
        right = sorted(b.get(key, {}).get("values", []), key=_canon)
        ident = (a.get(key) or b.get(key))["id"]
        remaining = list(right)
        unmatched = []
        for item in left:
            match = next((i for i, other in enumerate(remaining) if _canon(item) == _canon(other)), None)
            if match is None:
                unmatched.append(item)
            else:
                remaining.pop(match)
        for i in range(max(len(unmatched), len(remaining))):
            x = unmatched[i] if i < len(unmatched) else MISSING
            y = remaining[i] if i < len(remaining) else MISSING
            entry = {"device": ident, **_diff(x, y)}
            if kind == "pci" and x is not MISSING and y is not MISSING:
                if not x["bound"] and y["bound"]:
                    entry["change"] = "resolved"
                elif x["bound"] and not y["bound"]:
                    entry["change"] = "regression"
            if kind == "usb_interface":
                if x is MISSING:
                    entry = {"device": ident, "change": "added", "before": None, "after": y}
                elif y is MISSING:
                    entry = {"device": ident, "change": "removed", "before": x, "after": None}
            changes.append(entry)
    return {"change": _aggregate(changes), "devices": changes}


def _aggregate(entries):
    kinds = [e["change"] for e in entries]
    if any(k not in ("unchanged", "unknown") for k in kinds):
        return "changed"
    if "unknown" in kinds:
        return "unknown"
    return "unchanged"


def _fields(pairs):
    return {name: _diff(a, b) for name, (a, b) in pairs.items() if
            not (a is not MISSING and b is not MISSING and _canon(a) == _canon(b))}


def _firmware_errors(report):
    check = report["checks"].get("dmesg_errors")
    if check is None or check["status"] not in RANK:
        return MISSING
    dmesg = _get(report, "details", "dmesg_errors")
    errors = _get(report, "details", "dmesg_errors", "by_subsystem", "firmware")
    if errors is MISSING or not isinstance(dmesg, dict):
        return MISSING
    if dmesg.get("source") not in ("file", "dmesg"):
        return MISSING
    return [re.sub(r"^\[\s*\d+(?:\.\d+)?\]\s*", "", line) for line in errors]


def _audio_cards(report, label):
    """Return only audio card numbers and driver bindings from a saved report."""
    peripherals = report.get("details", {}).get("peripherals")
    if not isinstance(peripherals, dict):
        return MISSING
    audio = peripherals.get("audio")
    if not isinstance(audio, dict) or "cards" not in audio:
        return MISSING
    if any(section.get("status") in ("skip", "not_installed", "unknown")
           for section in (peripherals, audio)):
        return MISSING
    cards = {}
    unknown = False
    for item in _list(audio["cards"], f"{label} audio cards"):
        _obj(item, f"{label} audio cards")
        card = item.get("card")
        if not isinstance(card, str) or not re.fullmatch(r"card[0-9]+", card):
            raise CompareError(f"{label} audio entry has an invalid card")
        if card in cards:
            raise CompareError(f"{label} audio entries contain a duplicate card")
        if "driver" not in item:
            unknown = True
            cards[card] = None
            continue
        driver = item["driver"]
        if driver is not None and (not isinstance(driver, str) or not driver):
            raise CompareError(f"{label} audio entry has an invalid driver")
        cards[card] = {"driver": driver, "bound": driver is not None}
    return MISSING if unknown else cards


def _compare_audio(before, after):
    a = _audio_cards(before, "before report")
    b = _audio_cards(after, "after report")
    result = {"change": "unknown", "informational": True, "cards": []}
    if a is MISSING or b is MISSING:
        result["before"] = "unknown" if a is MISSING else "available"
        result["after"] = "unknown" if b is MISSING else "available"
        return result
    for card in sorted(set(a) | set(b), key=lambda name: (len(name), name)):
        ident = {"card": card}
        if card not in a:
            result["cards"].append({"device": ident, "change": "added", "before": None, "after": b[card]})
        elif card not in b:
            result["cards"].append({"device": ident, "change": "removed", "before": a[card], "after": None})
        elif a[card] != b[card]:
            result["cards"].append({"device": ident, **_diff(a[card], b[card])})
    result["change"] = _aggregate(result["cards"])
    return result


def _valid_network_interface(name):
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    try:
        if len(name.encode("utf-8")) > 15:
            return False
    except UnicodeEncodeError:
        return False
    return not any(c in "/:" or c.isspace() or ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)


def _class_devices(report, label, section, prefix, kind):
    peripherals = report.get("details", {}).get("peripherals")
    if not isinstance(peripherals, dict) or section not in peripherals:
        return "unknown", MISSING
    data = _obj(peripherals[section], f"{label} {section}")
    status = data.get("status")
    if not isinstance(status, str) or status not in (
        "detected", "none_detected", "unavailable", "unreadable", "unknown", "skip", "not_installed"
    ):
        raise CompareError(f"{label} {section} has an invalid status")
    if peripherals.get("status") in ("skip", "not_installed", "unknown"):
        return "unknown", MISSING
    if status not in ("detected", "none_detected"):
        return status, MISSING
    devices = {}
    unknown = False
    for item in _list(data.get("devices"), f"{label} {kind} devices"):
        _obj(item, f"{label} {kind} devices")
        video = item.get(prefix)
        if section == "network_interfaces":
            valid = _valid_network_interface(video)
        elif section == "storage_devices":
            valid = (isinstance(video, str) and 0 < len(video) <= 64
                     and video not in (".", "..")
                     and re.fullmatch(r"[A-Za-z0-9_.!+-]+", video) is not None)
        else:
            valid = isinstance(video, str) and re.fullmatch(prefix + r"[0-9]+", video)
        if not valid:
            raise CompareError(f"{label} {kind} entry has an invalid {prefix} device")
        if video in devices:
            raise CompareError(f"{label} {kind} entries contain a duplicate {prefix} device")
        if "driver" not in item:
            unknown = True
            devices[video] = None
            continue
        driver = item["driver"]
        if driver is not None and (not isinstance(driver, str) or not driver):
            raise CompareError(f"{label} {kind} entry has an invalid driver")
        bound = driver is not None
        if "bound" in item and (not isinstance(item["bound"], bool) or item["bound"] != bound):
            raise CompareError(f"{label} {kind} entry has inconsistent driver information")
        devices[video] = {"driver": driver, "bound": bound}
    if (status == "detected") != bool(devices):
        raise CompareError(f"{label} {section} has an inconsistent status")
    if unknown:
        return "unknown", MISSING
    return status, devices


def _compare_class_devices(before, after, section, prefix, kind):
    a_status, a = _class_devices(before, "before report", section, prefix, kind)
    b_status, b = _class_devices(after, "after report", section, prefix, kind)
    result = {"change": "unknown", "informational": True, "devices": []}
    if a is MISSING or b is MISSING:
        result["before"] = a_status
        result["after"] = b_status
        return result
    for video in sorted(set(a) | set(b), key=lambda name: (len(name), name)):
        ident = {prefix: video}
        if video not in a:
            result["devices"].append({"device": ident, "change": "added", "before": None, "after": b[video]})
        elif video not in b:
            result["devices"].append({"device": ident, "change": "removed", "before": a[video], "after": None})
        elif a[video] != b[video]:
            result["devices"].append({"device": ident, **_diff(a[video], b[video])})
    result["change"] = _aggregate(result["devices"])
    return result


def _compare_webcams(before, after):
    return _compare_class_devices(before, after, "webcams", "video", "webcam")


def _display_connectors(report, label):
    peripherals = report.get("details", {}).get("peripherals")
    if not isinstance(peripherals, dict) or "display_connectors" not in peripherals:
        return "unknown", MISSING
    data = _obj(peripherals["display_connectors"], f"{label} display_connectors")
    status = data.get("status")
    if not isinstance(status, str) or status not in (
        "detected", "none_detected", "unavailable", "unreadable", "unknown", "skip", "not_installed"
    ):
        raise CompareError(f"{label} display_connectors has an invalid status")
    if peripherals.get("status") in ("skip", "not_installed", "unknown"):
        return "unknown", MISSING
    if status not in ("detected", "none_detected"):
        return status, MISSING
    devices = {}
    for item in _list(data.get("devices"), f"{label} display connector devices"):
        _obj(item, f"{label} display connector devices")
        name = item.get("connector")
        if not isinstance(name, str) or not re.fullmatch(
            r"card[0-9]+-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-[0-9]+", name
        ):
            raise CompareError(f"{label} display connector entry has an invalid connector")
        if name in devices:
            raise CompareError(f"{label} display connector entries contain a duplicate connector")
        connection = item.get("status", "unknown")
        enabled = item.get("enabled")
        if not isinstance(connection, str) or connection not in ("connected", "disconnected", "unknown"):
            raise CompareError(f"{label} display connector entry has an invalid connection status")
        if enabled is not None and not isinstance(enabled, bool):
            raise CompareError(f"{label} display connector entry has an invalid enabled state")
        devices[name] = {"status": connection, "enabled": enabled}
    if (status == "detected") != bool(devices):
        raise CompareError(f"{label} display_connectors has an inconsistent status")
    return status, devices


def _compare_display_connectors(before, after):
    a_status, a = _display_connectors(before, "before report")
    b_status, b = _display_connectors(after, "after report")
    result = {"change": "unknown", "informational": True, "devices": []}
    if a is MISSING or b is MISSING:
        result["before"] = a_status
        result["after"] = b_status
        return result

    def sort_key(name):
        return [(0, int(part), "") if part.isdigit() else (1, 0, part)
                for part in re.split(r"([0-9]+)", name)]

    for name in sorted(set(a) | set(b), key=sort_key):
        ident = {"connector": name}
        if name not in a:
            change = "added"
        elif name not in b:
            change = "removed"
        else:
            x, y = a[name], b[name]
            changed = (
                (x["status"] != "unknown" and y["status"] != "unknown" and x["status"] != y["status"])
                or (x["enabled"] is not None and y["enabled"] is not None and x["enabled"] != y["enabled"])
            )
            unknown = any(
                v["status"] == "unknown" or v["enabled"] is None for v in (x, y)
            )
            if changed:
                change = "changed"
            elif unknown:
                change = "unknown"
            else:
                continue
        result["devices"].append({
            "device": ident,
            "change": change,
            "before": a.get(name),
            "after": b.get(name),
        })
    result["change"] = _aggregate(result["devices"])
    return result


def _module_inventory(report, key):
    check = report["checks"].get("modules_and_firmware")
    modules = _get(report, "details", "modules_and_firmware")
    if check is None or check["status"] not in RANK or not isinstance(modules, dict):
        return None
    if modules.get("status") in ("skip", "not_installed", "unknown"):
        return None
    data = modules.get(key)
    if not isinstance(data, dict) or data.get("informational", True) is not True:
        return None
    return data


def _firmware_inventory(report):
    data = _module_inventory(report, "firmware_inventory")
    if data is None:
        return None
    status = data.get("status")
    errors = data.get("unreadable_directory_count")
    capped = data.get("capped")
    if not isinstance(status, str) or status not in (
        "complete", "missing", "unreadable", "capped", "skipped"
    ):
        return None
    if type(errors) is not int or errors < 0 or not isinstance(capped, bool):
        return None
    if status == "complete" and (errors or capped):
        return None
    return {"status": status, "unreadable_directory_count": errors, "capped": capped}


def _compare_firmware_inventory(before, after):
    a = _firmware_inventory(before)
    b = _firmware_inventory(after)
    result = {
        "change": "unknown",
        "informational": True,
        "before": "unknown" if a is None else a,
        "after": "unknown" if b is None else b,
        "state_change": "unknown",
    }
    if a is not None and b is not None:
        result["state_change"] = "unchanged" if a["status"] == b["status"] else "changed"
        if a["status"] == "complete" and b["status"] == "complete":
            result["change"] = "unchanged" if a == b else "changed"
    return result


def _other_pci_groups(report):
    data = _module_inventory(report, "other_pci_devices")
    if data is None:
        return "unknown", None
    status = data.get("status")
    if not isinstance(status, str):
        return "unknown", None
    if status not in ("detected", "none_detected"):
        if status in ("unavailable", "unreadable", "skip", "not_installed"):
            return status, None
        return "unknown", None
    devices = data.get("devices")
    if not isinstance(devices, list) or (status == "detected") != bool(devices):
        return "unknown", None
    groups = {}
    for item in devices:
        if not isinstance(item, dict):
            return "unknown", None
        cls, vendor, device = item.get("class"), item.get("vendor"), item.get("device")
        if not all(isinstance(v, str) for v in (cls, vendor, device)):
            return "unknown", None
        cls, vendor, device = cls.lower(), vendor.lower(), device.lower()
        if not (
            re.fullmatch(r"0x(?:[0-9a-f]{2}|[0-9a-f]{4}|[0-9a-f]{6})", cls)
            and re.fullmatch(r"0x[0-9a-f]{4}", vendor)
            and re.fullmatch(r"0x[0-9a-f]{4}", device)
        ):
            return "unknown", None
        if "driver" not in item or "bound" not in item:
            return "unknown", None
        driver, bound = item["driver"], item["bound"]
        if driver is None:
            if bound is not False:
                return "unknown", None
        elif (
            not isinstance(driver, str) or not driver or bound is not True
            or "/" in driver or "\\" in driver
        ):
            return "unknown", None
        key = (cls, vendor, device)
        groups.setdefault(key, []).append({"driver": driver, "bound": bound})
    for values in groups.values():
        values.sort(key=_canon)
    return status, groups


def _compare_other_pci(before, after):
    a_status, a = _other_pci_groups(before)
    b_status, b = _other_pci_groups(after)
    result = {"change": "unknown", "informational": True, "devices": []}
    if a is None or b is None:
        result["before"] = a_status
        result["after"] = b_status
        return result

    def group(values):
        return {"count": len(values), "drivers": values}

    for key in sorted(set(a) | set(b)):
        ident = dict(zip(("class", "vendor", "device"), key))
        if key not in a:
            result["devices"].append({
                "device": ident, "change": "added", "before": None, "after": group(b[key]),
            })
        elif key not in b:
            result["devices"].append({
                "device": ident, "change": "removed", "before": group(a[key]), "after": None,
            })
        elif a[key] != b[key]:
            result["devices"].append({
                "device": ident, "change": "changed",
                "before": group(a[key]), "after": group(b[key]),
            })
    result["change"] = _aggregate(result["devices"])
    return result


def compare(before, after):
    scrubber = Scrubber([before, after])
    a, b = before, after

    checks = {}
    unchanged = []
    names = list(dict.fromkeys([*STANDARD_CHECKS, *sorted(set(a["checks"]) | set(b["checks"]))]))
    for name in names:
        x = a["checks"].get(name, MISSING)
        y = b["checks"].get(name, MISSING)
        xs = MISSING if x is MISSING else x["status"]
        ys = MISSING if y is MISSING else y["status"]
        change = _transition(xs, ys)
        xsum = None if x is MISSING else x.get("summary")
        ysum = None if y is MISSING else y.get("summary")
        if change == "unchanged" and xsum != ysum:
            change = "changed"
        if change == "unchanged":
            unchanged.append(name)
            continue
        checks[name] = {
            "change": change,
            "before": {"status": "unknown"} if x is MISSING else {"status": xs, **({"summary": xsum} if xsum is not None else {})},
            "after": {"status": "unknown"} if y is MISSING else {"status": ys, **({"summary": ysum} if ysum is not None else {})},
        }

    overall_change = _transition(a["overall_status"], b["overall_status"])
    incomplete = any(
        name not in a["checks"] or name not in b["checks"]
        for name in names
    )
    incomplete = incomplete or any(c["change"] == "unknown" for c in checks.values())
    if incomplete and overall_change in ("resolved", "improved", "unchanged"):
        overall_change = "unknown"
    overall = {"change": overall_change, "before": a["overall_status"], "after": b["overall_status"]}

    def detail(report, *keys):
        # A missing or skipped parent check cannot establish that its details are resolved.
        parent = {
            "modules_and_firmware": "modules_and_firmware",
            "hw_report": "hw_report",
            "dmesg_errors": "dmesg_errors",
        }.get(keys[0])
        if parent is not None:
            check = report["checks"].get(parent)
            if check is None or check["status"] not in RANK:
                return MISSING
            section = _get(report, "details", keys[0])
            if isinstance(section, dict) and section.get("status") in ("skip", "not_installed", "unknown"):
                return MISSING
        return _get(report, "details", *keys)

    def both(*keys):
        return detail(a, *keys), detail(b, *keys)

    pci = _devices(*both("modules_and_firmware", "pci_devices"), "pci")
    usb = _devices(*both("modules_and_firmware", "usb_devices"), "usb")

    def usb_bindings(report):
        data = detail(report, "modules_and_firmware", "usb_interface_drivers")
        if data is MISSING or not data["available"]:
            return MISSING
        return data["interfaces"]

    usb_before, usb_after = usb_bindings(a), usb_bindings(b)
    usb_compared = _devices(usb_before, usb_after, "usb_interface")
    usb_interfaces = {"change": usb_compared["change"], "interfaces": usb_compared["devices"]}
    if usb_before is MISSING or usb_after is MISSING:
        usb_interfaces["before"] = "unknown" if usb_before is MISSING else "available"
        usb_interfaces["after"] = "unknown" if usb_after is MISSING else "available"

    driver_keys = ("status", "loaded_module_count", "loaded_modules_sample", "unbound_pci_devices",
                   "usb_device_count", "external_usb_device_count")
    driver_fields = _fields({k: both("modules_and_firmware", k) for k in driver_keys})
    ab_keys = ("status", "readiness", "mode", "active_slot", "inactive_slot", "active_driver",
               "inactive_driver", "kernel_release", "extension", "verified", "summary", "remediation")
    ab_fields = _fields({k: both("ab_driver_readiness", k) for k in ab_keys})

    drivers = {
        "pci_devices": pci,
        "usb_devices": usb,
        "usb_interface_drivers": usb_interfaces,
        "audio_cards": _compare_audio(a, b),
        "webcams": _compare_webcams(a, b),
        "input_devices": _compare_class_devices(a, b, "input_devices", "input", "input"),
        "display_connectors": _compare_display_connectors(a, b),
        "bluetooth": _compare_class_devices(a, b, "bluetooth", "hci", "bluetooth"),
        "network_interfaces": _compare_class_devices(a, b, "network_interfaces", "interface", "network"),
        "storage_devices": _compare_class_devices(a, b, "storage_devices", "disk", "storage"),
        "hid_devices": _compare_class_devices(a, b, "hid_devices", "hidraw", "HID"),
        "other_pci_devices": _compare_other_pci(a, b),
        "modules": driver_fields,
        "ab_driver_readiness": ab_fields,
        "note": "Loaded modules and USB devices are recorded as limited samples in saved reports.",
    }
    driver_changes = [pci, usb, *driver_fields.values(), *ab_fields.values()]
    # USB interface diagnostics are informational. Missing data is reported as
    # unknown in its own section; actual binding changes affect the aggregate.
    if usb_interfaces["change"] == "changed":
        driver_changes.append(usb_interfaces)
    drivers["change"] = _aggregate(driver_changes)

    firmware = _fields({
        "firmware_file_count": both("modules_and_firmware", "firmware_file_count"),
        "firmware_root": both("modules_and_firmware", "firmware_root"),
        "firmware_errors": (_firmware_errors(a), _firmware_errors(b)),
        "boot_firmware": both("hw_report", "sections", "hwcheck", "firmware"),
        "hardware_firmware": both("hw_report", "sections", "firmware"),
    })
    result = {
        "schema": "wcos-system-check-compare-v1",
        "overall_status": overall,
        "checks": checks,
        "unchanged_checks": unchanged,
        "drivers": drivers,
        "firmware": {
            "change": _aggregate(list(firmware.values())),
            "fields": firmware,
            "firmware_inventory": _compare_firmware_inventory(a, b),
        },
        "pii_scrubbed": True,
    }
    if "hardware_diagnostics" in a or "hardware_diagnostics" in b:
        before_hw = SC.normalize_hardware_diagnostics(a.get("hardware_diagnostics"))
        after_hw = SC.normalize_hardware_diagnostics(b.get("hardware_diagnostics"))
        compared = {}
        for x, y in zip(before_hw["checks"], after_hw["checks"]):
            if x["status"] == "unknown" or y["status"] == "unknown":
                change = "unknown"
            elif x == y:
                change = "unchanged"
            elif x["status"] == "pass" and y["status"] == "warn":
                change = "regressed"
            elif x["status"] == "warn" and y["status"] == "pass":
                change = "improved"
            else:
                change = "changed"
            compared[x["id"]] = {"change": change, "before": x, "after": y}
        changes = {entry["change"] for entry in compared.values()}
        if "regressed" in changes:
            change = "regressed"
        elif "unknown" in changes:
            change = "unknown"
        elif changes == {"unchanged"}:
            change = "unchanged"
        elif changes <= {"unchanged", "improved"}:
            change = "improved"
        else:
            change = "changed"
        result["hardware_diagnostics"] = {
            "change": change,
            "before_status": before_hw["status"],
            "after_status": after_hw["status"],
            "checks": compared,
        }
    if "firewall_live" in a or "firewall_live" in b:
        before_fw = SC.normalize_firewall_live(a.get("firewall_live"))
        after_fw = SC.normalize_firewall_live(b.get("firewall_live"))
        if before_fw["status"] == "unknown" or after_fw["status"] == "unknown":
            change = "unknown"
        elif before_fw == after_fw:
            change = "unchanged"
        elif before_fw["status"] == "pass" and after_fw["status"] == "warn":
            change = "regressed"
        elif before_fw["status"] == "warn" and after_fw["status"] == "pass":
            change = "improved"
        else:
            change = "changed"
        result["firewall_live"] = {
            "change": change,
            "before_status": before_fw["status"],
            "after_status": after_fw["status"],
            "before": before_fw,
            "after": after_fw,
        }
    return _scrub_result(result, scrubber)


def _scrub_result(result, scrubber):
    def clean_diff(entry):
        cleaned = dict(entry)
        for key in ("before", "after", "device"):
            if key in entry:
                cleaned[key] = scrubber.clean(entry[key])
        return cleaned

    checks = {}
    for name, entry in result["checks"].items():
        key = scrubber.text(name)
        if key in checks:
            raise CompareError("report contains check names that become identical after scrubbing")
        checks[key] = {
            "change": entry["change"],
            **{
                side: {
                    k: (v if k == "status" else scrubber.clean(v))
                    for k, v in entry[side].items()
                }
                for side in ("before", "after")
            },
        }
    result["checks"] = checks
    result["unchanged_checks"] = [scrubber.text(n) for n in result["unchanged_checks"]]
    drivers = result["drivers"]
    for key in ("pci_devices", "usb_devices"):
        drivers[key]["devices"] = [clean_diff(e) for e in drivers[key]["devices"]]
    usb_interfaces = drivers["usb_interface_drivers"]
    usb_interfaces["interfaces"] = [clean_diff(e) for e in usb_interfaces["interfaces"]]
    audio_cards = drivers["audio_cards"]
    audio_cards["cards"] = [clean_diff(e) for e in audio_cards["cards"]]
    webcams = drivers["webcams"]
    webcams["devices"] = [clean_diff(e) for e in webcams["devices"]]
    input_devices = drivers["input_devices"]
    input_devices["devices"] = [clean_diff(e) for e in input_devices["devices"]]
    display_connectors = drivers["display_connectors"]
    display_connectors["devices"] = [clean_diff(e) for e in display_connectors["devices"]]
    bluetooth = drivers["bluetooth"]
    bluetooth["devices"] = [clean_diff(e) for e in bluetooth["devices"]]
    network_interfaces = drivers["network_interfaces"]
    network_interfaces["devices"] = [clean_diff(e) for e in network_interfaces["devices"]]
    storage_devices = drivers["storage_devices"]
    storage_devices["devices"] = [clean_diff(e) for e in storage_devices["devices"]]
    hid_devices = drivers["hid_devices"]
    hid_devices["devices"] = [clean_diff(e) for e in hid_devices["devices"]]
    other_pci = drivers["other_pci_devices"]
    other_pci["devices"] = [clean_diff(e) for e in other_pci["devices"]]
    result["firmware"]["firmware_inventory"] = clean_diff(result["firmware"]["firmware_inventory"])
    for group in (drivers["modules"], drivers["ab_driver_readiness"], result["firmware"]["fields"]):
        for key, entry in group.items():
            group[key] = clean_diff(entry)
    return result


def render_text(result, scrubber):
    """Render an already scrubbed comparison as a short text summary."""
    def safe(value):
        if value is None:
            text = "none"
        elif isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, list):
            text = f"{len(value)} item" + ("" if len(value) == 1 else "s")
        elif isinstance(value, dict):
            text = f"{len(value)} field" + ("" if len(value) == 1 else "s")
        else:
            text = str(value)
        text = scrubber.text(text)
        text = "".join(c if c.isprintable() else " " for c in text)
        if len(text) > 120:
            text = text[:117] + "..."
        return text

    def change_label(change):
        return "unknown (cannot compare)" if change == "unknown" else safe(change)

    def device_line(label, data, key="devices"):
        entries = data.get(key, [])
        change = data["change"]
        if change == "unknown" and not entries:
            if "before" in data or "after" in data:
                return (f"  - {label}: unknown (cannot compare; "
                        f"before: {safe(data.get('before', 'unknown'))}, "
                        f"after: {safe(data.get('after', 'unknown'))})")
            return f"  - {label}: unknown (cannot compare)"
        if not entries:
            return f"  - {label}: {change_label(change)}"
        counts = {}
        for entry in entries:
            kind = entry["change"]
            counts[kind] = counts.get(kind, 0) + 1
        order = ("changed", "added", "removed", "regression", "improved", "resolved", "unknown")
        parts = [f"{counts[k]} {k}" for k in order if k in counts]
        parts.extend(f"{v} {safe(k)}" for k, v in counts.items() if k not in order)
        return f"  - {label}: {change_label(change)} ({', '.join(parts)})"

    def field_lines(fields, prefix=""):
        lines = []
        unknown = []
        for name, entry in fields.items():
            label = prefix + safe(name)
            if entry["change"] == "unknown":
                sides = [side for side in ("before", "after") if entry.get(side) == "unknown"]
                where = " and ".join(sides) if sides else "saved reports"
                unknown.append(f"{label} ({where})")
            elif entry["change"] != "unchanged":
                lines.append(
                    f"  - {label}: {change_label(entry['change'])} "
                    f"({safe(entry.get('before'))} -> {safe(entry.get('after'))})"
                )
        if unknown:
            lines.append("  - Unknown data: " + ", ".join(unknown))
        return lines

    overall = result["overall_status"]
    lines = [
        "WCOS System Check Comparison",
        "",
        f"Overall status: {change_label(overall['change'])} "
        f"({safe(overall['before'])} -> {safe(overall['after'])})",
        "",
        f"Checks: {len(result['checks'])} changed or unknown, "
        f"{len(result['unchanged_checks'])} unchanged",
    ]
    checks = list(result["checks"].items())
    for name, entry in checks[:20]:
        before = entry["before"].get("status", "unknown")
        after = entry["after"].get("status", "unknown")
        line = f"  - {safe(name)}: {change_label(entry['change'])} ({safe(before)} -> {safe(after)})"
        if entry["change"] == "changed" and before == after:
            line += ", details changed"
        lines.append(line)
    if len(checks) > 20:
        lines.append(f"  - {len(checks) - 20} more checks; use JSON output to see all")

    drivers = result["drivers"]
    lines.extend(["", f"Drivers: {change_label(drivers['change'])}"])
    for key, label, entries in (
        ("pci_devices", "PCI devices", "devices"),
        ("usb_devices", "USB devices", "devices"),
        ("usb_interface_drivers", "USB interface drivers", "interfaces"),
    ):
        lines.append(device_line(label, drivers[key], entries))
    lines.extend(field_lines(drivers["modules"], "Modules / "))
    lines.extend(field_lines(drivers["ab_driver_readiness"], "A/B driver readiness / "))

    lines.extend(["", "Peripherals (informational):"])
    for key, label, entries in (
        ("audio_cards", "Audio cards", "cards"),
        ("webcams", "Webcams", "devices"),
        ("input_devices", "Input devices", "devices"),
        ("display_connectors", "Display connectors", "devices"),
        ("bluetooth", "Bluetooth adapters", "devices"),
        ("network_interfaces", "Network interfaces", "devices"),
        ("storage_devices", "Storage devices", "devices"),
        ("hid_devices", "HID devices", "devices"),
    ):
        lines.append(device_line(label, drivers[key], entries))

    firmware = result["firmware"]
    lines.extend(["", f"Firmware: {change_label(firmware['change'])}"])
    lines.extend(field_lines(firmware["fields"]))

    lines.extend(["", "Firmware inventory and additional PCI devices (informational):"])
    inventory = firmware["firmware_inventory"]

    def inventory_text(value):
        if not isinstance(value, dict):
            return "unknown"
        text = safe(value["status"])
        extra = []
        if value.get("unreadable_directory_count"):
            extra.append(f"{safe(value['unreadable_directory_count'])} unreadable")
        if value.get("capped"):
            extra.append("capped")
        if extra:
            text += " [" + ", ".join(extra) + "]"
        return text

    inventory_line = (
        f"  - Firmware inventory: {change_label(inventory['change'])} "
        f"({inventory_text(inventory['before'])} -> {inventory_text(inventory['after'])})"
    )
    if inventory["change"] == "unknown" and inventory["state_change"] != "unknown":
        inventory_line += f"; recorded state {safe(inventory['state_change'])}"
    lines.append(inventory_line)

    other_pci = drivers["other_pci_devices"]
    lines.append(device_line("Additional PCI devices", other_pci))

    def pci_group_text(value):
        if value is None:
            return "none"
        counts = {}
        for item in value["drivers"]:
            name = safe(item["driver"]) if item["bound"] else "unbound"
            counts[name] = counts.get(name, 0) + 1
        bindings = ", ".join(f"{name} x{count}" for name, count in counts.items())
        return f"{safe(value['count'])} device(s) [{bindings}]"

    for entry in other_pci["devices"][:20]:
        ident = entry["device"]
        lines.append(
            f"    - class={safe(ident['class'])} vendor={safe(ident['vendor'])} "
            f"device={safe(ident['device'])}: {change_label(entry['change'])} "
            f"({pci_group_text(entry['before'])} -> {pci_group_text(entry['after'])})"
        )
    if len(other_pci["devices"]) > 20:
        lines.append(f"    - {len(other_pci['devices']) - 20} more PCI groups; use JSON output to see all")

    if "hardware_diagnostics" in result:
        hardware = result["hardware_diagnostics"]
        lines.append(
            f"Hardware security diagnostics: {safe(hardware['change'])} "
            f"({safe(hardware['before_status'])} -> {safe(hardware['after_status'])})"
        )
        for name, entry in hardware["checks"].items():
            def describe_hardware(item):
                text = f"{item['status']} ({item['value']})"
                if "reason" in item:
                    text += f" [{item['reason']}]"
                return safe(text)
            lines.append(
                f"  - {safe(name)}: {safe(entry['change'])} "
                f"({describe_hardware(entry['before'])} -> {describe_hardware(entry['after'])})"
            )
            x = {v["name"]: v for v in entry["before"].get("vulnerabilities", [])}
            y = {v["name"]: v for v in entry["after"].get("vulnerabilities", [])}
            for cpu in sorted(set(x) | set(y)):
                if x.get(cpu) != y.get(cpu):
                    lines.append(
                        f"    - {safe(cpu)}: {safe(x.get(cpu, {}).get('state', 'unknown'))}"
                        f" -> {safe(y.get(cpu, {}).get('state', 'unknown'))}"
                    )
            xc = entry["before"].get("unrecognized_count", 0)
            yc = entry["after"].get("unrecognized_count", 0)
            if xc != yc:
                lines.append(f"    - unrecognized entries: {safe(xc)} -> {safe(yc)}")

    if "firewall_live" in result:
        firewall = result["firewall_live"]
        before_fw = SC.normalize_firewall_live(firewall.get("before"))
        after_fw = SC.normalize_firewall_live(firewall.get("after"))
        lines.append(
            f"Loaded firewall: {safe(firewall['change'])} "
            f"({before_fw['state']} [{before_fw['reason']}] -> "
            f"{after_fw['state']} [{after_fw['reason']}])"
        )

    cleaned = []
    for line in lines:
        scrubbed = scrubber.text(line)
        cleaned.append("".join(c if c.isprintable() else " " for c in scrubbed))
    return "\n".join(cleaned)


def main(argv=None):
    os.umask(0o077)
    scrubber = Scrubber([])

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            print(f"SYSTEM-CHECK-COMPARE: ERROR - {scrubber.text(message)}", file=sys.stderr)
            raise SystemExit(2)

    parser = Parser(
        description="Compare two saved WCOS System Check reports. Read-only.",
        allow_abbrev=False,
    )
    parser.add_argument("--before", required=True, help="Earlier saved report.json")
    parser.add_argument("--after", required=True, help="Later saved report.json")
    parser.add_argument("--format", choices=("json", "text"), default="json",
                        help="Output format (default: json)")
    args = parser.parse_args(argv)
    try:
        before = load_report(args.before, "before report")
        after = load_report(args.after, "after report")
        scrubber = Scrubber([before, after])
        result = compare(before, after)
        if args.format == "text":
            output = render_text(result, scrubber)
        else:
            output = json.dumps(result, indent=2, sort_keys=True, allow_nan=False)
    except OSError as exc:
        message = exc.strerror or "cannot read report"
        print(f"SYSTEM-CHECK-COMPARE: ERROR - {message}", file=sys.stderr)
        return 2
    except SC.SystemCheckError:
        print("SYSTEM-CHECK-COMPARE: ERROR - unsafe or unreadable report path", file=sys.stderr)
        return 2
    except (ValueError, RuntimeError, RecursionError) as exc:
        print(f"SYSTEM-CHECK-COMPARE: ERROR - {scrubber.text(str(exc))}", file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
