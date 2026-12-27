#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for .github/workflows/ci.yml,
.github/pull_request_template.md, testing/ci/container/run-job.sh,
CONTRIBUTING.md, and root Makefile target parity.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import json
import re
import unittest
from pathlib import Path

try:
    import yaml
except ModuleNotFoundError as exc:
    if exc.name != "yaml":
        raise
    yaml = None

REPO_ROOT = Path(__file__).resolve().parents[3]
CI_YML = REPO_ROOT / ".github/workflows/ci.yml"
PR_TEMPLATE = REPO_ROOT / ".github/pull_request_template.md"
MAKEFILE = REPO_ROOT / "Makefile"
CONTRIBUTING = REPO_ROOT / "CONTRIBUTING.md"
RUN_JOB = REPO_ROOT / "testing/ci/container/run-job.sh"

EXPECTED_CI_JOBS = {"build-test", "boot", "change-gate", "fuzz", "tsan", "rust"}
FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}


def _strip_comment(line: str) -> str:
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2
                continue
            if c == quote:
                if quote == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif c in "'\"" and (i == 0 or line[i - 1] in " \t[{,:-"):
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = None
    start = 0
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2
                continue
            if c == quote:
                if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif c in "'\"" and (i == 0 or text[i - 1] in " \t[{,:"):
            quote = c
        elif text.startswith("${{", i):
            end = text.find("}}", i + 3)
            if end < 0:
                raise ValueError(f"unterminated expression: {text}")
            i = end + 2
            continue
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError(f"unbalanced flow collection: {text}")
        elif c == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    if quote or depth:
        raise ValueError(f"unterminated flow collection: {text}")
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    elif parts:
        raise ValueError(f"empty flow collection entry: {text}")
    return parts


_KEY = re.compile(r"""^([A-Za-z0-9_.-]+|"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')\s*:(?:\s+(.*)|$)""")


def _mapping_entry(text: str) -> tuple[str, str] | None:
    m = _KEY.match(text)
    if not m:
        return None
    key = m.group(1)
    if key.startswith('"'):
        key = json.loads(key)
    elif key.startswith("'"):
        key = key[1:-1].replace("''", "'")
    return key, (m.group(2) or "").strip()


def _put(mapping: dict, key: str, value) -> None:
    if key in mapping:
        raise ValueError(f"duplicate YAML key: {key}")
    mapping[key] = value


def _scalar(text: str):
    text = text.strip()
    if not text or text in {"null", "Null", "NULL", "~"}:
        return None
    if text.startswith('"'):
        value = json.loads(text)
        if not isinstance(value, str):
            raise ValueError(f"invalid quoted scalar: {text}")
        return value
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ValueError(f"unterminated quoted scalar: {text}")
        inner = text[1:-1]
        if "'" in inner.replace("''", ""):
            raise ValueError(f"invalid quoted scalar: {text}")
        return inner.replace("''", "'")
    if text.startswith("{"):
        if not text.endswith("}"):
            raise ValueError(f"unterminated flow mapping: {text}")
        result: dict = {}
        for part in _split_flow(text[1:-1]):
            entry = _mapping_entry(part)
            if entry is None:
                raise ValueError(f"invalid flow mapping entry: {part}")
            _put(result, entry[0], _scalar(entry[1]))
        return result
    if text.startswith("["):
        if not text.endswith("]"):
            raise ValueError(f"unterminated flow sequence: {text}")
        return [_scalar(part) for part in _split_flow(text[1:-1])]
    if text[0] in "&*!|>%@`}]":
        raise ValueError(f"unsupported YAML syntax: {text}")
    if text in {"true", "True", "TRUE"}:
        return True
    if text in {"false", "False", "FALSE"}:
        return False
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", text):
        return int(text)
    return text


def _parse_workflow_stdlib(text: str):
    """Parse the block/flow YAML subset used by the CI workflow; reject anything else."""
    lines: list[list] = []
    blocks: dict[str, str] = {}
    raw_lines = text.splitlines()
    index = 0
    while index < len(raw_lines):
        raw = raw_lines[index]
        number = index + 1
        index += 1
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line[indent:]
        if content.startswith("\t") or content in {"---", "..."}:
            raise ValueError(f"unsupported YAML syntax on line {number}")
        item = content
        item_indent = indent
        if item.startswith("- "):
            item = item[1:].lstrip(" ")
            item_indent = len(content) - len(item)
        entry = _mapping_entry(item)
        if entry is not None and entry[1] in {"|", "|-", "|+", ">", ">-", ">+"}:
            style = entry[1]
            body: list[str] = []
            while index < len(raw_lines):
                following = raw_lines[index]
                following_indent = len(following) - len(following.lstrip(" "))
                if following.strip() and following_indent <= item_indent:
                    break
                body.append(following)
                index += 1
            nonempty = [b for b in body if b.strip()]
            if nonempty:
                block_indent = len(nonempty[0]) - len(nonempty[0].lstrip(" "))
            else:
                block_indent = item_indent + 1
            decoded: list[str] = []
            for b in body:
                if not b.strip():
                    decoded.append("")
                elif len(b) - len(b.lstrip(" ")) < block_indent:
                    raise ValueError(f"invalid block scalar indentation after line {number}")
                else:
                    decoded.append(b[block_indent:])
            trailing = 0
            while decoded and decoded[-1] == "":
                decoded.pop()
                trailing += 1
            if style[0] == "|":
                value = "\n".join(decoded)
            else:
                value = ""
                for i, b in enumerate(decoded):
                    if i:
                        if b == "":
                            value += "\n"
                        elif decoded[i - 1] == "":
                            pass
                        elif b.startswith(" ") or decoded[i - 1].startswith(" "):
                            value += "\n"
                        else:
                            value += " "
                    value += b
            if decoded and not style.endswith("-"):
                value += "\n"
            if style.endswith("+"):
                value += "\n" * trailing
            marker = f"__wcos_block_scalar_{len(blocks)}__"
            blocks[marker] = value
            prefix = content[: len(content) - len(item)]
            # Preserve the original key spelling and replace only the block indicator.
            content = prefix + item[: len(item) - len(style)] + marker
        lines.append([indent, content])

    pos = 0

    def is_item(content: str) -> bool:
        return content == "-" or content.startswith("- ")

    def parse_node(indent: int):
        nonlocal pos
        if pos >= len(lines):
            return None
        if is_item(lines[pos][1]):
            result = []
            while pos < len(lines) and lines[pos][0] == indent and is_item(lines[pos][1]):
                content = lines[pos][1]
                rest = content[1:].lstrip(" ")
                if not rest:
                    pos += 1
                    if pos < len(lines) and lines[pos][0] > indent:
                        result.append(parse_node(lines[pos][0]))
                    else:
                        result.append(None)
                elif _mapping_entry(rest) is not None:
                    lines[pos] = [indent + len(content) - len(rest), rest]
                    result.append(parse_node(lines[pos][0]))
                else:
                    pos += 1
                    result.append(_scalar(rest))
            return result

        mapping: dict = {}
        while pos < len(lines) and lines[pos][0] == indent and not is_item(lines[pos][1]):
            content = lines[pos][1]
            entry = _mapping_entry(content)
            if entry is None:
                raise ValueError(f"unsupported or invalid YAML line: {content}")
            key, rest = entry
            pos += 1
            if rest in blocks:
                value = blocks[rest]
            elif rest:
                value = _scalar(rest)
            elif pos < len(lines) and (
                lines[pos][0] > indent
                or (lines[pos][0] == indent and is_item(lines[pos][1]))
            ):
                value = parse_node(lines[pos][0])
            else:
                value = None
            _put(mapping, key, value)
        return mapping

    if not lines:
        return None
    data = parse_node(lines[0][0])
    if pos != len(lines):
        raise ValueError(f"unexpected YAML indentation or content: {lines[pos][1]}")
    return data


def _parse_makefile() -> tuple[set[str], set[str]]:
    text = MAKEFILE.read_text(encoding="utf-8")
    targets = set(re.findall(r"^([a-z][a-z0-9_-]*):(?!=)", text, re.M))
    phony_match = re.search(r"^\.PHONY:\s*(.+)$", text, re.M)
    assert phony_match is not None, "Makefile missing .PHONY line"
    phony = set(phony_match.group(1).split())
    return targets, phony


class TestCiWorkflowPrTemplateAndMakefileParity(unittest.TestCase):
    def test_ci_workflow_pinned_hygiene_and_run_job_parity(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        data = _parse_workflow_stdlib(text)
        if yaml is not None:
            expected = yaml.safe_load(text)
            self.assertEqual(data["jobs"], expected["jobs"])
            self.assertEqual(data["name"], expected["name"])
        self.assertEqual(data["name"], "ci")
        jobs = data["jobs"]
        self.assertEqual(set(jobs.keys()), EXPECTED_CI_JOBS)
        self.assertEqual(jobs["boot"]["needs"], "build-test")
        self.assertEqual(jobs["build-test"]["env"]["WCOS_REQUIRE_DBUS"], "1")

        run_job_text = RUN_JOB.read_text(encoding="utf-8")
        for job_name, job in jobs.items():
            self.assertEqual(job["runs-on"], "ubuntu-24.04", f"{job_name} must pin ubuntu-24.04")
            steps = job["steps"]
            found_run_job = False
            for step in steps:
                uses = step.get("uses")
                if uses:
                    self.assertIn("@", uses, f"{job_name} unpinned action {uses}")
                    ref = uses.rsplit("@", 1)[1]
                    self.assertNotIn(ref, {"main", "master", "latest", "HEAD"}, f"{job_name} floating ref {uses}")
                    if uses.startswith("docker/build-push-action@"):
                        w = step.get("with", {})
                        self.assertEqual(w.get("file"), "testing/ci/container/Dockerfile")
                        self.assertTrue(w.get("load"))
                        self.assertNotEqual(w.get("push"), True)
                run_cmd = step.get("run", "")
                if f"testing/ci/container/run-job.sh {job_name}" in run_cmd:
                    found_run_job = True
            self.assertTrue(found_run_job, f"{job_name} missing run-job.sh {job_name} invocation")
            self.assertIn(f"  {job_name})", run_job_text, f"run-job.sh missing case branch for {job_name}")

    def test_run_job_make_targets_exist_in_makefile(self) -> None:
        targets, phony = _parse_makefile()
        self.assertEqual(targets, phony, f"Makefile recipe/PHONY mismatch: diff={targets ^ phony}")

        run_job_text = RUN_JOB.read_text(encoding="utf-8")
        ci_make_targets = set(re.findall(r"\bmake\s+([a-z][a-z0-9_-]*)\b", run_job_text))
        self.assertGreaterEqual(len(ci_make_targets), 8)
        for t in sorted(ci_make_targets):
            self.assertIn(t, targets, f"run-job.sh calls 'make {t}' which is missing from Makefile")

    def test_contributing_and_pr_template_make_commands_and_scripts_exist(self) -> None:
        targets, _ = _parse_makefile()
        for doc in (CONTRIBUTING, PR_TEMPLATE):
            text = doc.read_text(encoding="utf-8")
            for m in re.finditer(r"`make\s+([^`]+)`", text):
                toks = m.group(1).split()
                if toks[0] == "-C":
                    continue
                for tok in toks:
                    self.assertIn(tok, targets, f"{doc.name} references unknown make target '{tok}'")

        mk_text = MAKEFILE.read_text(encoding="utf-8")
        for script in re.findall(r"\b((?:testing|kernel|shell|tools)/[A-Za-z0-9_./-]+\.(?:py|sh))\b", mk_text):
            self.assertTrue((REPO_ROOT / script).is_file(), f"Makefile references missing script {script}")

    def test_pr_template_required_sections_and_certifications(self) -> None:
        text = PR_TEMPLATE.read_text(encoding="utf-8")
        for required in (
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
            "## What and why",
            "## Areas touched",
            "## Test evidence",
            "## Provenance",
            "**Sources used**",
            "**Third-party code or assets included**",
            "**AI assistance**",
            "## Certifications",
            "Signed-off-by:",
            "Developer Certificate of Origin 1.1",
            "**Originality:**",
            "**Taint:**",
            "No Microsoft assets",
            "## Reviewer checks (maintainers)",
        ):
            self.assertIn(required, text, f"PR template missing required text: {required}")

    def test_zero_network_ast_and_spdx(self) -> None:
        me = Path(__file__)
        text = me.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
        tree = ast.parse(text, filename=str(me))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_MODULES)

    def test_stdlib_workflow_parser_reads_structure(self) -> None:
        sample = """
name: ci # comment
jobs:
  build:
    env:
      FLAG: "1"
    steps:
      - uses: actions/checkout@v7
      - name: example
        with: { fetch-depth: 0, load: true, key: "${{ github.sha }}", items: [a, b] }
        run: echo 'hello'
"""
        data = _parse_workflow_stdlib(sample)
        self.assertEqual(data["name"], "ci")
        steps = data["jobs"]["build"]["steps"]
        self.assertEqual(steps[0], {"uses": "actions/checkout@v7"})
        self.assertEqual(
            steps[1]["with"],
            {"fetch-depth": 0, "load": True, "key": "${{ github.sha }}", "items": ["a", "b"]},
        )
        self.assertEqual(steps[1]["run"], "echo 'hello'")
        self.assertEqual(data["jobs"]["build"]["env"]["FLAG"], "1")

    def test_stdlib_workflow_parser_rejects_invalid_or_unsupported_yaml(self) -> None:
        for sample in (
            "name: ci\nname: other\n",
            "jobs:\n  build: [\n",
            "jobs:\n  build:\n    run: |2\n      echo hi\n",
            "jobs: &shared\n",
            "name: ci\n  unexpected: value\n",
        ):
            with self.subTest(sample=sample):
                with self.assertRaises(ValueError):
                    _parse_workflow_stdlib(sample)

    def test_workflow_check_runs_without_pyyaml(self) -> None:
        from unittest import mock

        with mock.patch.dict(globals(), {"yaml": None}):
            self.test_ci_workflow_pinned_hygiene_and_run_job_parity()
            # A floating action must still fail when the standard-library parser is used.
            broken = CI_YML.read_text(encoding="utf-8").replace(
                "actions/checkout@v7", "actions/checkout@main", 1
            )
            original = Path.read_text

            def read_text(path, *args, **kwargs):
                if path == CI_YML:
                    return broken
                return original(path, *args, **kwargs)

            with mock.patch.object(Path, "read_text", read_text):
                with self.assertRaises(AssertionError):
                    self.test_ci_workflow_pinned_hygiene_and_run_job_parity()


if __name__ == "__main__":
    unittest.main()
