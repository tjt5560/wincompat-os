#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""App corpus sign-off: boot the systemd Wine image and run every app in compat/apps/corpus.toml inside it.

  corpus_signoff.py                      boot kernel/systemd-image/work/wcos-systemd-wine.img (needs the QEMU slot)
  corpus_signoff.py --image IMG          boot another image
  corpus_signoff.py --image-sha256 HEX   also fail unless the image has this hash
  corpus_signoff.py --verdict-only LOG   judge an existing serial log, no boot
  corpus_signoff.py --criterion2 DIR DIR DIR   judge 3 or more finished runs from one machine, no boot: did every app in
                                         corpus/criterion2.txt pass in each, in a row, on one image?

PASS needs every app and bundle in the corpus to be present with its pinned hash, every check the corpus names for it
to have run and passed, no failed or skipped check at all, a healthy image boot, and an unchanged image file.
A corpus app that is missing is a FAIL, never a skip. Exit codes: 0 PASS, 1 FAIL, 2 bad usage, 77 SKIP (no image,
QEMU, firmware or test root disk).

The image has no X server or openssl command, so the guest borrows them from kernel/boot/work/rootfs-wine.ext4 (attached read-only).
Environment: QEMU_ACCEL (tcg or kvm), WCOS_CORPUS_IMAGE, WCOS_CORPUS_IMAGE_SHA256, WCOS_CORPUS_TIMEOUT (default 5400 s).
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent / "corpus"
IMAGE = ROOT / "kernel/systemd-image/work/wcos-systemd-wine.img"
DONOR = ROOT / "kernel/boot/work/rootfs-wine.ext4"
APPS = ROOT / "kernel/boot/work/apps"
APPDIRS = ROOT / "kernel/boot/work/app-cache/appdirs"
UEFI = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
GUEST_TESTS = ROOT / "kernel/boot/guest/wcos-wine-tests.sh"
CHECK = re.compile(r"WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)\b")
MARKERS = (
    ("the image booted through systemd-boot", r"WCOS-SELFTEST: loader=systemd-boot "),
    ("the boot check passed", r"WCOS-BOOTCHECK: OK"),
    ("the image self-test passed", r"(^|: )WCOS-SYSTEMD-OK$"),
    ("the guest powered off cleanly", r"reboot: Power down"),
    ("the checks ran without root", r"PHASE1-NONROOT: uid [1-9]\d* PASS"),
    ("the image's own 7zr.exe matches the corpus", r"CORPUS-GUEST: 7zr\.exe in the image matches the corpus: yes"),
    ("the Wine checks finished", r"CORPUS-GUEST: DONE rc=0"),
)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def entries(corpus):
    return corpus.get("app", []) + corpus.get("bundle", [])


def missing_files(corpus, apps, appdirs):
    """Corpus apps whose file is absent or does not match its pin."""
    out = []
    for a in entries(corpus):
        if "install_dir" in a:
            path, pin = appdirs / a["install_dir"] / a["exe"], a.get("exe_sha256")
        else:
            path, pin = apps / a["file"], a.get("member_sha256") or a.get("sha256")
        if not path.is_file():
            out.append(f"{a['id']}: file missing")
        elif sha256(path) != pin:
            out.append(f"{a['id']}: file does not match its pinned hash")
    return out


def judge(corpus, log):
    """(problems, per-app rows) for a serial log."""
    log = log.replace("\r", "")
    seen = {}
    for name, result in CHECK.findall(log):
        seen.setdefault(name, set()).add(result)
    problems, rows = [], []
    apps = entries(corpus)
    if not apps:
        problems.append("the corpus lists no apps")
    for a in apps:
        checks = a.get("checks") or []
        bad = [f"{c} {'/'.join(sorted(seen.get(c, {'did not run'})))}" for c in checks if seen.get(c) != {"PASS"}]
        if not checks:
            bad = ["the corpus names no check for it"]
        rows.append((a["id"], not bad, ", ".join(bad or checks)))
        if bad:
            problems.append(f"{a['id']}: {', '.join(bad)}")
    named = {c for a in apps for c in a.get("checks") or []}
    for name, results in sorted(seen.items()):
        if name not in named and results != {"PASS"}:
            problems.append(f"{name}: {'/'.join(sorted(results))}")
    for what, pattern in MARKERS:
        if not re.search(pattern, log, re.M):
            problems.append(f"not confirmed: {what}")
    if re.search(r"WCOS-BOOTCHECK: FAIL|WCOS-SYSTEMD-FAIL", log):
        problems.append("the image reported a failed boot check")
    return problems, rows


def report(problems, rows):
    for name, ok, detail in rows:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}: {detail}")
    for p in problems:
        print(f"  problem: {p}")
    print(f"CORPUS-SIGNOFF: {sum(ok for _, ok, _ in rows)} of {len(rows)} corpus apps passed")
    print(f"CORPUS-SIGNOFF: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def criterion2(corpus, wanted, dirs):
    """Problems that stop these run folders from being 3 runs in a row with every wanted app passing."""
    dirs = sorted({pathlib.Path(d).resolve() for d in dirs}, key=lambda d: d.name)
    problems, images, modes = [], set(), set()
    known = {a["id"] for a in entries(corpus)}
    problems += [f"{w}: not in the corpus" for w in wanted if w not in known]
    if not 5 <= len(set(wanted)) <= 10:
        problems.append(f"the list has {len(set(wanted))} apps, the criterion asks for 5 to 10")
    if len(dirs) < 3:
        problems.append(f"{len(dirs)} different runs given, 3 needed")
    if len({d.parent for d in dirs}) > 1:
        problems.append("the runs are in different folders, so a run left out would not be noticed")
    elif dirs:  # every run leaves a folder, so a failed or killed run in between cannot be passed over
        between = [d for d in dirs[0].parent.iterdir() if d.is_dir() and dirs[0].name < d.name < dirs[-1].name]
        problems += [f"{d.name}: ran in between but was left out" for d in sorted(between) if d not in dirs]
    for d in dirs:
        try:
            info = json.loads((d / "run.json").read_text())
            found, rows = judge(corpus, (d / "serial.log").read_text(errors="replace"))
        except (OSError, ValueError) as e:
            problems.append(f"{d.name}: unreadable ({type(e).__name__})")
            continue
        images.add(info.get("image_sha256"))
        modes.add(info.get("accel"))
        if info.get("image_unchanged") is not True:
            problems.append(f"{d.name}: did not finish, or the image file changed")
        others = {i for i, ok, _ in rows if not ok and i not in wanted}
        problems += [f"{d.name}: {p}" for p in found if p.split(": ")[0] not in others]
        print(f"  {d.name}: {sum(ok for i, ok, _ in rows if i in wanted)} of {len(set(wanted))} listed apps, "
              f"{sum(ok for _, ok, _ in rows)} of {len(rows)} in the whole corpus"
              + (f"; failed outside the list: {', '.join(sorted(others))}" if others else ""))
    if len(images) > 1:
        problems.append("the runs used different images")
    if len(modes) > 1:
        problems.append("the runs mix KVM and emulation")
    return problems


def wanted_apps(path=HERE / "criterion2.txt"):
    return [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#")]


def skip(why):
    print(f"CORPUS-SIGNOFF: SKIP {why}")
    return 77


def boot(image, corpus, out):
    """Boot the image with the payload attached. Returns the serial log text."""
    with tempfile.TemporaryDirectory(prefix="wcos-corpus-", dir=out) as tmp:
        tmp = pathlib.Path(tmp)
        opt = tmp / "payload/opt"
        (opt / "appdirs").mkdir(parents=True)
        shutil.copytree(APPS, opt / "apps")
        for b in corpus.get("bundle", []):
            shutil.copytree(APPDIRS / b["install_dir"], opt / "appdirs" / b["install_dir"], symlinks=True)
        shutil.copy(GUEST_TESTS, opt / "wcos-wine-tests.sh")
        # The guest account is not the owner here, and some apps write next to their own exe (same as install-guest.sh).
        subprocess.run(["chmod", "-R", "a+rwX", str(opt)], check=True)
        size = sum(f.stat().st_size for f in opt.rglob("*") if f.is_file()) // 2**20 + 256
        disk = tmp / "payload.ext4"
        with open(disk, "wb") as f:
            f.truncate(size * 2**20)
        mkfs = shutil.which("mkfs.ext4", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
        subprocess.run([mkfs, "-q", "-F", "-d", str(tmp / "payload"), str(disk)], check=True)
        units = tmp / "units"
        for src, dst in ((HERE / "guest_corpus.py", "usr/local/sbin/wcos-corpus"),
                         (HERE / "wcos-corpus.service", "etc/systemd/system/wcos-corpus.service")):
            (units / dst).parent.mkdir(parents=True)
            shutil.copy(src, units / dst)
        serial, limit = out / "serial.log", os.environ.get("WCOS_CORPUS_TIMEOUT", "5400")
        extra = []
        for path, name, opts in ((disk, "wcoscorpus", "snapshot=on"), (DONOR, "wcosdonor", "readonly=on")):
            extra += ["-drive", f"file={path},if=none,id={name},format=raw,{opts}",
                      "-device", f"virtio-blk-pci,drive={name},serial={name}"]
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=limit,
                   QEMU_EXTRA=" ".join([os.environ.get("QEMU_EXTRA", ""), *extra]).strip())
        with open(out / "qemu.out", "w") as f:
            rc = subprocess.run([str(UEFI), "--extra-units", str(units), str(image)], env=env, stdout=f,
                                stderr=subprocess.STDOUT).returncode
        print(f"CORPUS-SIGNOFF: QEMU exit {rc}")
        return serial.read_text(errors="replace") if serial.exists() else ""


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the full app corpus inside the systemd Wine image.")
    ap.add_argument("--image", type=pathlib.Path, default=pathlib.Path(os.environ.get("WCOS_CORPUS_IMAGE") or IMAGE))
    ap.add_argument("--image-sha256", default=os.environ.get("WCOS_CORPUS_IMAGE_SHA256"))
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="LOG")
    ap.add_argument("--criterion2", nargs="+", metavar="DIR")
    args = ap.parse_args(argv)
    corpus = tomllib.loads((ROOT / "compat/apps/corpus.toml").read_text())
    if args.verdict_only:
        return report(*judge(corpus, args.verdict_only.read_text(errors="replace")))
    if args.criterion2:
        problems = criterion2(corpus, wanted_apps(), args.criterion2)
        for p in problems:
            print(f"  problem: {p}")
        print(f"CORPUS-CRITERION2: {'FAIL' if problems else 'PASS'}")
        return 1 if problems else 0
    for path in (args.image, DONOR, pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd")):
        if not path.is_file():
            return skip(f"{path.name} not found")
    if not shutil.which("qemu-system-x86_64"):
        return skip("qemu-system-x86_64 not found")
    absent = missing_files(corpus, APPS, APPDIRS)
    if absent:
        for a in absent:
            print(f"  problem: {a} (run compat/apps/fetch-apps.sh)")
        print("CORPUS-SIGNOFF: FAIL")
        return 1
    before = sha256(args.image)
    print(f"CORPUS-SIGNOFF: image {args.image.name} sha256 {before}", flush=True)
    if args.image_sha256 and args.image_sha256.lower() != before:
        print(f"  problem: expected image sha256 {args.image_sha256}\nCORPUS-SIGNOFF: FAIL")
        return 1
    out = ROOT / "testing/results/corpus-signoff" / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{os.getpid()}"
    out.mkdir(parents=True)
    git = subprocess.run(["git", "describe", "--always", "--dirty", "--abbrev=12"], cwd=ROOT, capture_output=True, text=True)
    info = {"image_sha256": before, "accel": os.environ.get("QEMU_ACCEL", "tcg"),
            "qemu_extra": os.environ.get("QEMU_EXTRA", ""), "commit": git.stdout.strip(),
            "started": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "image_unchanged": None}
    (out / "run.json").write_text(json.dumps(info, indent=1) + "\n")
    log = boot(args.image.resolve(), corpus, out)
    problems, rows = judge(corpus, log)
    info["image_unchanged"] = sha256(args.image) == before
    (out / "run.json").write_text(json.dumps(info, indent=1) + "\n")
    if not info["image_unchanged"]:
        problems.append("the image file changed during the run")
    print(f"CORPUS-SIGNOFF: logs in {out.relative_to(ROOT)}")
    return report(problems, rows)


if __name__ == "__main__":
    sys.exit(main())
