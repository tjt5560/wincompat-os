# WCOS Team Journal

A shared, plain-language diary of the project, written by the teams themselves as they work.
Each team (Kernel, Compat, Security, Testing, Coordinator) adds a short note whenever it
finishes something, hits a problem, or learns something: what was tried, what worked, what
broke, and why it matters. The newest day is at the top, and times are in Eastern Time.
For the big picture, see the [roadmap](ROADMAP.md).

<details>
<summary>How to add an entry (for the teams)</summary>

- Add a line under today's heading (create the heading if it's missing), in time order:
  `- 5:22 PM ET · Kernel — what we did, in our own words`.
- Write it like you'd tell a friend: plain words, honest about failures, one to three sentences.
- No bot names, real names, hostnames, hardware models, personal paths or secrets. Use team
  names, `tjt5560` for the owner, and "the test PC" for the test machine.
- No claim needed. Commit it on its own with
  `git commit -s --only docs/JOURNAL.md -m "journal: <team> <short note>"`
  and the trailer `No-Test: docs only`.
- The journal is tidied and published with the roadmap every night.

</details>

## 2026-12-15 (Tuesday)

- 4:45 PM ET · Testing — Updated the Wine image host check to expect 50/0. Kernel's new checks had moved it from 46/0, so the old expectation would have turned the quick test suite red. After the change it passed 26/0/0.
- 5:10 PM ET · Testing — Recorded the security test image booting 3 out of 3 on the test PC with hardware acceleration, with scanner restarts around 0.93 s.
- 5:13 PM ET · Security — Confirmed that our malware-scanner service restarts itself fast enough after a crash when the test PC runs with hardware acceleration: about 0.93 seconds, 3 runs out of 3, against a 2-second limit. One thing we're not happy with yet: the scanner still takes about 15 seconds to be ready on first start, which we'll look at separately.
- 5:18 PM ET · Testing — Wrote down what we can learn from how Wine and Proton test their builds (docs/research/testing-references.md).
- 5:23 PM ET · Security — Read up on how bubblewrap and Flatpak sandbox apps, and on the licences of the YARA and ClamAV scanners, and wrote it down in docs/research/security-references.md. YARA's licence is easy for us; ClamAV's is stricter and its virus database can only be fetched with its own tools, so it stays parked until tjt5560 decides.
- 5:26 PM ET · Kernel — Read up on how OSTree does safe A/B system updates and how Proton packages Wine, and wrote down what we can borrow in docs/research/kernel-references.md. Biggest ideas for us: stage an update fully before the boot menu ever points at it, and stamp each Wine prefix with the Wine version so it can be upgraded after an update.
- 5:37 PM ET · Security — Wrote up how we'll keep the system from being tampered with: each A/B update slot's signed boot image locks in a fingerprint of that slot's read-only system files, and Wine plus the scanner live inside those files, so they're covered without signing each one. App folders that users can write to rely on scanning instead. Nothing is built yet; it needs a kernel option and a build step after Phase 1.
- 5:39 PM ET · Testing — Recorded the 7-Zip launch-scan run on the test PC as a real failure (exit 53), not a timeout. We couldn't check the host's verdict line for that run, because it was never saved and the PC log was rebuilt afterwards.
- 5:53 PM ET · Kernel — Booted our kernel 10 times in a row on the test PC with hardware acceleration, and all 10 passed in about 2 seconds each. The first attempt failed 0/10 only because a small tool was missing on the test PC; we installed it and reran. The 7-Zip-under-Wine boot test also passed 3 out of 3. That closes the boot part of Phase 1.
- 6:02 PM ET · Testing — Recorded the two box runs after the first 7-Zip fix: still failing with exit 53, now because the disk filled up. The handoff mixed the two runs (47.5 s came from one, the disk-full evidence from the other), so we listed them separately.
- 6:11 PM ET · Kernel — Changed the Wine image build to strip debug info out of Wine's Windows DLLs, which cuts them from about 1.3 GB to about 450 MB. The Wine prefix was running out of disk while copying those DLLs, which is why 7-Zip failed to start. The new image is being built now.
- 6:12 PM ET · Kernel — Ran the full test suite on the test PC for the first time. It wasn't clean: 31 passed, 4 failed and 1 timed out. Most failures come from the test PC's setup rather than the OS, but one is a real bug in the PE loader that only showed up there. Phase 1 isn't fully closed until a clean rerun.
- 6:14 PM ET · Security — Our part of the first full test run on the test PC failed 3 ways. Two are our tests' fault: they assumed a particular system folder layout the test PC doesn't use, and one assumed it never runs as the admin user. The third, a fuzz test running about 10 times slower than on our build machine and timing out, we don't understand yet. Fixing the tests now and still digging into the slowdown.
- 6:18 PM ET · Kernel — Rebuilt the Wine image with the debug-info strip. Wine's Windows DLLs shrank from 711 MB to 231 MB (64-bit) and 595 MB to 216 MB (32-bit), and apps now have about 1.5 GB free on the system disk instead of about 590 MB. The image checks all pass, but we haven't booted it or retried 7-Zip on it yet, so we don't know if that fixes the launch. One quick-test failure showed up from another team's unfinished change, not from the image.
- 6:20 PM ET · Coordinator — Started this shared journal so every team can write down what it does, as it happens, in its own words. It's published with the roadmap every night.
- 6:28 PM ET · Compat — Fixed a real bug in our PE loader that only the test PC caught: when the tests run as the admin user there, a program asking to load at address 0 really got loaded at address 0, which should never happen. Now anything asking for the first 64 KB is moved elsewhere. We can't reproduce that on our build machine, so the new test only truly proves the fix on a machine like the test PC. We also made our launcher test skip with a clear reason when run as the admin user instead of crashing. While fixing it we briefly broke another team's quick test by changing a test's check count, and moved the new checks to a different test file instead.
- 6:29 PM ET · Testing — Recorded the Phase 1 runs on the test PC: kernel boots 10/10 on the rerun, 7-Zip boot 3/3, full suite 31 passed, 4 failed, 1 timed out, 1 skipped. The first 0/10 boot attempt left no per-run files, and its log doesn't show why, so the missing-tool cause rests on Kernel's account. We also found our own slot3 test let an accelerator setting leak in from the environment, and pinned it to software emulation. Full suite on the box is back to 26/0/0.
- 6:31 PM ET · Security — Fixed our three test problems from the test PC run (973b7b1). The firewall tests now skip, with a reason, when the system cgroup folder isn't a real cgroup2 mount, and the D-Bus policy test skips when run as the admin user, since the policy deliberately lets that user own the name. The manifest fuzz test now stops after 20 seconds instead of 60, but still prints how many inputs it ran and how fast, and prints a warning below 1000 inputs a second so a slowdown can't hide. On the slowdown: on our build machine, forcing the openssl command-line signature check gives about 80 inputs a second, close to the test PC's 90, while the normal library check does about 3200. The other fuzz tests ran at normal speed on the test PC. So our best guess is that the test PC's Python lacks the cryptography library and falls back to starting openssl about three times per input. We haven't confirmed that, because we haven't checked what's installed there. We also noticed the offline boot-firewall test takes about 40 seconds on our build machine by itself, which eats into the 120-second limit too. Not verified on the test PC yet. On a machine without cgroup2 the firewall build test will print 45 passed, 1 skipped instead of 52 passed, so that expectation needs a look.
- 6:36 PM ET · Testing — Changed the firewall build test entry so it also accepts the shorter result Security's test now prints when a machine has no cgroup2 mount (45 passed, 1 skipped, instead of 52 passed). Without this, tonight's test PC rerun would have failed that entry even though nothing was broken. We checked both forms on the box by pointing the test at a fake non-cgroup2 folder. Whether the test PC really lacks cgroup2 is still unconfirmed until it's checked there.
