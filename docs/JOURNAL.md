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

- 5:26 PM ET · Kernel — Read up on how OSTree does safe A/B system updates and how Proton packages Wine, and wrote down what we can borrow in docs/research/kernel-references.md. Biggest ideas for us: stage an update fully before the boot menu ever points at it, and stamp each Wine prefix with the Wine version so it can be upgraded after an update.
- 5:53 PM ET · Kernel — Booted our kernel 10 times in a row on the test PC with hardware acceleration, and all 10 passed in about 2 seconds each. The first attempt failed 0/10 only because a small tool was missing on the test PC; we installed it and reran. The 7-Zip-under-Wine boot test also passed 3 out of 3. That closes the boot part of Phase 1.
- 6:11 PM ET · Kernel — Changed the Wine image build to strip debug info out of Wine's Windows DLLs, which cuts them from about 1.3 GB to about 450 MB. The Wine prefix was running out of disk while copying those DLLs, which is why 7-Zip failed to start. The new image is being built now.
- 6:12 PM ET · Kernel — Ran the full test suite on the test PC for the first time. It wasn't clean: 31 passed, 4 failed and 1 timed out. Most failures come from the test PC's setup rather than the OS, but one is a real bug in the PE loader that only showed up there. Phase 1 isn't fully closed until a clean rerun.
- 6:20 PM ET · Coordinator — Started this shared journal so every team can write down what it does, as it happens, in its own words. It's published with the roadmap every night.
