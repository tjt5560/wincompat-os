# Engine load time with a large rule set
<!-- SPDX-License-Identifier: MPL-2.0 -->

Measured 2026-12-22 with `security/scanner-proto/tests/measure_engine_load.py --runs 5`, with no other heavy job
running. **All rules and hashes are synthetic**: random data from a fixed seed (20261222) that describes no real malware.

## Results

Times are milliseconds, median of 5 starts, with the fastest and slowest in brackets. The first row is the baseline.

| YARA rules | SHA-256 hashes | Engine start | of which compile | of which hash list | Loading rules compiled earlier | Scan 1 MiB clean file | Peak memory (MB) |
|---|---|---|---|---|---|---|---|
| 2 | 1 | 68 (62-71) | 4 | 0 | 0 | 2.5 | 46 |
| 1,000 | 10,000 | 122 (119-126) | 42 | 16 | 2 | 6.6 | 51 |
| 5,000 | 50,000 | 531 (487-547) | 350 | 96 | 10 | 7.9 | 73 |
| 10,000 | 100,000 | 1,060 (1,038-1,131) | 799 | 198 | 26 | 9.1 | 103 |
| 20,000 | 180,000 | 2,936 (2,871-3,029) | 2,474 | 375 | 58 | 11.5 | 166 |
| 50,000 | 180,000 | 9,882 (9,416-10,234) | 9,270 | 421 | 156 | 16.4 | 246 |

- Compiling the YARA rules takes most of the start time, and it grows faster than the rule count: from 10,000 to
  50,000 rules (5 times as many) it takes about 12 times as long.
- Loading rules that were compiled earlier took 156 ms for 50,000 rules, against 9.3 s to compile them. The engine
  doesn't do this today. Saved rules would have to be trusted as much as the signed definitions they came from.
- The broker makes a scan wait up to 20 s (`ready_wait`) for a starting engine, and gives the engine 60 s to start
  (`startup_timeout`). Every size here fits on this machine. A slower machine or an emulated guest may not fit.
- **Limit found, then raised:** at the time of these runs the hash list file was capped at 16 MiB, which is why the last
  two rows both use 180,000 hashes. The cap is now 24 MiB (`MAX_HASH_LIST_BYTES`). 200,000 synthetic entries
  (16.02 MiB) and 299,000 (23.95 MiB) load; 300,000 (24.03 MiB) are refused outright, not cut short.

## Method

- Each start runs the real sandboxed worker the way the broker starts it: process start, compile, hash load, warm-up,
  sandbox and hello. The parts are measured in a separate process, so they don't add up exactly to the start time.
- Of every 10 rules, 4 match text, 3 match hex with a wildcard and a jump, 1 is wide and case-insensitive, 1 is a
  regular expression, and 1 needs text plus an `MZ` header.
- The last rule and the last hash must each detect their own marker file. A set that only partly loaded gives no number.
- The script stops if the machine is busy before any size, and marks a result if another job ran during it. An earlier
  attempt stopped that way; its four finished rows were close to these and are not used.
- Machine: x86_64, 8 CPUs, kernel 6.12.115+, Python 3.13.5, YARA 4.5.2, file caches warm.

## What this doesn't show

- It wasn't run in the WCOS guest, so it says nothing yet about boot time there.
- Real rules differ from synthetic ones. Heavy regular expressions or large conditions can compile more slowly.
- It says nothing about detection quality.

`tests/test_engine_load.py` checks the generator and the measurement on small sets. It sets no time limits, so a slow
machine can't fail it.
