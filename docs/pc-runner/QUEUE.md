# Test PC job queue
<!-- SPDX-License-Identifier: MPL-2.0 -->

The test PC is the project's heavy build and test runner. Box jobs may run in parallel with it.

## Rules

1. **One heavy job on the test PC at a time.** Box jobs may run in parallel.
2. **Claim a slot** by adding a line to the queue table below (team, job, estimated minutes, start time). Remove your line when the job is done.
3. **Code stays in the box repo.** Make a `git bundle` snapshot of the commit you want to build, send it to the stage folder, then build and test in WSL from that bundle in `$HOME/wcos-jobs/<team>-<shorthash>` (for the non-root `wcos` user that is `/home/wcos/wcos-jobs/<team>-<shorthash>`; `ci_local.sh pc-job` uses `${WCOS_JOBS_DIR:-$HOME/wcos-jobs}`). Keep recent job folders for reruns; prune job folders older than 7 days.
4. **Copy results back to the box** and record the commit hash with the results.
5. **Empty the stage folder after each job.**

## Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
