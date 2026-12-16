# Test PC job queue

The test PC is the project's heavy build and test runner. Box jobs may run in parallel with it.

## Rules

1. **One heavy job on the test PC at a time.** Box jobs may run in parallel.
2. **Claim a slot** by adding a line to the queue table below (team, job, estimated minutes, start time). Remove your line when the job is done.
3. **Code stays in the box repo.** Make a `git bundle` snapshot of the commit you want to build, send it to the stage folder, then build and test in WSL from that bundle in `/root/wcos-jobs/<team>-<shorthash>`. Keep recent job folders for reruns; prune job folders older than 7 days.
4. **Copy results back to the box** and record the commit hash with the results.
5. **Empty the stage folder after each job.**
6. **No job starts after 21:15 ET.**

## Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
