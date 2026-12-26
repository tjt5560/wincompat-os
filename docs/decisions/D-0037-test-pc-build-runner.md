# D-0037: The test PC is the heavy build and test runner
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0037
- date: 2026-12-15
- owner: tjt5560
- status: accepted

## Decision
The **test PC becomes the heavy build and test runner**, with a job queue, and code stays in the main repo. **One heavy job runs on the test PC at a time**; jobs on the shared build machine can run in parallel. The teams may use as much of the test PC as they need.

## Why
The test PC has hardware virtualization and is faster for heavy builds and VM tests.

## Links
- [ROADMAP.md](../ROADMAP.md), section "Next": test PC as the main build-and-test machine
