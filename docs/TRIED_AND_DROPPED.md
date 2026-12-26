# Tried and dropped
<!-- SPDX-License-Identifier: MPL-2.0 -->

A log of approaches the teams tried or proposed and then **dropped**, so nobody spends time
proposing them again without new evidence. Add an entry when an approach is rejected, abandoned
after trying, or replaced. Link the decision note in [decisions/](decisions/) when a ruling
dropped it.

## Format

Newest first. One row per approach:

| Date | Approach | Team | Why dropped | Evidence |
|---|---|---|---|---|
| YYYY-MM-DD | what was tried or proposed | Kernel, Compat, Security, Testing or Coordinator | the reason | commits, journal lines or docs |

If a dropped approach is later picked up again, do not delete its row: add "Revisited: YYYY-MM-DD"
and the outcome to the "Why dropped" cell.

## Log

| Date | Approach | Team | Why dropped | Evidence |
|---|---|---|---|---|
| 2026-12-15 | Vendoring serde, serde_json and base64 for the Rust verifier | Security | Replaced by the verifier's own strict JSON reader and canonical base64, so it accepts exactly what the Python verifier accepts | [LICENSE_ALLOWLIST.md](LICENSE_ALLOWLIST.md) section 2 notes; commit 8c37668 |
| 2026-12-14 | Moving A/B updates forward (M20 to M14) | Coordinator | Not approved by tjt5560: A/B updates stay on the current timeline and are revisited after the installer basics are solid | [NEXT_ACTIONS.md](NEXT_ACTIONS.md) wave order; [decisions/D-0010-ab-updates-timeline.md](decisions/D-0010-ab-updates-timeline.md) |
| 2026-12-14 | Full ClamAV integration as the scanning engine | Security | Deferred by tjt5560 and kept only as a future option; scanning uses YARA plus SHA-256 signatures | [decisions/D-0003-scanning-engine.md](decisions/D-0003-scanning-engine.md) |
