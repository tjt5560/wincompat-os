<!-- SPDX-License-Identifier: MPL-2.0 -->
# Design notes

One-page design notes for changes that touch **more than one team's area**. Any such change needs a
design note and **one objection round** before code is written:

1. The proposing team writes the note from [TEMPLATE.md](TEMPLATE.md) as
   `docs/design-notes/DN-NNNN-short-slug.md` and posts it in the WCOS Build Room.
2. **One objection round:** every other affected team gets one chance to object in the room, with a
   reason. Silence counts as no objection. The proposing team answers objections in the note.
3. **The Coordinator rules** and records the outcome in the note (accepted, accepted with changes,
   or dropped). A ruling that sets a lasting rule also gets a note in
   [docs/decisions/](../decisions/).
4. Code starts only after the ruling. A dropped approach goes in
   [TRIED_AND_DROPPED.md](../TRIED_AND_DROPPED.md).

Changes inside one team's own area do not need a design note. Interfaces between teams are
recorded as contracts in [docs/contracts/](../contracts/).

Claim docs/design-notes/ in [WORKBOARD.md](../WORKBOARD.md) before adding a note, and commit with
the trailer "No-Test: docs only".

## Index

| Note | Title | Proposing team | Status |
|---|---|---|---|
| [DN-0001](DN-0001-desktop-security-status.md) | Security status for the desktop | Security | accepted |
| [DN-0002](DN-0002-desktop-image.md) | Image that boots to a desktop | Kernel | in objection round |
| [DN-0003](DN-0003-app-isolation.md) | Keeping Windows apps apart on the desktop | Kernel | accepted |
| [DN-0004](DN-0004-contents-not-inspected.md) | Saying when a file's contents weren't inspected | Security | accepted |
| [DN-0005](DN-0005-scan-on-open.md) | Scanning programs and DLLs as they are opened | Security | accepted 2026-12-22 |
| [DN-0006](DN-0006-app-data-partition.md) | A separate partition for folders apps can write to | Kernel | accepted 2026-12-22 |
