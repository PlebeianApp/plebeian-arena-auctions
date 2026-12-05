# Release v0.6.2: settlement follow-ups

See [ADR 0013](adr/0013-validators-execute-record-free.md), "Follow-ups in v0.6.2".
From review of v0.6.1 on PR #2.

## What changed

- **Failover offset 8 s, derived from the mint timeout.** One mint call (5 s) plus one
  signing round (3 s). A backup no longer starts while the rank above it is still
  waiting on a slow mint. Before, it was 5 s against a 10 s mint timeout.
- **A PENDING escrow is waited on,** not signed over and not counted as a failure.
- **The locktime guard uses the most pessimistic clock:** the latest of the host clock,
  the block time and the mint's clock from its `Date` header.
- **The journal is `fsync`ed.** The SPENT-then-restore fallback stays the real safety
  net.
- **A restart costs one mint check per due move, not a FROST round each:** rank 0
  checks the mint first for moves it inherited at start-up.
- **The journal is compacted on start,** atomically, to the 7-day window.
- **`/status` adds** `rank`, `oldestDueAgeSec`, `lastError`, `lastErrorAt` and
  `lastExecutedAt` to the `settlement` section.

## What an operator must do

- Rebuild from this `main` and restart the node unit. **No wipe**: chain format stays
  `7`, and no kinds or wire formats change.
- Optional: set `HTTPS_PROXY` for the node unit to keep the validator's IP from the
  mint.

## Still to test live

- Two validators: stop rank 0 mid-round and confirm rank 1 signs and carries out the
  move within 20 s.
