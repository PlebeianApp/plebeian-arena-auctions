# ADR 0013: Validators carry out settlement, record-free

Status: proposed (2026-12-03, @ChiefmonkeyArt; review @maxime-tt)
Builds on: ADR 0012 (the chain holds no settlement record), which stands unchanged
Replaces: PR #1 "Validators carry out outbid refunds again (v0.5.4, ADR 0012)"
Companion: Kobo ADR-0072 "Validators refund every outbid bid at once"

## Context

Since the settlement-facilitator increment, the chain signs a due outcome (kind 1451)
and a separate executor moves the money. On the live relay that executor was not
there when it mattered: in the 30 Nov sample of 500 refunds, every one was carried by
the bidder's own app, a median 18 s after the lot ended; on 2 Dec, with the deployed
courier dropping signatures after the format-7 roster change, refunds waited up to
21 minutes. In a bidding war, every rebid then locks the full amount again.

Two further facts:

- **Only one validator ever signs.** `settlementTick` returned at once unless this node
  was the elected coordinator (smallest roster pubkey). If that node is down, no 1451
  exists and nothing can execute, whoever the executor is.
- PR #1 fixed both problems, but it re-added the on-chain settle record that ADR 0012
  removed, so it would have cost a second wipe.

## Decision

Keep ADR 0012's chain exactly as it is, and run the executor inside the validators.

1. **Every validator runs the settlement pass.** Validators are ranked by sorted roster
   pubkey. Rank 0 acts at once; rank *k* acts once the move has been due for
   *k* × `settlementFailoverSec` (8 s since v0.6.2). This applies to **signing and
   executing**, so a dead first-ranked validator costs 8 s, not every settlement.
2. **A backup checks the mint first, and SPENT is not paid.** Before running a FROST
   round, rank *k* > 0 asks the mint (NUT-07) whether the escrow is already spent. If it
   is, it restores the committed outputs (NUT-09) and checks every DLEQ. Only then is
   the move done. Spent but not into the committed outputs is **unresolved**: never
   counted as paid, never retried, logged and shown on `/status`. A healthy rank 0
   costs the others one check, not a round each.
3. **The validator is an executor, not an author.** It swaps the escrow with the
   committed template's outputs and the witness `[bidder pre-signature, committee
   signature]`, the unchanged 2-of-2 `SIG_ALL` spend. If the mint says spent, it
   restores the committed outputs (NUT-09); "someone else already did it" is success.
   It unblinds and checks every DLEQ proof. It builds no outputs and picks no
   destination.
4. **Nothing is written to the chain.** No settle tx, no `Bid` fields, no 1452 ingest,
   no 1443/1444 receipts. Completion goes to a local journal
   (`<home>/data/settlement-journal.jsonl`), which is the executor's record ADR 0012
   names. A restart reads it, so a completed move is not signed again.
5. **The 1451 is still published.** A failed relay publish does not stop the money;
   the bidder's app or any other holder of the signature can still carry the move.

### Safety rails

- **Panics are recovered.** Each mint job and each pass runs under `recover()`; a
  panic is logged and backed off, and never kills the validator.
- **Locktime guard.** No swap starts unless it can finish before the escrow's locktime
  with margin (`settlementExecDeadline` + `settlementLocktimeMarginSec`). Inside that
  window the move is left to the bidder's own refund, so a validator never races it.
- **No redirects.** The mint URL is committed state; the client treats any redirect as
  a refusal, so a mint cannot point a validator at another address.
- **Bounded work.** Mint calls run off the signing loop, at most
  `settlementExecWorkers` (4) at a time, each under a 30 s deadline. A slow or hostile
  mint delays its own moves; it cannot stall signing or block production.
- **Operator surface.** `/status` carries a `settlement` section: `signed`,
  `executed`, `completedElsewhere`, `failed`, `unresolved` (with the latest moves),
  `pastLocktime` and `expired`, counted since the process started.
- **No silent 7-day drop.** A move still unfinished when its lot leaves the
  `settleWindowSec` window is counted as `expired` and logged; it is now the bidder's
  own refund.
- **The signature is kept.** A failed swap is retried at the mint with the same
  signature on backoff, not with a new FROST round.

## Consequences

- An outbid bid is back in the bidder's wallet within seconds, during anti-snipe
  extensions too, with no browser open, no click and no extra service to run.
- **No consensus, state-format or event-kind change, so no wipe.** Chain format stays
  `7`. Readers already accept a 1451 from any roster key.
- Validators now make outbound calls to the committed mint. They gain no new power:
  the only spend available is the bidder's pre-signed template, and the mint enforces
  it. The worst a broken or hostile validator can do as executor is not deliver.
- The facilitator becomes optional; it can stay as an extra executor or a watchdog.
- Still to prove live: two validators, rank 0 stopped mid-round, rank 1 signs and
  carries out the move. The unit tests cover the failover clock, not a real outage.
- Threshold limit, unchanged: FROST is 3-of-4, so two dead validators means no
  signature at all. The failover budget is one dead validator.
- Out of scope, for a separate ADR: independent watchdogs that check every 1451
  against the committed rules, and what the network does if validators go rogue.

## Follow-ups in v0.6.2

From review of the merged v0.6.1 on PR #2.

- **The failover offset is derived, not chosen.** `settlementFailoverSec` =
  `settlementMintCallTimeoutSec` (5 s) + `settlementSignBudgetSec` (3 s) = 8 s. In
  v0.6.1 it was 5 s against a 10 s mint timeout, so on a slow mint two validators
  submitted the same swap by construction. A duplicate is still safe (the loser sees
  SPENT and restores the committed outputs) and is still possible when a validator
  is stuck rather than slow; it is no longer the normal case. A test pins the offset
  above the mint timeout. Re-derive both from measurement as the set grows.
- **PENDING is waited on.** If NUT-07 reports the escrow PENDING, a swap is in
  flight elsewhere. The validator neither signs nor counts a failure, and looks
  again one failover step later.
- **The locktime guard uses the most pessimistic clock.** The mint enforces the
  locktime with its own clock, so the guard uses the latest of the host clock, the
  committed block time and the mint's clock (from its `Date` header). A skewed
  clock can make a validator stop early, never start a swap late.
- **The journal is synced, but is not the safety net.** Each entry is `fsync`ed,
  best effort. If one is lost in a crash, the restarted validator retries, the mint
  answers SPENT, the committed outputs restore and the move is recorded. That
  fallback is the intended recovery and must stay.
- **A restart costs checks, not FROST rounds.** Moves already due on a node's first
  pass may have been carried out while it was down, so even rank 0 asks the mint
  before signing them.
- **The journal is compacted on start.** Entries older than the settlement window
  are dropped from the file with an atomic rewrite, so it does not grow for the life
  of the node.
- **More on `/status`:** `rank`, `oldestDueAgeSec`, `lastError`, `lastErrorAt` and
  `lastExecutedAt`.
- **Validators reveal their IP to the mint.** Every validator now runs the pass,
  so every validator calls the committed mint. This is accepted for the four team
  nodes. An operator who wants to hide it can set `HTTPS_PROXY` for the node unit;
  the mint client honours it.

## Acceptance

With every bidder's browser closed and the facilitator stopped, three bidders, at
least ten anti-snipe extensions, asserting on **wallet balance**:

- every beaten leg is back within 15 s of being outbid, always before the lot closes;
- within 20 s with one validator stopped;
- no bidder ever has more locked than their current bid plus one in flight.

Tests: `chain/settlement_execute_test.go`.
