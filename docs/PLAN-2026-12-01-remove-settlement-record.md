# PLAN — remove the chain's settlement bookkeeping; keep the signature

**Source:** `~/work/plebeian-handovers/HANDOVER-arena-settlement-record-removal.md` (owner-aligned
2026-12-01).
**Worktree:** `/home/admin_maxime/work/wt-settle-removal`, branch `feat/remove-settlement-record`,
base `main` = `62ab805` (= `ngit/main` = `origin/main`; green per handover §0).
**Repos in scope:** chain (`~/work/arena-merged-ref`, this worktree) · app (`PlebeianApp/Kobo`,
`upstream/main` of `~/work/market`). The executor/facilitator journal is a *separate* handover
(`HANDOVER-2026-12-01-settlement-executor-authority.md`) — not this task.

## The decision (do not relitigate)

The chain's product is the committee signature (kind 1451). It commits outcomes and signs them from
committed state; it must **not** hold a settlement end-state and must **not** ingest the carrier
(kind 1452). Somebody still has to carry the signed tx to the mint — that is the executor's job, and
the chain must not choose between executors. The chain cannot verify the swap (§3): a malicious
executor cannot forge outputs (the bidder pre-signed the template), but an executor **can withhold**.
Do not add a chain mechanism that claims to distinguish these.

## Blockers — owner decisions required before the destructive edit

- **B1 — Receipts (1443/1444).** Handover §5 recommends **option 1: drop them with the settlement
  record.** Alternatives: move to the executor (non-authoritative, no roster, no anchor) or keep
  chain-published (rejected by §1). Default in this plan: **option 1.** Whatever is chosen,
  `arenaReceiptsRead.ts` is tightened or retired in the same change; its mandatory anchor/roster gate
  is not weakened to admit a new artefact.
- **B2 — Version / chain format bump.** A removal of committed `Bid` fields is a chain-format bump +
  wipe under `docs/PROTOCOL.md` §12. `VERSION` = `v0.5.3` while `README.md:45` says "(v0.6.0)".
  Confirm the wipe is intended (the live demo chain holds NPC activity). Blocking because the wipe is
  destructive to deployed state.
- **B3 — Carrier publish in the app (§6).** Stop publishing 1452, or keep it relay-only for a second
  executor to observe (stop expecting the chain to consume it). Default: keep publishing as a
  relay-only fact; cost is nil and it lets another executor skip a redundant swap.

**Resolved in-code (handover §10.2) — `UsedY` stays.** `UsedY` is the escrow double-spend guard at
bid admission: `chain/app.go:995` (`"proof already used in another bid"`, inside the admission proof
loop) and `chain/app.go:1034` (`s.UsedY[y] = ev.ID` when the bid is recorded). Only the entries
written by the settlement path (`chain/settle.go:346` check, `chain/settle.go:376` write) go, and
they go with `verifySettle`/`applySettle` themselves. `view.go:145` (`UsedCount: len(s.UsedY)`) is
unaffected. Getting this wrong reopens double-spend — it is confirmed, not assumed.

## Chain work (this worktree)

Delete, in dependency order:

1. **`chain/settle.go`** — remove the settle-tx path wholesale: `settlePrefix` (:35), `settleTx`
   type + `parseSettle` (:37–60), `settlementCarrier` + `parseSettlementCarrier` + `makeSettle`
   (:62–109). Remove `verifySettle` (:262), `settleCheck` (:257), `applySettle` (:367), and the
   `bid.Settled != ""` guard in `outcomeDue` (:123). **Keep** `outcomeDue`, `settlementDestinations`
   (:151), `settlementOutputs`, `blinded`, `sha256Sum`, `maxOutProofs`, `splitAmount`, `dueMoves`
   (:394) — the signing policy.
2. **`chain/app.go`** — remove the `Bid` fields `Settled`, `Out` (:174–175) and `SettledHeight`,
   `SettledAt` (:182–183). Remove the `parseSettle` branch in `CheckTx` (:1139–1145) and in
   `FinalizeBlock` (:1252–1262, incl. the `ledgerLine{... "settled"}` append). `decodeTx`
   (:427)/`decodeEvent` paths unaffected.
3. **`chain/main.go`** — remove the carrier branch in `submitTx` (:419–427).
4. **`chain/relaysubmit.go`** — remove the carrier branch (:138–146).
5. **`chain/relayobserve.go`** — drop `KindSettlementCarrier` from `RelayKinds` (:45); update the
   comment.
6. **`chain/nostr.go`** — remove `KindSettlementCarrier` (:56) and its `AuctionKinds` entry
   `"settlement_carrier"` (:80). If B1 lands as option 1, also remove `KindRefund`/`KindSettle`
   (1443/1444) and their `AuctionKinds` entries (they are publish-only; not in `RelayKinds`).
7. **`chain/verdictpublish.go`** — remove `publishReceipts` (:400) and its call at :223; the
   `receipted` map field (:127,:173) and `PublishRecord` receipt ops go with it if no other op uses
   them.
8. **`chain/verdict.go`** — if B1 = option 1: remove `ReceiptContent` (:245) + `CheckParamsVersion`,
   `receiptOutputs` (:820), `BuildRefundEvent`/`BuildSettleEvent`/`buildReceiptEvent`
   (:832–), `ParseRefundEvent`/`ParseSettleEvent`/`parseReceiptEvent` (:888–), `RefundSchema`/
   `SettleSchema`, and `SettlementCarrierSchema` (:80). Check `verdict.go:817` comment.
9. **`chain/node.go`** — remove the settled-bid branch in `settlementTick` (:837–842). **Keep** the
   in-memory `signed`/`fails`/`next` sets and everything else in the signer (:758–901).

Completion tracking moves to the executor (handover §4). Chain side: the `signed` set already makes
a repeat idempotent; a restart re-signs a spent move at most until `settleWindowSec` (7 d) — bounded
and harmless (readers dedupe by digest). Do **not** add a chain field for this.

Tests (delete or rewrite, never skip): `chain/settle_test.go`, `chain/receipt_test.go`,
`chain/settlement_autonomous_test.go`, the carrier case in `chain/editable_allowlist_test.go:56`,
`chain/live_test.go:298,338`, the `UsedY` assertions in `chain/rebid_test.go:650–675` (escrow-guard
ones stay if they test admission), `chain/lotevents_test.go`, `chain/factcheck_test.go`,
`chain/createrules_test.go`, `chain/v4v_test.go` — triage each.

## App work (separate worktree off `upstream/main` in `~/work/market`)

Sequenced with the chain change — either repo alone leaves a window where money moves but nothing
records it (§6).

- **`sdk/commerce/auctions/arena/arenaSettlementExecute.ts`** — `publishCarrier` call (:324 area);
  drop or keep per B3.
- **`platform/web/wallet/walletOps.ts:457`** — `publishArenaCarrier`.
- **`platform/web/wallet/useArenaSettlementCourier.ts:334,341,420`** — watches
  `ARENA_SETTLEMENT_CARRIER_KIND`; keep as relay-only observation or drop per B3.
- **`sdk/commerce/auctions/arena/arenaReceiptClaims.ts:304`** — `nextArenaClaimStrategy` order
  `receipt → restore → swap`; with receipts dropped the `receipt` leg never fires and falls through
  to `restore` (no code change required, but assert it in a test).
- **`sdk/commerce/auctions/arena/arenaReceiptsRead.ts`** — tighten (retire the anchor/roster gate
  module) per B1; do not weaken it.
- **`arenaReceiptRestore.ts`** — must keep working with **no** receipts: recomputes
  `B_ = arenaOutputBPoint({secret, r})` from the public 1441 and `restoreBlindSignatures`; no chain
  consult. Verify before touching anything.
- **`arenaSettlementCarrierRead.ts` / `.test.ts`** — retire with the carrier per B3.

## Acceptance (handover §8, each by real output)

- [ ] `cd chain && go test ./...` green (`PATH=$HOME/.local/go/bin:$PATH`), settlement-record tests
      **deleted/rewritten**.
- [ ] No `settler`, `KindSettlementCarrier`, `SettledHeight`, `SettledAt`, or `Out`-as-settlement
      field in `chain/*.go` (check each hit); `grep -rn KindSettlementCarrier chain/` → only
      "does not ingest" comments or nothing.
- [ ] Chain still **signs**: close a lot with a winner → 1451 on the relay within one tick; outbid
      bid → refund 1451. Verify on the deployed chain, not only unit tests.
- [ ] Coordinator does **not** re-sign a spent move indefinitely: stop after a swap, restart chain,
      repeat is bounded.
- [ ] App claim order settles and refunds end-to-end on `market-e2e.playday.it`: real outbid + real
      close, watch the money arrive.
- [ ] ADR `docs/adr/0012-*.md` in the chain repo supersedes ADR-0009's settlement-record half; app
      repo amends ADR-0071/0072 references.

Chain gate before any push: `cd chain && PATH=$HOME/.local/go/bin:$PATH go test ./...` (~17 s).

## Traps (handover §9, measured)

- `git checkout main` fails (`already used by worktree` — `~/work/wt-validator`); this worktree is a
  new branch off `main`, so it is already safe.
- `bin/arena` and `web/dist` are untracked build outputs: rebuild (`go build -o ../bin/arena .`,
  `cd web && npm run build`) or deploy the old binary under new source.
- `npm install` rewrites `web/package-lock.json` — `git checkout -- web/package-lock.json` after.
- Runtime files sit unignored (`facilitator.log`, `facilitator-state.json`, `facilitator-ALERT`,
  `facilitator.config.json`) — never `git add -A`.
- ngit remote is append-only: land a forward commit, do not amend after push.
- Caddy admin `PUT .../routes/<index>` **inserts** — re-read the route list, delete highest index
  first.
- The JS acceptance suite (`tests/e2e.mjs`) is time-marginal here (30 s lot vs ~50 s setup; 15 s
  bid budget vs 40–60 s blocks). Report budget failures as such, not as chain defects.

## Sequencing

1. B1/B2/B3 confirmed by owner.
2. Chain: items 1–9 + test triage → `go test ./...` → deploy + §8 live checks.
3. App: companion change + tests → E2E on `market-e2e.playday.it`.
4. ADR 0012 (chain) + app ADR amendments.

## Open questions for the owner

1. Receipts: drop (option 1, default here) or move to executor (option 2)? (§5)
2. Confirm the chain-format wipe implied by the `Bid` field removal (§10.3 / PROTOCOL §12).
3. App carrier: stop publishing, or keep as relay-only observation? (§6)
