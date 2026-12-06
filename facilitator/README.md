# arena-settlement-facilitator

An **optional settlement courier** for the Plebeian Arena auction escrow.

It watches the relay for a published **committee signature** (Nostr kind **1451**),
assembles the Cashu swap from public facts, POSTs it to the mint (contract §4), and
publishes the unblinded result as a **settlement carrier** (kind **1452**) so the chain can
record the settlement and recipients can claim. It holds no custody key, signs nothing
authoritative, and decides nothing: authority lives entirely in the committee signature and
the proofs the mint returns.

Stopping it changes *when* the money moves, not *whether* it can — the recipient's wallet
can execute the same committed template itself, and the chain publishes its own receipt
once a settle commits. See `RUNBOOK.md`.

> **Canonical home.** The authoritative implementation of this role is the courier
> repository, `nostr://npub133y49c43jxvhvnhgkpvzvk3he6zxzldtdru8086hs570qerrydpqlvnuk4/relay.ngit.dev/auctions-facilitator`.
> This copy under the chain repo's `facilitator/` is a **normative specification of the role** —
> the frozen wire shapes and the trust boundary — not a second implementation to maintain in
> parallel. On a conflict the courier repository wins on behaviour, and the chain's
> `docs/KINDS.md` wins on wire shapes.

## What it implements

- **CONTRACT-2026-11-24-settlement-facilitator.md §2** — read and verify kind 1451
  (`arena.committee_signature.v1`): digest recompute, schnorr verify against the group
  pubkey, roster signer, anchor read.
- **§4** — the mint `/v1/swap` request: escrow inputs (witness on `inputs[0]` only, bidder
  then committee), the committed template's `(amount, B_)` outputs, response matched by
  `(amount, id)` and unblinded with the public `r`, DLEQ-verified.
- **§3/§5** — the kind 1452 `arena.settlement.v1` carrier, whose `proofs` are the same
  `ReceiptOut` shape the chain publishes.

The escrow lock is the one 2-of-2 SIG_ALL condition contract §4 names: `data` = the bidder,
`pubkeys` = the committee group key, `n_sigs` = 2, `sigflags` SIG_ALL, `refund` = the
bidder. The bidder signature is verified against the P2PK secret's `data` field; the
committee signature against the configured group pubkey.

## Install

Requires [Bun](https://bun.sh) ≥ 1.1.

```sh
bun install
cp config.example.json config.json   # then edit
```

## Configure

`config.json` is a file with **no secrets**: the mint, the relays, the validator roster,
and the timing knobs. See `config.example.json`. The only
optional environment variable is `SF_COURIER_NSEC` (an `nsec` the courier signs 1452 with);
without it the facilitator generates an ephemeral key at startup. The courier key authors
nothing authoritative — kind 1452 carries no roster check and no anchor — so an ephemeral
key is fine.

| field | meaning |
|---|---|
| `mintUrl` | the Cashu mint the arena escrows against |
| `relays` | relays to watch (1448/1451/1447) and publish (1452) to |
| `committeeGroupPubkey` | **optional operator pin**, x-only or compressed hex. Verification keys are resolved per cohort from the chain; a pin may only point at a cohort the chain itself published (see *Committee keys* below). Leave it out. |
| `validatorRoster` | the trust anchor for the chain's kind-1448 generations: the validators whose signatures a generation is accepted from |
| `pollIntervalMs` | how often to re-check (subscription reconnect cadence) |
| `clockToleranceSec` | safety margin before a leg's `locktime` |
| `fallbackMarginSec` | margin applied when the local wall clock is the only clock |
| `estimatedSwapSeconds` | assumed swap round-trip cost |
| `requestTimeoutMs` | per-request HTTP timeout |
| `heartbeatIntervalMs` | fixed cadence of the heartbeat log line + state-file write (60 s) |
| `unsettledAlertAfterSec` | a witnessed 1451 with no 1452 for this long is an alarm (300 s) |
| `stateFile` | heartbeat snapshot path; `SF_STATE_FILE` overrides, empty disables |

### Committee keys: per cohort, from the chain

The facilitator verifies a kind-1451 committee signature under the key of the cohort the
escrow was locked to — never one static key. It subscribes to the chain's **kind-1448
params events** (a STORED kind, so a restart re-reads the whole history) and builds the
generation table from them: `params_version` is the cohort's identity, `prev_params_version`
its lineage link, `group_key` its FROST key, `validators` its roster. A generation is only
accepted when it is BIP-340 signed by a validator in `validatorRoster` (the first
generation) or by a member of the generation it names as its predecessor (a repoint).

The cohort of a particular bid comes from the **escrow's own `pubkeys` tag** — the field the
chain pinned to the committee key when it admitted the bid (`chain/sigall.go`) and used to
stamp the cohort onto the committed bid (`chain/app.go ResolveBidCohort`). A 1451 whose
escrow key matches no published generation is held and re-checked on the next 1448, with a
named refusal (`committee_cohort_unresolved`) in the log and the state file; it is never
verified under a fallback key. `committeeGroupPubkey`, if set, can only narrow: it must name
a published cohort, so it cannot authorise a key the chain never committed.

Upgrading: an existing `config.json` with a `committeeGroupPubkey` keeps working as a pin
only if the chain published that key. Delete the field to follow the chain unconditionally.

## Liveness

The process emits a fixed-cadence line, every `heartbeatIntervalMs`, whether or not
there is anything to settle:

```
2026-11-27T10:20:00.000Z heartbeat up=60s chain=14521 commitments=12 pending_anchor=0 processing=0 open=0 published=5 spent=3 declined=4 failed=0 oldest_outstanding=0s last_carrier=15s_ago
```

and, when `stateFile`/`SF_STATE_FILE` is set, atomically writes the same facts as
JSON (`arena.facilitator.liveness.v1`). `open` counts witnessed 1451s that have
reached neither a kind-1452 carrier nor a named terminal state; each carries the
time it was first seen, so a monitor can detect
**"an outstanding 1451 with no 1452 for N minutes"** directly.

`scripts/courier-liveness.ts` is that monitor (no network): it fails (exit 1, line
prefixed `ALERT`) when the state file is unreadable, the pid is gone, the heartbeat
is older than `max(3 × interval, 90 s)`, or an outstanding move is older than
`unsettledAlertAfterSec`. `systemd/arena-courier-liveness.timer` runs it every
minute, and `systemd/arena-courier-alert.service` (via `OnFailure=`) appends a
persistent `ALERT` marker.

## Exit codes

| code | meaning |
|---|---|
| `0` | `SF_ONCE=1` diagnostic run completed (never a supervised exit) |
| `1` | fatal startup/dispatch error, or an unhandled rejection |
| `130` | SIGINT |
| `143` | SIGTERM |

A signalled shutdown deliberately exits **non-zero**, and the unit uses
`Restart=always`, so neither a clean nor a signalled exit can leave the courier
dead unnoticed (the 2026-11-24 incident: exit status 0 under `Restart=on-failure`).

## Run

```sh
bun start                      # bun src/index.ts
bun start /etc/arena-settlement-facilitator/config.json
SF_CONFIG=./config.json bun start
```

Outbound only: the relay (WebSocket) and the mint (HTTPS). **No inbound listener.** It is
safe to run on the market VPS without opening anything.

## Test and typecheck

No network; all cryptography is checked against the chain's frozen golden vectors.

```sh
bun test          # vitest run
bun run typecheck # tsc --noEmit
```

## Limitations

- **V4V settle splits** require the chain's denomination splitter to reproduce each row's
  amount; the courier does not implement it and **declines** such a settle rather than guess
  a destination. The recipient's wallet can still execute that template.
- The anchor read proves the 1451 names a *committed* height (from observed kind-1447
  commitments) but not the Tendermint block hash, which a keyless courier has no lookup
  for. The committee signature and digest are the authority; the anchor bounds the height.

## Layout

```
src/config.ts   config load + validation (no secrets)
src/relay.ts    kind 1451 verification + kind 1447 reads
src/sigall.ts   the SIG_ALL digest, BIP-340 verify, B_ derivation, P2PK parser
src/clock.ts    chain/mint clock and the locktime deadline
src/swap.ts     plan + verify + build the /v1/swap body; match the response
src/mint.ts     GET /v1/info, GET /v1/keys, POST /v1/swap
src/settle.ts   unblind + DLEQ verify + the 1452 carrier
src/liveness.ts heartbeat snapshot shape + the pure monitor check
src/index.ts    the run loop
scripts/courier-liveness.ts  the no-network liveness monitor
systemd/        the service, the liveness timer and the alert unit
```
