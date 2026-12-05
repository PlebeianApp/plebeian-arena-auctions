# RUNBOOK — admitting a new validator: the join request, the approval round, and the FIPS ACL

**Audience:** an operator on each validator host, following steps by hand.
**Scope:** spec §1 ITEM 5, the onboarding sequence (spec §1 ITEM 6 steps 2–6).
**Companion:** `RUNBOOK-validator-per-node.md` (bringing a machine up), `docs/FIPS.md`.

---

## 0. The order, and why it is this order

```
request → approve → EVERY validator opens its ACL → arena dkg → the fact → commit → repoint
```

**The ACL loop comes after the approval and BEFORE the ceremony, and that is not a
preference.** The approval authorises the ceremony: all participants must be able to
reach each other to run it, and the group key — and therefore the membership fact —
does not exist until the ceremony finishes. A validator that has not opened its ACL
cannot be reached, the cohort will not aggregate, and the failure looks like a network
fault rather than a missing firewall rule.

Nothing in this runbook is a chain transaction except the last step, and that one is
submitted by a validator over the loopback RPC.

---

## 1. Joiner: publish the join request (kind 1455)

The joiner publishes **one relay event** signed by its **own** key:

```json
{"schema":"arena.join.request.v1",
 "roster_pubkey":"<64-hex x-only Nostr pubkey — the joiner's validator identity>",
 "fips_pubkey":"npub1…",
 "at":<unix seconds>}
```

Two things to check before publishing, because they are the two that cannot be
recovered later:

- **`roster_pubkey` is the identity that will appear in the new cohort's member list.**
  It is not the FIPS npub, and it is not the verdict key of some other node.
- **`fips_pubkey` is the FIPS npub**, the string `fipsctl pub` prints — and the FIPS
  identity must be **persistent** (`identity.persistent: true`). If it is not, the npub
  changes on restart and every ACL entry we are about to add silently stops matching.

**No roster check is applied to a request.** A stranger asking is the entire point of
the kind. A request on its own admits nobody: it changes no `Params` and is never
submitted to the chain.

**The event must be signed by the key it names.** `roster_pubkey` is the joiner's own
Nostr key; the chain refuses a request whose content names a different signer with
`join_request_key_mismatch`. The pending row reports the event's `signer` beside the
named `rosterPubkey`, so "who asked" is visible and is not merely a claim inside the
content an operator would copy into an ACL rule.

---

## 2. Validators: read the pending list

Every validator's relay observer subscribes to the join kinds and retains their
payloads (it never submits them). On any validator:

```
curl -s http://<mesh address>:<httpPort>/joins | jq
```

Each row names the request, the joiner's roster pubkey and FIPS npub, the approvals
collected so far, and which roster members are **missing**. A row is `complete: true`
only when every current validator has approved. Treat the list as a view: it is built
from node-local relay state, it is not consensus, and it admits nobody.

**This route answers the validator set only.** `/joins` is served to loopback and to
the hosts named in `-mesh-peers`; every other caller gets `403 joins_not_a_peer`. That
gate matters because §4 opens the FIPS ACL for the joiner *before* the ceremony: an
admitted-to-the-ACL but not-yet-committed stranger must not be able to enumerate every
other pending request (roster pubkeys and FIPS npubs) and each validator's votes.
Run the `curl` from a validator host (or on the node itself), not from the joiner.

---

## 3. The approval round (kind 1456)

An operator picks a pending request and publishes a proposal — *"admit this request"* —
which is that validator's approval of the **same request id**. The other validators
approve the **same request id**; the signatures accumulate.

The event is published to the relay exactly like any other signed Nostr event.
⚠️ **There is no `arena join` subcommand yet** — the chain's join layer (the wire
format, the parsers, the request-content binding and the observer's store) is built
and tested; the operator's command surface is Item 6's, not this item's. Until it
lands, the approval is produced by hand-signing the content below with the validator's
own verdict key:

```json
{"schema":"arena.join.approve.v1",
 "request_id":"<the 64-hex request id>",
 "request_hash":"<the 64-hex hash printed for the request>",
 "approver":"<this validator's 64-hex x-only pubkey — must equal the event's signer>",
 "at":<unix seconds>}
```

What an approval commits to, so you know what you are signing: the approval is a Nostr
event signed by that validator's own key, and its content names **the request id and the
SHA-256 of the request's own content** (the schema, the joiner's roster pubkey, the FIPS
npub and the time). An approval made for one request therefore cannot be moved to
another, and it cannot be moved to a different payload. That is deliberate: the earlier
defect in this programme was an approval verified against a free-standing id, which let
one genuine round authorise a cohort nobody had approved.

A proposal admits nobody. A **partial** approval set is refused by the fact's own
validation, by name (`membership_approval_incomplete`), and leaves `Params`
byte-identical.

**If you mistype the hash, publish a correction.** A later approval that verifies
supersedes an invalid one for the same approver, so the row stops reporting `Rejected`
and the round can complete. An invalid approval is never counted, and an event is
never edited in place: the correction is a **new** signed event with a later `at`.

---

## 4. ⛔ MESH ADMISSION — this is a LOOP, not a step

**Every validator must add the joiner's FIPS npub to its own peer ACL.** It is one
action per host, and it must be done on **EVERY validator** — the ceremony cannot run
until all of them have done it. There is no central place to do it once.

On **each** validator host, in turn:

```bash
# 0. what is admitted right now (safe, no root)
sudo -n /usr/local/sbin/fips-allow-peer --list

# 1. see the change, apply nothing
sudo -n /usr/local/sbin/fips-allow-peer --dry-run npub1<joinernpub> 7101 7201

# 2. apply: ACL entry + the derived firewall drop-in + a reload
sudo -n /usr/local/sbin/fips-allow-peer npub1<joinernpub> 7101 7201

# 3. verify (see §4.1 — do NOT skip this)
fipsctl acl show | grep -F npub1<joinernpub>
fipsctl probe npub1<joinernpub>
```

Ports: `7101` is this deployment's validator 1 mesh listener (validator *n* is
`7100 + n`), and `7201` is the DKG service. Open the ports the joiner must reach
**on that host**; the helper refuses anything that is not a real port, and it refuses
`--peer-only` combined with ports so the two intents cannot be confused.

The helper writes two files, and it is the only thing that should write them:

- **`/etc/fips/peers.allow`** — one npub per line. Appended to, never rewritten; a
  timestamped backup is taken first.
- **`/etc/fips/fips.d/peer-<hex>.nft`** — the firewall drop-in, whose address is
  **derived** from the npub with `fipsctl address`. Never type that address by hand: it
  is not the npub, and a typo'd address that reaches the file is a silent hole.

### 4.1 If `fipsctl acl show` does not change

**STOP and investigate. Do not restart the FIPS daemon.** The daemon re-reads
`peers.allow` by itself within about two seconds; a reload is not normally needed, and
restarting it is how you lose the mesh for everyone.

### 4.2 The loop, written out

```
for V in every validator host in the roster:
    on V:  fips-allow-peer --dry-run  <joiner-npub> <ports>     # review
    on V:  fips-allow-peer            <joiner-npub> <ports>     # apply
    on V:  fipsctl acl show | grep -F <joiner-npub>             # verify
```

The loop is complete when **every** host answers the `grep` with the joiner's npub.
Count the hosts; a validator left out is not a partial success — it is a cohort that
will not aggregate.

**Caveats, stated honestly (unchanged from `RUNBOOK-validator-per-node.md` §3):** the
ACL is a **transport** boundary, not an authorisation — it proves *which host* called,
never *which validator*; the round envelopes carry that proof. And the arena's own code
has no FIPS integration, so mesh privacy is as good as the firewall, not as good as the
protocol.

---

## 5. The ceremony, then the fact

Only after **every** validator has completed §4:

```
arena dkg -root <every validator's home> …        # 2-of-2 or larger; FROST rejects min=1
```

The ceremony writes the new cohort's `frost_key.json` and public key package. Then a
validator assembles the **membership fact (kind 1453)** — carrying the new public key
package, the new cohort's members, and **a second approval set, signed after the
ceremony** — and submits it through the loopback RPC.

### 5.1 ROUND 2 — the fact's approvals are FRESH signatures, not the relay round

**An admission costs two signing rounds per validator, and the relay round cannot be
reused.** The approvals collected in §3 (kind 1456) sign the **request**: its id and
the hash of its content. The fact's approval set signs the **admission digest**: the
new cohort's group key, its public key package and its member list. Those values do
not exist until the ceremony has finished, so the two sets are over a **different
signature domain**. Paste the 1456 approvals into the fact and the chain refuses it
with `membership_approval_incomplete: … did not sign this admission`.

So **after the ceremony, each validator signs the admission digest**, and *that* set
is what the fact carries. Round 1 (§3) authorises running the ceremony; round 2 signs
the payload the ceremony produced.

**Round 1 is not enforced by the chain.** Nothing in `decodeTx`/`CheckTx` reads the
relay kinds — 1455/1456 never become transactions — so the relay round's only binding
is the operators' discipline plus the fact's own complete set over the admission
digest. Treat §3 as a human agreement that the ceremony may run, not as a
chain-checked precondition: a validator that skipped it would not be stopped by the
chain, it would be stopped by the operators.

- The fact must be anchored to the **parent block**: the block immediately before the
  one that carries it. Anchor it to anything older and the chain refuses it by name
  (`fact_unanchored`).
- Blocks are produced on activity plus a one-minute heartbeat, and the submission is
  fanned out to every validator so the proposer holds it immediately. **Expect the fact
  to commit about a minute after the deliberate operator action.**
- If a heartbeat block lands between reading the tip and the transaction reaching the
  proposer's mempool, the anchor goes stale, the fact is refused, and **the same
  round-2 approval set is simply re-anchored and re-submitted** — the admission digest
  does not cover the anchor, so nothing has to be signed again.

A **complete** approval set is accepted and the fact applies: the pre-change set is
materialised as `cohort-1`, the new cohort is appended, and the top-level fields are
repointed at it. The joiner is then a validator, and its request drops off the pending
list.

---

## 6. What to check when you are done

- `curl -s http://<mesh address>:<httpPort>/joins` — the request is **gone**.
- `curl -s http://<mesh address>:<httpPort>/state | jq '.params.validators'` — the
  joiner is in the committed roster, and the group key has moved.
- On every validator: `fipsctl acl show | grep -F <joiner-npub>` still answers, and
  `fipsctl probe <joiner-npub>` reaches it.
- `curl -s http://<joiner mesh address>:<httpPort>/status` — `peers` is the full set and
  `height` is climbing: the joiner is signing rounds, not merely running.
