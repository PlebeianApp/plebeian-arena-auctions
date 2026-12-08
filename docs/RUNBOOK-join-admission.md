# RUNBOOK — admitting a new validator: bootstrap, join request, approvals, ACL, ceremony, fact

**Audience:** an operator on each validator host, following steps by hand.
**Scope:** spec §1 ITEM 6 (the onboarding sequence), building on Item 5's join layer.
**Companion:** `RUNBOOK-validator-per-node.md` (bringing a machine up), `docs/FIPS.md`.
**Commands:** every command below exists in `chain/` as `arena <subcommand>`. If one is
missing from `arena` help, the binary is older than this runbook — stop.

---

## 0. The order, and why it is this order

``` 
request → approve → the ceremony (`arena dkg` / `pair-accept -dkg-addr`) over the MESH, behind a TEMPORARY port-scoped pre-admission for the ceremony port (§5.1) → the fact (carrying the round-2 set) → commit → VALIDATOR admits the committed npub (ACL) → handshake/probe confirms the join → repoint pickup
```

Read the three consequences before starting:

- **The ACL is opened by the VALIDATOR, AFTER the chain accepts — never by an operator before it.** There is no `fips-allow-peer` step in this runbook any more. The membership fact commits each member's FIPS npub (inside `Validators[].fipsNpub`, covered by the admission digest); on the block that commits it, every validator's `arena node` reconciles its own `peers.allow` from that committed roster (`fipsadmission.go`). A pairing request may *name* an npub, but only the committed fact authorises it. **Do not pre-open the ACL**: an identity the chain has not accepted is not admitted, and the daemon has no step for it. The ONE bounded exception is the ceremony's own port-scoped, time-boxed pre-admission (§5.1) — one port, minutes, revoked on failure, no joined status and no signing authority.
- **The join is confirmed by a handshake, not assumed.** After the ACL entry is written the validator runs `fipsctl probe <npub>`. Only a positive probe sets **joined** in `/status` (`fipsAdmission.members[]`). A failed probe is a named `fips_admission_probe_failed`, the just-added entry is withdrawn, and the member is reported **not joined** — a silent success does not exist.
- **`commit` and `repoint` are one transition, not two commands.** The membership fact's block materialises the pre-change set, appends the new cohort and repoints the top-level `Params` fields. The validators then pick the new cohort up **without a restart** (Item 3, all six surfaces). Nothing here restarts a node or re-runs the ceremony.
- **The app half must be live BEFORE the fact lands.** The fact's block *is* the repoint, so an app that still pins to the old generation goes dark on terms the moment it commits. That app change is Item 7's and lives in the app repo (out of scope for this runbook) — but it is a **gate on step 7**, not a follow-up. Do not submit the fact without it.

**One chain transaction in the whole sequence**: the membership fact (kind 1453), submitted by a validator over the loopback RPC. The request and the approvals are relay events and never become transactions: a joiner has no submission path to the chain, which is the reason the off-chain round exists at all.

**Two signing rounds per validator per admission, and they are not interchangeable.** Round 1 (§4) is the relay approval and signs the **request**. Round 2 (§7) signs the **admission digest** — the payload the ceremony produced, which now includes each member's committed `fipsNpub` — and that set is what the fact carries. Round 1 is **not enforced by the chain at all**: nothing in `decodeTx` or `CheckTx` reads the join kinds, and 1455/1456 never become transactions. Its only binding is the operators' discipline plus the fact's own complete set over the admission digest. Treat it as a human agreement that the ceremony may run, not as a chain-checked precondition.

**Step map** (use these numbers everywhere; there is NO ACL loop before acceptance):

| # | step | who | chain effect |
|---|---|---|---|
| 1 | preconditions (bootstrap, persistent FIPS identity, roster key) | joiner | none |
| 2 | publish the join request (1455) | joiner, over the relay | none |
| 3a | propose ("admit this request") | one operator | none |
| 3b | every validator approves the same request id (1456) | all validators | none |
| 4 | the ceremony for the new cohort, over the mesh, behind a **temporary port-scoped pre-admission** (§5.1, ITEM 6 §10) | all participants | none |
| 5 | receipts exchanged and verified | all participants | none |
| 6 | a validator submits the fact (1453) with the round-2 set | one validator | **commit + repoint, one transition** |
| 7 | the repoint — **the app half must already be live** | app owners | (same block as 6) |
| 8 | every VALIDATOR admits the committed npub, probes, reports joined | all validators (automatic) | none (host-local ACL) |
| 9 | nodes pick the cohort up, no restart | all validators | none |
| 10 | the app reads the new generation | app | none |

Two cross-references worth knowing before step 4: `-mesh-peers` (§5.3) is the address table the FROST round dials, and it must name **every** machine in the new cohort — by identity, not by position. The DKG participant ids (`arena dkg -peer <i>:…`, §6) follow the **cohort's** member order, which is a different thing from the flag's order.

---

## 1. The machine: `arena bootstrap` (a fresh VPS has nothing)

`arena bootstrap` lays out a deployment root with **`arena` and `arena-frost` beside each
other**, plus a FIPS config root, and generates the **persistent** FIPS identity whose npub
you will exchange. It is idempotent and writes nothing with `-dry-run`.

```bash
# 0. see exactly what it would write; nothing is created
sudo /opt/arena/bin/arena bootstrap \
  -root /opt/arena -config-root /etc/fips \
  -peer validator1=<existing validator 1 FIPS npub> \
  -peer validator2=<existing validator 2 FIPS npub> \
  -dry-run

# 1. apply
sudo /opt/arena/bin/arena bootstrap \
  -root /opt/arena -config-root /etc/fips \
  -peer validator1=<existing validator 1 FIPS npub> \
  -peer validator2=<existing validator 2 FIPS npub>
```

It prints the block you need:

```
=== FIPS identity — exchange this npub with the other validators ===
  npub        : npub1…
  key file    : /etc/fips/fips.key (0600, identity.persistent: true)
  ...
```

> The rest of this runbook writes `arena …` for brevity. The binary is
> `/opt/arena/bin/arena`; put `/opt/arena/bin` on the operator's `PATH`, or use the
> full path everywhere. A bare `arena` that is not found is not a chain fault.

- **`identity.persistent: true` is mandatory and the bootstrap writes it.** Without it
  FIPS generates a fresh keypair on every start, the npub changes, and **every ACL entry
  written for the old one silently stops matching** — there is no error anywhere. The
  bootstrap generates the key itself (`fips.key` = nsec, `fips.pub` = npub, the same shape
  the daemon writes) so the npub exists *before* the mesh is configured.
- The generated `fips.yaml` enables `rendezvous.nostr` with `policy: configured_only`,
  `app: "fips-overlay-v1"`, `advert_relays`/`dm_relays` = `wss://relay.playday.it`, and
  every `-peer` is declared by npub with `addr: "nat"` and `via_nostr: true`.
- **What it refuses, by name, and why:**
  - `bootstrap_missing_arena_frost` — `arena-frost` is not beside `arena` (or named by
    `ARENA_FROST`/`-frost`). A missing one is a `fork/exec` failure at signing time, which
    reads as a network fault. Nothing is written.
  - `bootstrap_identity_unreadable` — a `fips.key` exists but is not an nsec, or `fips.pub`
    disagrees with it. **The identity is never replaced**: every ACL entry names its npub.
  - `bootstrap_config_drift` — `fips.yaml` exists and differs from the generated file.
    Your edit is not reverted; re-run with `-force` to replace it (identities are still
    never touched).
  - `bootstrap_bad_peer` — a `-peer` npub is not a secp256k1 x-only key, or the alias
    contains YAML-significant characters.
  - `bootstrap_no_rendezvous` — `-fips` names a build without `fips-overlay-v1`. (An
    *absent* `fips` on `PATH` is a warning: this command runs before the daemon is
    installed.)
  - `bootstrap_root_unusable` — `-root`/`-config-root` exists and is not a directory.
- A second run is a **no-op**: unchanged files are not rewritten (their mtimes do not
  move), `peers.allow` is created empty if missing and otherwise left alone (the ACL is
  the validator's after acceptance), and an edited config is refused.

**It does not initialise a chain and does not re-implement startup checks.** A joiner joins
an existing chain. The node's own fatal precondition — the mint must advertise NUT-10 and
NUT-11 — runs at node start (`node.go:393-400`); it is not duplicated here.

### 1.1 The roster identity

The FIPS npub is the **host**. The join request also carries a **roster** key — the
validator identity that will appear in the new cohort's member list, and the key that signs
rounds. Create it on the joiner and note the printed npub:

```bash
sudo /opt/arena/bin/arena keygen -root /opt/arena/chain -id <n>
```

`-id` is the participant index this validator will have in the new cohort. Exchange **only
the npub**, never the key file.

### 1.2 Check the FIPS build has rendezvous

```bash
strings "$(command -v fips)" | grep -c fips-overlay-v1     # must be non-zero
```

The bootstrap checks this too when it can find `fips`; this is the operator's copy of the
probe, and it is a checklist item because it depends on the installed binary.

---

## 2. Joiner: publish the join request (kind 1455)

One relay event, signed by the joiner's **own** roster key:

```bash
arena joinrequest \
  -key /opt/arena/chain/v<n>/config/verdict_key.json \
  -fips-npub npub1… \
  -relay wss://relay.playday.it
```

It prints:

```
  event id      : <64 hex — the REQUEST ID every approval names>
  request hash  : <64 hex — what an approval binds to>
  roster pubkey : <64 hex — the same key that signed the event>
  fips npub     : npub1… — the identity the fact commits; every validator admits it
```

Two things cannot be recovered later:

- **`roster_pubkey` is the identity in the new cohort's member list.** It is the key that
  signs the request, not the FIPS npub and not another node's verdict key. There is no
  flag to name a different one: `BuildJoinRequestEvent` and `ParseJoinRequest` both refuse
  a mismatch by name (`join_request_key_mismatch`), because a request that names a key it
  did not sign would let any key open a round on behalf of any roster identity.
- **`fips_pubkey` is the FIPS key `fipsctl pub` prints, carried on the WIRE as 64
  lowercase hex**, from a **persistent** identity (§1). The CLI takes and prints the
  **npub** (`-fips-npub`), converts it at the boundary, and the pending view derives the
  npub back from the hex for the committed roster. The wire is hex because a bare bech32
  reference in content is refused by any relay running
  `RejectUnprefixedNostrReferences` — that blocked the join request entirely — and because a
  64-hex key cannot be rendered as a mention. If the identity is ephemeral, the npub
  changes on restart and every ACL entry committed for it silently stops matching.

**No roster check is applied to a request** — a stranger asking is the entire point. A
request on its own admits nobody: it changes no `Params` and is never submitted to the
chain.

---

## 3. Validators: read the pending list

Every validator's relay observer subscribes to the join kinds and retains their payloads
(it never submits them). On a validator host:

```bash
arena joinlist -i 1                     # validator 1's mesh listener on loopback
arena joinlist -i 1 -json               # the same rows as JSON
arena joinlist -url http://<fips-addr>:7102
```

Each row names:

- the **request id** and the **signer** (the event's own pubkey — `roster` is the identity
  the content claims; the two must be equal, and both are printed so a mismatch is visible);
- the **roster pubkey** and the **FIPS npub** (derived from the request's wire hex);
- **who approved** and how many of the current roster (`approved 1/3 …`);
- **who is missing** (`missing <pubkey> …`);
- every **rejected** approval with its named reason (a mistyped request hash shows up here,
  and a corrected later approval supersedes it).

A row is `complete: true` only when every current validator has approved. Treat the list
as a view: it is built from node-local relay state, not consensus, and it admits nobody.

**This route answers the validator set only.** `/joins` is served to loopback and to the
hosts named in `-mesh-peers`; every other caller gets `403 joins_not_a_peer`. That matters
because the pending list names a joiner's roster key and votes before the fact: it must not
be enumerable by a caller the mesh does not already trust. Run `arena joinlist` from a
validator host (or on the node itself), not from the joiner.

---

## 4. The approval round (kind 1456): propose, then approve

The decision is two-step, and **the proposal is the first approval** — there is no separate
proposal kind, and no separate object for the other validators to approve:

```bash
# 3a. one operator proposes: "admit this request"
arena joinpropose -key /opt/arena/chain/v1/config/verdict_key.json \
  -i 1 -request <request id> -relay wss://relay.playday.it

# 3b. every OTHER validator approves the SAME request id
arena joinapprove -key /opt/arena/chain/v2/config/verdict_key.json \
  -i 2 -request <request id> -request-hash <hash from joinlist> \
  -relay wss://relay.playday.it
```

The CLI reads the request from the node's **verified pending row** (the observer parsed and
verified the event before retaining it), recomputes the request's content hash from that
row, and refuses (`join_approval_request_mismatch`) if `-request-hash` disagrees. It also
refuses a key that is not in the chain's current roster for that request (`join_not_roster`)
— a misconfigured key is stopped here rather than publishing an approval nobody counts.

**What the approval commits to.** It is a Nostr event signed by that validator's own key,
so the signature is over the **event id**, and the content names:

```json
{"schema":"arena.join.approve.v1",
 "request_id":"<the 64-hex request id>",
 "request_hash":"<SHA-256 of the request's own content>",
 "approver":"<this validator's pubkey — must equal the event's signer>",
 "at": <unix seconds>}
```

`request_hash` covers the schema, the joiner's roster pubkey, its FIPS key (hex on the
wire) and the request time. An approval made for one request therefore cannot be moved to another, and it cannot
be moved to a different payload. That is deliberate: an earlier defect in this programme
verified approvals against a free-standing id, which let one genuine round authorise a
cohort nobody had approved.

A proposal admits nobody. A **partial** set is refused by the fact's own validation by name
(`membership_approval_incomplete`), and leaves `Params` byte-identical. **If you mistype the
hash, publish a correction**: a later valid approval supersedes an invalid one for the same
approver; an event is never edited in place.

⛔ **Round 1 is not enforced by the chain.** Nothing in `decodeTx`/`CheckTx` reads 1455/1456
(the join kinds are relay-only and are refused as transactions). A validator that skipped
its approval would not be stopped by the chain — it would be stopped by the other operators,
who are watching the same pending list. Do not read this section as a chain-checked
precondition.

---

## 5. ⛔ MESH ADMISSION — the VALIDATOR does it, after the fact

**There is no operator ACL step any more, and there is no loop to count.** The old
`fips-allow-peer` instruction in this section was the security hole the ruling
(2026-12-06) removes: it admitted an identity the chain had not accepted. Do not run it
by hand. Do not pre-open `peers.allow`.

**The ONE exception, and it is not this one:** the ceremony's own port-scoped,
time-boxed pre-admission (§5.1) — created by `arena pair-accept` / `arena pair-request
-wait`, for the ceremony port only, expiring in minutes, revoked on failure. It grants no
joined status, no signing authority and no committed state. Everything below is the
PERMANENT admission, and only the committed fact produces it.

The admission is a consequence of the committed membership fact:

1. Each member's FIPS npub is **committed** in the fact (`members[].fipsNpub`, inside the
   admission digest). A submitter cannot swap it after the approvals are gathered without
   invalidating every approval (`membership_approval_incomplete`).
2. On the block that commits the fact, `arena node` calls `fipsadmission.go` with the
   **committed** `Params.Validators`. It appends exactly the committed npubs to
   `/etc/fips/peers.allow` (mode `0660`, group `fipsmesh`; see §5.1). It withdraws the
   npubs of members the committed roster no longer names.
3. It then runs `fipsctl probe <npub>`. **Only a positive probe reports the member as
   `joined`** in `/status` → `fipsAdmission.members[]`. A failed probe is a named
   `fips_admission_probe_failed`; an entry this run added is withdrawn again, so a failed
   handshake never leaves a newly-widened ACL behind.

The VALIDATOR process therefore holds a narrow, explicit grant — never root, never blanket
sudo:

```bash
# the one writable resource: the ACL itself. The grant is a STICKY DIRECTORY plus
# FILE OWNERSHIP, not a group-writable file: the writer is atomic (temp file in the
# same directory, then rename), so it needs write on the DIRECTORY. A 0660 file in a
# 0755 root:root directory fails with EACCES on os.CreateTemp and every admission
# dies (docs/FIPS.md, "Validator-driven admission"; chain/fipsadmission.go:24-38).
chown root:fipsmesh /etc/fips            # group-writable directory ...
chmod 1770 /etc/fips                     # ... with +t: only the owner may replace
chown <validator>:fipsmesh /etc/fips/peers.allow
chmod 0640 /etc/fips/peers.allow
usermod -aG fipsmesh <validator>
# fips.yaml (allow_all / default_decision / enforcement_active), fips.key,
# fips.pub and fips.d/ stay root-only 0600/0700, and fips-firewall is untouched.
# `scripts/fips-acl-privilege-setup.sh --apply` does all of this in one step.
```

The single-purpose root helper the ceremony pre-admission, the promotion and the
revocation go through **ships in this repo** — `scripts/fips-allow-peer`, with
`scripts/sudoers.d/arena-fips` pinning its three argument shapes — and the operator
installs it; nothing installs it for you. Read `scripts/fips-allow-peer` before
installing it: it is a program the validator runs as root, and a sudoers rule is
command-granular, not value-granular. **Never run it by hand to pre-open the ACL for
a joining validator** — that is the hole the ruling removes.

What it **cannot** do with that grant: flip `allow_all`, change `default_decision`, change
`enforcement_active`, write `fips.yaml` / `fips.key` / `fips.d/`, or control the firewall.
Those are operator-only, and every admission is preceded **and** followed by
`fipsctl acl show`; if the mode is not `default_decision=deny` +
`enforcement_active=true` + `allow_all=false`, the write is refused with
`fips_admission_default_deny_violated`.

**Honest residual:** `0660` lets a *compromised* validator append a well-formed npub to this
one file. The committed-state guarantee is a property of the admission code path (a spoofed
request cannot use it), not a sandbox against arbitrary code execution inside the validator:
a sandbox would require removing the npub from the validator entirely, which is not
practical here.

The firewall drop-in (`fips.d/peer-<hex>.nft`) is **operator-owned** for permanent
members: the validator never writes it, and a member admitted by the fact has whatever
ports the operator's drop-in opens. Derive its address with `fipsctl address <npub>`,
never by hand. The ONE case where the validator's helper writes a drop-in is the
pre-admission below, and it writes exactly one port.

### 5.1 The ceremony's port-scoped pre-admission (RULING §10 — Option B)

The membership fact **contains** the ceremony's output, so the ceremony must run before
the fact — and the ceremony dials the peer over the mesh (§9.2). The ruling resolves it
by establishing the transport first and running the real ceremony over it, so a
successful ceremony is itself the proof that FIPS reachability works.

```
pair-announce (relay)              no mesh
pair-request  (relay)              no mesh
pair-accept / pair-request -wait:  TEMPORARY, PORT-SCOPED pre-admission  ◄── this
FROST ceremony over the MESH       its success PROVES the transport
membership fact (1453) commits
the fact PROMOTES the entry to FULL; the timer is cancelled
  — or, if no fact lands, the entry is REVOKED at expiry
```

- **What is opened:** the peer's npub in `peers.allow`, and **only the ceremony port**
  (`-dkg-addr`'s port) in `fips.d/peer-<hex>.nft`. The node's mesh HTTP port (7101)
  stays **closed** to that peer, so `/state`, `/bid` (incl. Cashu `Proofs`), `/status`,
  `/pairs` and `/frost/*` are unreachable during the window.
- **How long:** bounded by `-dkg-deadline` (default 3 min), capped at 10 min. The
  in-process timer revokes at expiry, and so does `arena node` (it reaps
  `<home>/config/fips_preadmissions.json` every 15 s) — a killed ceremony process
  cannot leave a port open.
- **On failure:** revoked immediately, not at the timer.
- **Promotion:** only the committed membership fact. It rewrites the drop-in with the
  full port set **this host itself binds** (mesh HTTP + CometBFT p2p, from this host's
  `-i`), keyed to the peer's source address, and clears the record. The drop-in is
  `(this host, peer source)`-scoped, so the dports are this host's listeners, never the
  promoted member's index slots.
- **What it does NOT do:** no `joined` status (only a probe after the fact sets that), no
  signing authority, no committed state, no entry in `fipsAdmission.members[]` — it shows
  under `fipsAdmission.preAdmissions[]`.
- **Turn it off:** `-preadmit=false`.

Check it during the window and after:

```bash
cat /etc/fips/fips.d/peer-<hex>.nft              # one accept line per open port
curl -s <mesh>/status | jq .fipsAdmission.preAdmissions
```

### 5.2 If `/status` does not show the member joined

**DO NOT RESTART the FIPS daemon to make the ACL take.** The daemon re-reads
`peers.allow` itself within ~2 s. Stop and read the named error, do not pre-open the ACL.
`fipsctl acl show` must say
`default_decision: deny`, `enforcement_active: true`, `allow_all: false`. Then:

```bash
fipsctl acl show | grep -F <joiner-npub>     # did the committed identity land?
fipsctl probe <joiner-npub>                  # why did the handshake not complete?
```

A node that restarts reconciles from its committed snapshot at startup, so a crash between
the write and the probe is retried without the next block. A legacy roster with **no**
committed `fipsNpub` is a no-op — it is not an admission and not an error.

### 5.3 The mesh address table: `-mesh-peers` is keyed by IDENTITY (Item 8)

`arena node` and `arena gateway` both take **`-mesh-peers`**: the mesh listeners of the validator
set, comma-separated. It is the table every FROST round is dialled from, so it must name every
machine that will take part. An entry is one of two forms:

```
<roster pubkey>@<host:port>      addressed BY IDENTITY — use this on a real deployment
<host:port>                      POSITIONAL: slot i is participant i+1 (single host only)
```

- The **roster pubkey** is the validator's 64-hex identity — the same string that appears in
  `params.validators[].pubkey`, in the membership fact and in the admission digest (§7). It is
  **not** the FIPS npub (that is the HOST) and not a CometBFT node id: it is the identity a FROST
  round is signed and checked against.
- **There is no limit on the number of entries.** A cohort of five, eight or sixteen is addressed
  like any other — name every member. (Before Item 8 the flag held exactly four slots, so a fifth
  member could never be reached; that failed as a liveness fault — a round that never aggregates —
  never as a wrong signature.)
- **Order stops mattering.** The round resolves each cohort member by its identity, so the flag
  may be written in any order relative to the cohort's member list. A cohort whose member order
  differs from the flag still reaches the right host.
- **The positional form is the single-host default and is positional by definition.** With no
  flag at all the table is the four loopback listeners `127.0.0.1:7101..7104`, padded to four
  slots — that is a local-development convenience and is unchanged. A flag that names any identity
  is taken **literally**: only the machines you name are dialled.
- **The flag is read at start-up.** The chain-side cohort is picked up with no restart (Item 3,
  all six surfaces), but a machine that is not in `-mesh-peers` cannot be dialled: when you add a
  validator, add its entry on **every** host and restart the node there. **Do it after §8's fact
  has committed**: before that the joiner's identity is on no committed roster, and an entry naming
  it is refused by name until the fact lands (the check is against the chain's identities, not
  against the flag on its own).

**Five machines** (validator *n* listens on its own host at `7100 + n`; the FIPS address is the
host, so it is bracketed if it is IPv6):

```bash
# on EVERY validator host — the same list of ROSTER PUBKEYS, each with its own address
arena node -root /opt/arena/chain -i 5 \
  -mesh-host <this machine's FIPS address> \
  -mesh-peers 4f8a…@[fd00::a]:7101,9c21…@[fd00::b]:7102,77be…@[fd00::c]:7103,0d5f…@[fd00::d]:7104,b3e7…@[fd00::e]:7105 \
  -relay wss://relay.playday.it
```

A five-machine cohort is 5-of-5/3-of-5 or anything the ceremony declares; the flag does not care —
it only has to name all five.

**What you get wrong, and how you find out.** All three failures are **refused by name** — at
start-up, or at the release that needs the address. None of them silently mis-sends a round:

| what you wrote | what happens |
|---|---|
| a malformed entry (`127.0.0.1` with no port, a pubkey that is not 64 hex, two `@`) | `arena node` **exits at start-up**, quoting the entry |
| the same identity twice | refused at start-up, quoting both entries: which address wins is not something you should have to guess |
| an identity that is not on any committed roster (a typo, or a stale row) | the release is refused **before any peer is contacted**: `-mesh-peers entry "…" names identity … which is not on any committed roster of this chain`. Ignoring it is how a misconfiguration becomes a liveness fault |
| a cohort member with **no entry at all** | refused by name: `no mesh address for cohort "cohort-2" participant 5, identity <pubkey>: name it in -mesh-peers as <pubkey>@<host:port>` — it does **not** say "offline" and it does not name a position, because a reachability word hides which machine was never dialled |

That last row is the one to expect while you are still adding machines: the refusal tells you
**which identity** is missing and prints the entry to add.

**One more trap, from the ceremony.** The cohort's member order (the `index` in the membership
fact) fixes the DKG participant ids: the machine at cohort position *i* runs `arena dkg -peer
i:<npub>:<host>`. The **flag** does not have to follow that order — that is the point of keying it
by identity — but the key material must match the cohort position.

---

## 6. The ceremony, and the receipts

**The ceremony must run over the MESH, and the transport has to exist before it.** The
membership fact carries the ceremony's output, so the ceremony comes first — and the
ceremony dials the peer. RULING §10 resolves the circle the only way that also proves the
transport: the accepting side takes a **temporary, port-scoped, time-boxed pre-admission**
for the peer's npub on the ceremony port alone (§5.1), the real ceremony runs over the
mesh, and its success is the evidence that FIPS reachability works. The pre-admission
expires or is revoked on failure, and only the committed fact promotes it to a full entry.

**The pairing flow does this for you:** `arena pair-accept -mint … -dkg-addr <ip:7201>`
and `arena pair-request -wait … -dkg-addr <ip:7201>`. It needs the helper grant in §5.1
and `-preadmit=false` turns it off.

**`arena dkg` (the standalone CLI) does NOT pre-admit anything.** Its peer list is a
command-line flag, and an npub typed on a command line is caller-supplied rather than the
one the acceptor's own node verified on the relay — the defect class the ruling names. Use
the pairing flow for a real join; if you drive `arena dkg` by hand, the mesh must already
be open to every participant by other means, and **do not solve that by pre-opening
`peers.allow`** — that is the hole, not the workaround.

```bash
arena dkg -root /opt/arena/chain -id <n> -cohort cohort-<k> -max <new size> -min <quorum> \
  -peer <id>:<roster npub>:<host:port> … -port 7201 -mesh-host <fips address>
```

`-max` and `-min` are the **new** size and quorum. FROST rejects `min=1`, so a cohort is
2-of-2 or larger. Every participant runs the same command independently; each machine
keeps only its own share (`config/cohorts/<cohort>/frost_key.json`).

`arena-frost` must sit beside `arena` (or `ARENA_FROST` must name it), or the ceremony
cannot sign and the error looks like a network fault. The bootstrap in §1 lays them out
beside each other.

**Receipts are exchanged and verified in code**, not by eye: both sides print the group key,
the spec hash and the transcript, and a disagreement is a **non-zero exit**. Do not proceed
on a non-zero exit, and do not "compare later".

Write down the **group key** and the path to the **public key package**; the fact carries
both (the package is `public_key_package` in the share record).

---

## 7. ROUND 2 — sign the ADMISSION DIGEST (this is the step operators forget)

**An admission costs two signing rounds per validator, and the relay round cannot be
reused.** The approvals collected in §4 sign the **request**: its id and the hash of its
content. The fact's approval set signs the **admission digest**, which covers:

```
{schema, cohortId, members[{pubkey,name,index,consensusPubkey,fipsNpub}] in DECLARED ORDER,
 threshold, max, groupKey, frostPublic, requestId, and — when the fact rotates it — the
 mint bundle}
```

and deliberately **not** `height`/`blockHash` — the approval round is manual and may take
days, so the submitter chooses the anchor afterwards.

Those group-key and `frostPublic` values **do not exist until the ceremony has finished**,
so the two sets are over a **different signature domain**: one is a Nostr event signature
over the event id, the other is a BIP-340 signature over
`SHA-256("arena.membership.approval.v3" ‖ admission JSON)`. Paste the 1456 approvals into
the fact and the chain refuses it with `membership_approval_incomplete: … did not sign this
admission`; `arena joinfact` refuses them earlier, by name
(`join_approval_not_over_admission`), rather than spending a block to find out.

The tag is **versioned**: it is `v3` because the covered byte set gained the optional
**mint bundle** (`mint`, an explicit mint ROTATION) after `fipsNpub`
(`members[].fipsNpub`), which had made it `v2`. Bumping it changed **every** digest, so a
round signed before the bump must be **re-run**. Such a round is refused by name —
`membership_approval_digest_version` (from `arena joinfact`, and from the chain) — rather
than as an opaque signature mismatch, so a mixed-version round says *why* it failed instead
of looking like a corrupted approval.

The submitter writes **one** payload file and distributes **the same bytes** to every
validator. The member list order is part of the digest, so do not reorder it:

```json
{"schema":"arena.membership.v1",
 "cohortId":"cohort-<k>",
 "members":[{"pubkey":"…","name":"v1","index":1}, …],
 "threshold":2, "max":3,
 "groupKey":"02…",
 "frostPublic": { … the ceremony's public key package … },
 "requestId":"<the request id>"}
```

It must contain **no** `approvals`, `height` or `blockHash`; `arena joindigest` refuses a
payload that carries them, because those are chosen at submission and are not part of what
anyone signs.

An optional `mint` object (`{"mintUrl","keysetId","keys","input_fee_ppk"}`) is an explicit
**mint ROTATION**: the chain's committed mint for NEW cohorts becomes that bundle, while
every existing cohort keeps the mint its escrow was admitted under. **Omit it** for a
roster-only fact — its absence is the only encoding of "the mint is unchanged", and a fact
that omitted it can never move the mint. When it is present the URL must be the canonical
form (no trailing slash) and the keyset id and keys must be non-empty, or the fact is
refused by name (`membership_bad_mint`). A rotation needs a FRESH DKG like any other
cohort change (the group key must be new).

On **each** validator:

```bash
# 1. read the digest; it MUST be byte-identical on every host
arena joindigest -payload admission.json

# 2. sign it; write the approval to exchange with the submitter
arena joinsign -payload admission.json \
  -key /opt/arena/chain/v<n>/config/verdict_key.json \
  -out approval-v<n>.json
```

`joindigest` prints the digest and the coverage line. **Compare the digest across hosts
before anyone signs** — if two hosts print different digests, the payload files differ
(usually a reordered member list or a re-serialised `frostPublic`), and the signatures
would be over different bytes.

---

## 8. Submit the membership fact (kind 1453)

Only after §5 is complete on every validator, §6 exited zero, and **the app half (§0) is
live**. By a validator, over the loopback path, carrying the complete round-2 set:

```bash
arena joinfact \
  -payload admission.json \
  -approval approval-v1.json -approval approval-v2.json -approval approval-v3.json \
  -key /opt/arena/chain/v1/config/verdict_key.json \
  -node http://127.0.0.1:7101 \
  -rpc http://127.0.0.1:26657 -rpc http://127.0.0.1:26667 \
  -submit
```

- The anchor is the **parent block**: the block immediately before the one that carries the
  fact. Either pass `-anchor-height`/`-anchor-hash`, or pass `-rpc` and let the CLI read the
  node's tip (the tip *is* that parent). Anything older is refused by name
  (`fact_unanchored`).
- The submission **fans out to every validator's RPC**. CometBFT proposes from the
  proposer's own mempool, so one endpoint is not enough; blocks come on activity plus a
  one-minute heartbeat. **Expect the fact to commit about a minute after the deliberate
  operator action.**
- If a heartbeat block lands between reading the tip and the transaction reaching the
  proposer, the anchor goes stale, the fact is refused, and **the same round-2 approval set
  is simply re-anchored and re-submitted** — the admission digest does not cover the anchor,
  so nothing is signed again. Re-run the command; do not re-run §7.
- The approvals must be one signature from **every** member of the pre-change roster. A
  partial set is refused by name, and the refusal leaves `Params` byte-identical.
- `-node` runs the submit-time binding (`PendingJoin.BindsFact`): the fact must name this
  request **and** admit the joiner that asked. It is not part of the chain's state
  transition — "this node has seen that request" is node-local, and a node-local input in a
  transition is a consensus split — so it is the submitter's job, here, before signing. If
  the request is no longer in the node's retained list, omit `-node` and the CLI says so
  rather than pretending it checked.

---

## 9. Commit → repoint, and the pickup (one transition, no restart)

When the fact commits, the chain, **in that one block**:

1. materialises the pre-change set as the durable cohort `cohort-1` (if it is not already
   there);
2. appends the new cohort, with the fact's group key and public key package;
3. repoints the top-level `Params` fields at it.

There is no second command. The validators then pick the new cohort up **without restart**,
on all six surfaces (signing key, quorum, election roster, mesh roster, the node's own
share, the public key package). A node that is not signing with the new cohort after a
minute is a fault to investigate, not a reason to restart a validator.

Check that you are done:

```bash
arena joinlist -i 1        # the request is GONE
curl -s http://<mesh address>:<httpPort>/state | jq '.params.validators'   # joiner present
curl -s http://<mesh address>:<httpPort>/state | jq '.params.groupKey'    # the key MOVED
# and the OPERATOR SURFACE agrees: /status reports the CURRENT cohort's identity,
# resolved per request the same way the signing path resolves it.
curl -s http://<mesh address>:<httpPort>/status | jq '{groupKey, frostCohort, frostParticipant}'
# groupKey must equal the .params.groupKey above and frostCohort must be the NEW
# cohort id. If it cannot be resolved, /status carries identityError and NO
# groupKey — it never falls back to a startup key.
```

On every validator: `fipsctl acl show | grep -F <joiner-npub>` still answers, and
`fipsctl probe <joiner-npub>` reaches it. On the joiner:
`curl -s http://<joiner mesh address>:<httpPort>/status` — `peers` is the full set and
`height` is climbing: the joiner is signing rounds, not merely running.

---

## 10. What the chain does NOT check (say it out loud before you rely on it)

- **The relay round (1455/1456) is not chain-enforced.** The join kinds never become
  transactions; `decodeTx` refuses them. Only the fact's complete round-2 set is checked by
  the chain, and only the operators check that §4 happened.
- **The FIPS ACL is not consensus.** It is a transport boundary and a firewall. A missing
  entry stops the ceremony; it does not change what the chain accepts.
- **The app half is not in this repo.** The chain's repoint is complete without it; the
  *site's* ability to keep bidding through the repoint is not. That is Item 7's change, and
  it must be live before §8.