# FIPS — the validator mesh and its firewall

Each validator has its **own** FIPS identity (an npub) and whitelists the other
three. Only the FROST port is opened to peers; relay traffic stays ordinary
WebSocket/HTTPS, and there is **no inbound public HTTP** at all. FIPS is both the
mesh transport and the firewall. (Handover §3.1–§3.2.)

## Node and port map

From `chain/node.go`: `httpPort(i) = 7101 + i`, and the per-validator HTTP server
on that port serves the FROST endpoints `/frost/commit` and `/frost/sign`
(`chain/node.go:378-380`).

CometBFT's p2p and RPC listeners bind `127.0.0.1` by default (with each
validator's own port from the table below). They are **configurable per node**:

```bash
arena node -i 1 -p2p-listen <host|host:port> -rpc-listen <host|host:port>
```

A host-only value keeps the validator's own port (`26656+10i` / `26657+10i`); a
`host:port` value is used as given. On separate machines bind the node's
FIPS/private address. `-p2p-listen 0.0.0.0:PORT` is accepted when the host
firewall is the boundary; `-rpc-listen` refuses a wildcard, because CometBFT's
RPC is an HTTP surface and must name one interface. Both are validated by
`validateBindAddr`'s rules and a malformed value is refused by name
(`bad_p2p_listen` / `bad_rpc_listen`).

`arena init -p2p-hosts <h1,h2,...>` writes each `peers.txt` with the named hosts
(positional, one per validator; default `127.0.0.1`), so a validator on another
machine is dialled at its own address. The relay ingest submits to the node's
**own** CometBFT RPC (derived from `-rpc-listen`), and the tx reaches the current
proposer over CometBFT's p2p mempool gossip: **no RPC is opened to peers, and
none should be.** There is no `-rpc-peers` flag. On separate machines the
requirement is that the **p2p mesh is connected** — bind `-p2p-listen` to the
node's FIPS/private address and leave `-rpc-listen` at its loopback default.

**What is still missing:** there is no state-sync or snapshot transfer. A
validator joining an **already-running** chain cannot bootstrap its app state or
block store; the pairing flow's mid-chain joiner still cannot sync. The flags
here make consensus traffic able to cross machines, not a late joiner able to
catch up.

| Validator | `-i` | HTTP / **FROST port** | p2p | RPC |
|---|---|---|---|---|
| Validator 1 | 1 | **7101** | 26656 | 26657 |
| Validator 2 | 2 | **7102** | 26666 | 26667 |
| Validator 3 | 3 | **7103** | 26676 | 26677 |
| Validator 4 | 4 | **7104** | 26686 | 26687 |

The mint listens on `127.0.0.1:3338`. Each validator's internal listener binds
to `-mesh-host` (its FIPS address on a deployed node, `127.0.0.1` on a
single-host run) and carries `/frost/commit`, `/frost/sign` plus the
coordinator-facing read routes (`/state`, `/bid`, `/height`, `/due`, `/status`).
The FIPS ACL is the TRANSPORT boundary on that listener: no route is public. The
`arena-frost.nft` drop-in below opens the listener's port to the other three
validators, which admits the read routes on that port to those peers as well;
they never leave the mesh.

**Since 2026-12-03 the ACL is not the only boundary.** Every `/frost/commit` and
`/frost/sign` request must also carry a **signed envelope** naming the sender's
own roster identity (`chain/meshenvelope.go`; issue A1 of the security
programme). The envelope is BIP-340 signed under the sender's per-validator
verdict key and binds the route, the participant index, the session and the
exact request body. The receiver refuses a request whose identity does not match
the participant index it claims, **by name**, before any policy runs and before
any FROST session is touched.

The distinction matters: **the ACL proves which HOST called; the envelope proves
which VALIDATOR called.** A firewall cannot distinguish one admitted peer from
another, so before this a peer could speak in a round under another validator's
identity, and an honest validator could not prove which peer sent it the bytes
it received. The envelope is what makes a round message attributable — the
prerequisite for any accusation or protest artefact, and why the programme's
"provable" claims now have an implementation behind them.

The settlement coordinator now lives INSIDE the
elected validator node (the smallest `Params.Validators` pubkey): each node
reaches the others' `/frost/commit` and `/frost/sign` on this same listener, and
a deployed node names its peers with `-mesh-peers` — `<roster pubkey>@<host:port>`
per entry, keyed by IDENTITY, any number of entries (default
`127.0.0.1:<httpPort(j)>`, positional, for a single host). The deployed gateway is only the validator
supervisor and starts no HTTP listener at all; ops visibility stays on the
validators' mesh `/status`. (Handover §8.6 / Q2.)

## Per-node configuration shape (handover §3.2)

Two files decide who can reach this node over the mesh:

- `/etc/fips/peers.allow` — one npub per line, the **other** roster members; the
  validator process owns writes to this file (`root:fipsmesh 0660`) and admits
  only identities the committed roster names.
- `/etc/fips/fips.d/arena-frost.nft` — root-owned, operator-controlled `fips0`
  firewall drop-in: accept only the FROST port from the derived mesh addresses,
  default drop:

  ```
  ip6 saddr <derived-peer-1>/128 tcp dport <frost-port> accept
  ip6 saddr <derived-peer-2>/128 tcp dport <frost-port> accept
  ip6 saddr <derived-peer-3>/128 tcp dport <frost-port> accept
  ```

  `<derived>` is the peer's FIPS `NodeAddr` — the first 16 bytes of the SHA-256 of
  its x-only key, rendered `fd…`. **Never hand-compute it**: derive each one with

  ```bash
  fipsctl address <npub>
  ```

## Validator-driven admission (RULING-2026-12-06)

**The ACL is not an operator step.** `peers.allow` is the file the **validator
process** writes after the chain commits a membership fact; the admitted npub is
the one the COMMITTED roster names (`Validators[].fipsNpub`, inside the admission
digest), never one a pairing message supplies. Do not pre-open it (the one bounded
exception is the port-scoped pre-admission below) — `fips-allow-peer` run by hand
for a joining validator admits an identity the chain has not accepted, and stays
the hole the ruling removes.

The narrow grant that works is **sticky-directory plus file ownership** — *not*
group-write on a root-owned file:

```bash
chmod +t /etc/fips                            # sticky: only the OWNER may replace
chown arena:fipsmesh /etc/fips/peers.allow    # the validator's service user
usermod -aG fipsmesh arena
```

**Why `0660` alone is not enough** (adversarial review, 2026-12-07). The writer
is atomic — it creates its temp file in the **same directory** and renames — so
it needs **write on the directory**, not write on the file. A group-writable
`0660` file inside a `0755 root:root` directory fails with `EACCES` on
`os.CreateTemp`: every admission dies. On the author's host the file was in fact
`0644 root:root` and group `fipsmesh` did not exist, so the declared grant did
not exist either. The **sticky bit** is what makes the narrow grant both
sufficient and bounded: under `+t` the owner may replace *its own* file, while
replacing `fips.yaml`, `fips.key` or `fips.d/` is not permitted — those stay
root-owned.

**Granting directory write instead would be a widening, not a convenience.** It
would let a compromised validator replace `fips.yaml` (`allow_all: true`) and
`fips.key` (**impersonation** — every ACL entry written for the old npub
silently stops matching). The sticky form is what keeps the properties below
true.

`/etc/fips/fips.yaml` (which holds `allow_all`, `default_decision` and
`enforcement_active`), `fips.key`, `fips.pub` and `fips.d/` stay root-only
`0600`/`0700`. The validator holds **no sudo rule and no root**, so it cannot
change the ACL mode, rewrite the identity, write the config, or control
`fips-firewall`/nft. Its only writable resource is this one ACL file, and every
write is preceded and followed by `fipsctl acl show`; if the state is not
`default_decision=deny`, `enforcement_active=true`, `allow_all=false`, the
admission is refused with `fips_admission_default_deny_violated` before any
byte changes.

At runtime the validator appends/removes exactly one validated npub per
committed member, then runs `fipsctl probe --json <npub>`. Only a positive probe
marks the member **joined**; a failure is `fips_admission_probe_failed` and the
entry this run added is withdrawn again.

**Read the tool's VERDICT, not its exit code.** `fipsctl probe` exits
**non-zero** for a genuinely reachable peer whose round-trip missed its budget —
the tool's own text says *"overall partial … The endpoint IS reachable: the
session handshake completed end to end … Only the round-trip measurement did not
land inside the budget."* The `--json` form exits `0` and carries
`"overall": "ok" | "partial" | "failed"`; **`ok` and `partial` both mean the
handshake completed**, and only `failed` means the peer is unreachable. Mapping
any non-zero exit to a failure reported a live joiner as *not joined* and then
withdrew the entry — with no retry until a restart — pushing the operator toward
the hand-written mesh edit this whole mechanism exists to remove.

`arena bootstrap` creates the empty ACL; an existing one is never rewritten.

**Honest residual:** group-write means a *compromised* validator can append a
well-formed npub to this one file. The committed-state guarantee is a property
of the admission code path (a spoofed request cannot use it), not a sandbox
against arbitrary code execution inside the validator.

The firewall drop-in (`fips.d/arena-frost.nft`, one `accept` per derived mesh
address, default drop) is **operator-owned** and is not touched by the
validator. Derive addresses with `fipsctl address <npub>`; never hand-compute
them.

## Port-scoped pre-admission for the ceremony (RULING §10 — Option B)

**Why it exists.** The membership fact carries the ceremony's output
(`frostPublic`), so the FROST ceremony must run BEFORE the fact commits, and the
ceremony dials the peer over the mesh — a circle (§9.2 of the ruling). §10 breaks
it the other way round from Option A: **establish the transport first, run the
real ceremony over it, and let success be the evidence.** A ceremony run over the
relay would commit a cohort key for a peer that has never demonstrated it can
reach the mesh at all.

**Why it is safe: port scoping, not ordering.** The ACL grants the **peer**;
the drop-in grants **ports**. So the pre-admission writes the peer's npub to
`peers.allow` and opens **only the ceremony port** (`-dkg-addr`'s port, e.g.
7201) in `fips.d/peer-<x>.nft`. The node's mesh HTTP port (7101) stays **closed**
to that peer, so `/state`, `/bid` (including the Cashu `Proofs`), `/status`,
`/pairs`, `/joins` and `/frost/*` are unreachable from it; only `/dkg/*` on the
ceremony listener is served, and that listener is a separate one
(`runDKGSide` mounts it; `arena node` does not).

**It is not admission.** A pre-admission grants no **joined** status, no signing
authority and no committed state. It is reported in its own `/status` section —
`fipsAdmission.preAdmissions[]` — never in `members[]`. The ceremony endpoints
are identity-checked independently (`dkgAuth` in `dkgservice.go` requires a
signed envelope: being able to reach the port is not an identity).

**It is bounded, three ways.**

- **Window.** Bounded by `-dkg-deadline` (default 3 min), hard-capped at 10 min.
  On expiry the entry is revoked, by the in-process timer **and** by the node's
  reaper, which reads `<home>/config/fips_preadmissions.json` — so a ceremony
  process that is killed still cannot leave a port open.
- **Failure.** A ceremony that does not complete revokes immediately, not at the
  timer: `arena pair-accept` / `arena pair-request -wait` revoke on any error
  path of the ceremony.
- **Promotion.** When the committed membership fact lands, the committed roster's
  member is seen by `Reconcile` with a pre-admission record, and the entry is
  promoted to the **full** port set — but the ports opened are **this host's own
  listeners** (mesh HTTP + CometBFT p2p), derived from **this host's** validator
  index (`-i`), keyed to the peer's derived source address. The drop-in is
  `(this host, peer source)`-scoped, so the dports must be what this host binds;
  the promoted member's index names the *peer's* slots and would open ports this
  host does not listen on. Nothing else promotes: not a pairing request, not a
  flag.

**The privilege.** The validator is not root and does not write `fips.d/` itself.
It runs ONE single-purpose helper, with the npub validated by the helper's own
`fipsctl address` call and ports restricted to 1..65535 integers:

```
# /etc/sudoers.d/arena-fips
arena ALL=(root) NOPASSWD: /usr/local/sbin/fips-allow-peer *
```

The exact commands are `sudo -n /usr/local/sbin/fips-allow-peer <npub> <port>`
(pre-admission), `... <npub> <p1> <p2>` (promotion) and `... --revoke <npub>`
(revocation / expiry). Truthfully: a sudoers rule is **command-granular, not
argument-granular**, so a *compromised* validator could call that one helper with
a different npub or port. The committed-state guarantee is a property of the code
path, not a sandbox — and the alternative (making `fips.d/` group-writable) would
be strictly worse, because it would let the validator write any firewall rule.
Either way the helper cannot reach `fips.yaml`, `fips.key`, `fips.nft` or the ACL
**mode**.

**Disable it** with `-preadmit=false` on `pair-accept` / `pair-request`. The
mechanism is off in library callers (the zero option value), so nothing shells out
unless the CLI asks.

**Check it:**

```bash
cat /etc/fips/fips.d/peer-<x>.nft            # the ports open to that peer, and nothing else
grep -F <npub> /etc/fips/peers.allow        # the ACL line
curl -s <mesh>/status | jq .fipsAdmission.preAdmissions
```

## Verify the loaded state, not the file

The daemon re-reads `peers.allow` itself within ~2 s; `systemctl reload fips` is
**not applicable** on this unit (no `ExecReload`), so its failure does not mean the
ACL did not load.

```bash
fipsctl acl show                     # allow_all=false, default_decision=deny, enforcement_active=true
fipsctl acl show | grep -F <npub>    # allow_entries must include the committed peer
fipsctl probe <npub>                 # the handshake/join confirmation
curl -s <mesh>/status | jq .fipsAdmission   # members[]: admitted / joined, and a named error
```

If `fipsctl acl show` does not move, stop and read the node's named error — do not
restart the daemon, and above all do not pre-open the ACL to "unblock" it.
