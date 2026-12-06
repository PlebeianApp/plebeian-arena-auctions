/**
 * The facilitator's committee-key resolution: which COHORT a kind-1451 belongs
 * to, and therefore which key verifies it.
 *
 * The one property under test: the key comes from the chain's own published
 * generations (kind 1448), resolved for the cohort the escrow was locked under
 * — never from config, and never from anything the 1451's author chooses.
 */

import { describe, expect, it } from "vitest";
import { schnorr } from "@noble/curves/secp256k1.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { CohortTable, escrowCommitteeKey, resolveBidCohort } from "../src/params.ts";
import { verifyCommitteeForBid, verifyCommitteeSignature } from "../src/relay.ts";
import { schnorrVerifyDigest, xOnly } from "../src/sigall.ts";
import {
  committeeEvent,
  committeeKeypair,
  makeSettleFixture,
  paramsEvent,
  validatorKeypair,
  type CohortSpec,
  type Fixture,
} from "./fixtures.ts";

const P1 = "11".repeat(32);
const P2 = "22".repeat(32);

interface Chain {
  table: CohortTable;
  /** cohort-1: the older generation. */
  a: ReturnType<typeof committeeKeypair>;
  /** cohort-2: the repointed generation. */
  b: ReturnType<typeof committeeKeypair>;
  validator: ReturnType<typeof validatorKeypair>;
  g1: CohortSpec;
  g2: CohortSpec;
  addG1(): void;
  addG2(): void;
}

/** A two-generation chain, both generations signed by a roster validator. */
function chain(): Chain {
  const a = committeeKeypair();
  const b = committeeKeypair();
  const validator = validatorKeypair();
  const g1: CohortSpec = {
    paramsVersion: P1,
    prevParamsVersion: "",
    groupKey: a.pub,
    validators: [validator.pub],
    threshold: 1,
    height: 100,
    appHash: "aa".repeat(32),
  };
  const g2: CohortSpec = {
    paramsVersion: P2,
    prevParamsVersion: P1,
    groupKey: b.pub,
    validators: [validator.pub],
    threshold: 1,
    height: 200,
    appHash: "bb".repeat(32),
  };
  const table = new CohortTable([validator.pub]);
  return {
    table,
    a,
    b,
    validator,
    g1,
    g2,
    addG1: () => {
      const r = table.add(paramsEvent(g1, validator.priv));
      if (!r.ok) throw new Error(r.reason);
    },
    addG2: () => {
      const r = table.add(paramsEvent(g2, validator.priv, Math.floor(Date.now() / 1000) + 1));
      if (!r.ok) throw new Error(r.reason);
    },
  };
}

/** A fixture escrowed under `committeePriv`, naming `bidId`, at `height`. */
function escrowedUnder(
  c: Chain,
  committeePriv: Uint8Array,
  opts: { bidId: string; height: number; validatorPriv?: Uint8Array },
): Fixture {
  return makeSettleFixture({
    bidId: opts.bidId,
    height: opts.height,
    keys: { committeePriv, validatorPriv: opts.validatorPriv ?? c.validator.priv },
  });
}

const sign = (digestHex: string, priv: Uint8Array): string =>
  Buffer.from(schnorr.sign(hexToBytes(digestHex), priv)).toString("hex");

describe("escrowCommitteeKey (the money's own record of its cohort)", () => {
  it("reads the committee key from the escrow's P2PK pubkeys tag", () => {
    const c = chain();
    const f = escrowedUnder(c, c.a.priv, { bidId: "01".repeat(32), height: 100 });
    expect(escrowCommitteeKey(f.bid.proofs)).toBe(c.a.xonly);
  });

  it("refuses a bid whose escrow names two committee keys", () => {
    const c = chain();
    const f = escrowedUnder(c, c.a.priv, { bidId: "02".repeat(32), height: 100 });
    const bid = structuredClone(f.bid);
    bid.proofs[0]!.secret = JSON.stringify([
      "P2PK",
      {
        nonce: bid.proofs[0]!.secret.match(/"nonce":"([0-9a-f]+)"/)![1],
        data: bid.wallet,
        tags: [
          ["locktime", "9999999999"],
          ["pubkeys", c.a.pub, c.b.pub],
          ["n_sigs", "2"],
          ["refund", bid.wallet],
          ["sigflag", "SIG_ALL"],
        ],
      },
    ]);
    const r = resolveBidCohort({ bid, table: c.table });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe("committee_cohort_unresolved");
      expect(r.reason).toContain("exactly one");
    }
  });
});

// ---------------------------------------------------------------------------
// ACCEPTANCE 1 — an older cohort verifies under ITS key and not the current
// one; a current cohort verifies under the current one and not the older.
// ---------------------------------------------------------------------------
describe("acceptance 1: per-cohort verification keys", () => {
  it("verifies an old-cohort signature under the old cohort's key and NOT the current key", () => {
    const c = chain();
    c.addG1();
    c.addG2(); // the chain has repointed; the old escrow must still resolve
    const f = escrowedUnder(c, c.a.priv, { bidId: "11".repeat(32), height: 150 });

    const resolved = resolveBidCohort({ bid: f.bid, table: c.table });
    expect(resolved.ok).toBe(true);
    if (!resolved.ok) return;
    expect(resolved.cohort.paramsVersion).toBe(P1);
    expect(resolved.cohort.groupKey).toBe(c.a.xonly);

    // The verifier accepts it under the cohort the escrow names...
    const v = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table });
    expect(v.ok).toBe(true);
    if (v.ok) expect(v.value.cohort.paramsVersion).toBe(P1);

    // ...and the SAME signature does NOT verify under the current cohort's key.
    expect(schnorrVerifyDigest(hexToBytes(f.committee.digest), c.b.xonly, f.committee.signature)).toBe(false);
    expect(schnorrVerifyDigest(hexToBytes(f.committee.digest), c.a.xonly, f.committee.signature)).toBe(true);

    // The real verifier, handed the CURRENT cohort, refuses the old signature.
    const currentBid = escrowedUnder(c, c.b.priv, { bidId: "12".repeat(32), height: 250 });
    const current = resolveBidCohort({ bid: currentBid.bid, table: c.table });
    expect(current.ok).toBe(true);
    if (!current.ok) return;
    const wrongKey = verifyCommitteeSignature(f.event, { cohort: current.cohort });
    expect(wrongKey.ok).toBe(false);
    if (!wrongKey.ok) expect(wrongKey.reason).toMatch(/does not verify/);
  });

  it("verifies a current-cohort signature under the current key and refuses an old-cohort one", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const f = escrowedUnder(c, c.b.priv, { bidId: "13".repeat(32), height: 250 });

    const v = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table });
    expect(v.ok).toBe(true);
    if (v.ok) expect(v.value.cohort.paramsVersion).toBe(P2);
    expect(schnorrVerifyDigest(hexToBytes(f.committee.digest), c.a.xonly, f.committee.signature)).toBe(false);

    // Same bid and digest, but signed by the OLD cohort: cryptographically a
    // valid signature, and refused because it is not cohort-2's key.
    const oldSigned = { ...f.committee, signature: sign(f.committee.digest, c.a.priv) };
    expect(schnorrVerifyDigest(hexToBytes(f.committee.digest), c.a.xonly, oldSigned.signature)).toBe(true);
    const refused = verifyCommitteeForBid(committeeEvent(oldSigned, c.validator.pub), {
      bid: f.bid,
      cohorts: c.table,
    });
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.reason).toMatch(/does not verify/);
      expect(refused.reason).toContain(P2); // names the cohort it was checked against
    }
  });
});

// ---------------------------------------------------------------------------
// ACCEPTANCE 2 — a repoint is followed with no config edit and no restart.
// ---------------------------------------------------------------------------
describe("acceptance 2: a repoint is followed from the chain alone", () => {
  it("resolves a new-cohort escrow only after the repoint's 1448 arrives, on the SAME table", () => {
    const c = chain();
    c.addG1();
    const f = escrowedUnder(c, c.b.priv, { bidId: "21".repeat(32), height: 250 });

    const before = resolveBidCohort({ bid: f.bid, table: c.table });
    expect(before.ok).toBe(false);
    if (!before.ok) {
      // Held by name, not silently dropped and never fallen back.
      expect(before.code).toBe("committee_cohort_unresolved");
      expect(before.reason).toContain(c.b.xonly);
    }

    c.addG2(); // the operator edits nothing; the chain publishes a successor

    const after = resolveBidCohort({ bid: f.bid, table: c.table });
    expect(after.ok).toBe(true);
    if (after.ok) {
      expect(after.cohort.paramsVersion).toBe(P2);
      expect(after.cohort.prevParamsVersion).toBe(P1);
    }
    expect(verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table }).ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// ACCEPTANCE 3 — an unresolvable cohort is refused BY NAME.
// ---------------------------------------------------------------------------
describe("acceptance 3: an unresolvable cohort is refused by name", () => {
  it("names the refusal, the bid and the escrow key — and verifies nothing", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const rogue = committeeKeypair();
    const f = escrowedUnder(c, rogue.priv, { bidId: "31".repeat(32), height: 150 });

    const v = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table });
    expect(v.ok).toBe(false);
    if (v.ok) return;
    expect(v.code).toBe("committee_cohort_unresolved");
    expect(v.reason.startsWith("committee_cohort_unresolved:")).toBe(true);
    expect(v.reason).toContain(f.committee.bid);
    expect(v.reason).toContain(rogue.xonly);
    expect(v.reason).toContain(P1); // lists the generations it did hold
    expect(v.reason).toContain(P2);
  });

  it("names the cohort and the bid when the pin and the escrow's cohort disagree", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const f = escrowedUnder(c, c.b.priv, { bidId: "32".repeat(32), height: 250 });
    const v = verifyCommitteeForBid(f.event, {
      bid: f.bid,
      cohorts: c.table,
      pin: c.a.xonly,
    });
    expect(v.ok).toBe(false);
    if (v.ok) return;
    expect(v.code).toBe("committee_pin_mismatch");
    expect(v.reason).toContain(f.committee.bid);
    expect(v.reason).toContain(P2);
    expect(v.reason).toContain(c.a.xonly);
  });
});

// ---------------------------------------------------------------------------
// ACCEPTANCE 4 — the static config cannot authorise a key the chain never
// committed. Proved by constructing exactly that attack.
// ---------------------------------------------------------------------------
describe("acceptance 4: config cannot authorise an uncommitted key", () => {
  it("refuses a perfectly valid signature by a key the chain never published, even when config pins it", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const rogue = committeeKeypair();
    const f = escrowedUnder(c, rogue.priv, { bidId: "41".repeat(32), height: 250 });

    // The attack is real: the signature genuinely verifies under the pinned key.
    expect(schnorrVerifyDigest(hexToBytes(f.committee.digest), rogue.xonly, f.committee.signature)).toBe(true);

    // 1) With the pin set to that key, the old code would have accepted it.
    const pinned = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table, pin: rogue.xonly });
    expect(pinned.ok).toBe(false);
    if (!pinned.ok) {
      expect(pinned.code).toBe("committee_pin_not_committed");
      expect(pinned.reason).toContain(rogue.xonly);
      expect(pinned.reason).toContain("names no cohort");
    }

    // 2) Without a pin, it is unresolved — never accepted by accident.
    const unpinned = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table });
    expect(unpinned.ok).toBe(false);
    if (!unpinned.ok) expect(unpinned.code).toBe("committee_cohort_unresolved");

    // 3) The ONLY thing that changes the answer is the chain committing the key.
    const committed = new CohortTable([c.validator.pub]);
    const add1 = committed.add(paramsEvent(c.g1, c.validator.priv));
    expect(add1.ok).toBe(true);
    const gRogue: CohortSpec = {
      paramsVersion: "44".repeat(32),
      prevParamsVersion: P1,
      groupKey: rogue.pub,
      validators: [c.validator.pub],
      height: 300,
      appHash: "cc".repeat(32),
    };
    const add2 = committed.add(paramsEvent(gRogue, c.validator.priv, Math.floor(Date.now() / 1000) + 2));
    expect(add2.ok).toBe(true);
    expect(verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: committed }).ok).toBe(true);
  });

  it("a pin equal to a committed key cannot widen acceptance to another committed cohort", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const f = escrowedUnder(c, c.b.priv, { bidId: "42".repeat(32), height: 250 });
    const v = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table, pin: c.a.xonly });
    expect(v.ok).toBe(false);
    if (!v.ok) expect(v.code).toBe("committee_pin_mismatch");
  });
});

// ---------------------------------------------------------------------------
// ACCEPTANCE 5 — equivalence on a single-cohort chain.
// ---------------------------------------------------------------------------
describe("acceptance 5: a single-cohort chain behaves as before", () => {
  it("resolves to exactly the key the static config used to hold, and keeps the same accept/refuse", () => {
    const c = chain();
    c.addG1();
    const f = escrowedUnder(c, c.a.priv, { bidId: "51".repeat(32), height: 100 });

    // The old config value: the FROST group key, x-only.
    const staticKey = xOnly(c.a.pub);
    const resolved = resolveBidCohort({ bid: f.bid, table: c.table });
    expect(resolved.ok).toBe(true);
    if (!resolved.ok) return;
    expect(resolved.cohort.groupKey).toBe(staticKey);

    // Accepted, under the identical key the old path used.
    const v = verifyCommitteeForBid(f.event, { bid: f.bid, cohorts: c.table });
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(schnorrVerifyDigest(hexToBytes(v.value.content.digest), staticKey, v.value.content.signature)).toBe(true);
      expect(v.value.anchor).toEqual({ height: 100, blockHash: f.committee.block_hash });
    }

    // The old refusal still refuses: the 1451 author is outside the roster.
    const outsider = validatorKeypair();
    const r = verifyCommitteeForBid(committeeEvent(f.committee, outsider.pub), { bid: f.bid, cohorts: c.table });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/roster/);
  });
});

// ---------------------------------------------------------------------------
// The table's own gate: only validator-signed, anchored, lineage-linked
// generations enter it.
// ---------------------------------------------------------------------------
describe("the cohort table only holds generations the chain published", () => {
  it("refuses a params event whose content was edited after signing", () => {
    const c = chain();
    const ev = paramsEvent(c.g1, c.validator.priv);
    const tampered = { ...ev, content: ev.content.replace(/"group_key":"[0-9a-f]+"/, `"group_key":"02${"77".repeat(32)}"`) };
    const raw = { ...tampered, id: ev.id, sig: ev.sig };
    const r = c.table.add(raw);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("params_bad_signature");
    expect(c.table.size).toBe(0);
  });

  it("refuses a params event from outside the chain roster", () => {
    const c = chain();
    const stranger = validatorKeypair();
    const r = c.table.add(paramsEvent(c.g1, stranger.priv));
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe("params_signer_not_in_chain_roster");
      expect(r.reason).toContain(stranger.pub);
    }
    expect(c.table.size).toBe(0);
  });

  it("refuses a params event whose height tag disagrees with its content", () => {
    const c = chain();
    const r = c.table.add(paramsEvent({ ...c.g1, tagHeight: "999" }, c.validator.priv));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("params_unanchored");
    expect(c.table.size).toBe(0);
  });

  it("holds a successor until its predecessor arrives, then links it", () => {
    const c = chain();
    const held = c.table.add(paramsEvent(c.g2, c.validator.priv, Math.floor(Date.now() / 1000) + 1));
    expect(held.ok).toBe(false);
    if (!held.ok) {
      expect(held.code).toBe("params_unlinked");
      expect(held.reason).toContain(P1);
    }
    expect(c.table.size).toBe(0);

    const root = c.table.add(paramsEvent(c.g1, c.validator.priv));
    expect(root.ok).toBe(true);
    // The held successor is promoted on the predecessor's arrival.
    expect(c.table.size).toBe(2);
    expect(c.table.byParamsVersion(P2)?.prevParamsVersion).toBe(P1);
  });

  it("refuses a generation that forks the lineage of a version already held", () => {
    const c = chain();
    c.addG1();
    c.addG2();
    const forked = paramsEvent({ ...c.g2, prevParamsVersion: "33".repeat(32) }, c.validator.priv);
    const r = c.table.add(forked);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("params_lineage_conflict");
    // The held generation is untouched: the fork changed nothing.
    expect(c.table.byParamsVersion(P2)?.prevParamsVersion).toBe(P1);
  });

  it("refuses a params event of the wrong kind or schema", () => {
    const c = chain();
    const wrongKind = c.table.add({ ...paramsEvent(c.g1, c.validator.priv), kind: 1447 });
    expect(wrongKind.ok).toBe(false);
    if (!wrongKind.ok) expect(wrongKind.code).toBe("params_wrong_kind");
    const badSchema = c.table.add(paramsEvent({ ...c.g1, schema: "arena.params.v9" }, c.validator.priv));
    expect(badSchema.ok).toBe(false);
    if (!badSchema.ok) expect(badSchema.code).toBe("params_bad_schema");
  });
});