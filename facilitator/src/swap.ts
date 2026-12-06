/**
 * Assemble and execute the mint swap (contract §4).
 *
 * Everything the facilitator needs is public: the create (the auction's
 * committed seller key and split), the bid (the escrow proofs and the
 * bidder's pre-signed template), and the committee signature. It verifies all
 * of it locally FIRST — the bidder's and the committee's signatures on the
 * reconstructed digest, and the outputs' destinations — and refuses, with a
 * named reason, on any mismatch. It never improvises an output.
 */

import { hexToBytes } from "@noble/hashes/utils.js";
import {
  parseP2PK,
  recomputeOutputs,
  schnorrVerifyDigest,
  sigAllDigestHex,
  xOnly,
} from "./sigall.ts";
import type {
  BidContent,
  BlindedOutput,
  CommitteeSignatureContent,
  CreateContent,
  MintBlindSignature,
  SwapInputProof,
  SwapRequestBody,
  TemplateOutput,
} from "./types.ts";
import type { ResolvedCohort } from "./params.ts";

export interface SwapPlan {
  outcome: "settle" | "refund";
  /** The escrow lock's locktime (the settlement window's end). */
  locktime: number;
  /** The layout-B digest both signatures cover. */
  digest: string;
  bidderSignature: string;
  committeeSignature: string;
  /** Inputs with the witness on index 0 only. */
  inputs: SwapInputProof[];
  /** Blinded outputs, in committed template order. */
  outputs: BlindedOutput[];
  /** Per-output opening (secret + r) needed to unblind the mint's response. */
  openings: TemplateOutput[];
  /** Per-output committed destination (compressed), for the local check. */
  recipients: string[];
}

export type PlanResult = { ok: true; plan: SwapPlan } | { ok: false; reason: string };

const refuse = (reason: string): PlanResult => ({ ok: false, reason });

function sameHex(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/**
 * Verify the escrow lock is the one 2-of-2 SIG_ALL shape the contract names:
 * `data` = the bidder, `pubkeys` = the committee, `n_sigs` = 2, `sigflag`
 * SIG_ALL, and a positive `locktime`. Signer set = [data] ∪ tags.pubkeys
 * (contract amendment), so the bidder key is `data` and the committee key is
 * the resolved COHORT's group key — the same key the 1451 is verified under.
 */
function checkEscrowLock(
  first: { secret: string } | undefined,
  bidderWallet: string,
  cohort: ResolvedCohort,
  proofs: { secret: string }[],
): { locktime: number } | { reason: string } {
  if (!first) return { reason: "bid has no escrow proofs" };
  const lock = parseP2PK(first.secret);
  if (!lock) return { reason: "escrow secret is not a strict P2PK condition" };
  if (lock.sigflag !== "SIG_ALL") return { reason: "escrow lock is not SIG_ALL" };
  if (lock.nSigs !== 2) return { reason: `escrow lock needs exactly 2 signatures, has ${lock.nSigs}` };
  if (lock.locktime <= 0) return { reason: "escrow lock has no locktime" };
  if (lock.pubkeys.length !== 1) return { reason: "escrow lock must name exactly one committee key" };
  if (!sameHex(xOnly(lock.data), xOnly(bidderWallet))) {
    return { reason: "escrow lock data is not the bidder wallet key" };
  }
  if (!sameHex(xOnly(lock.pubkeys[0] as string), xOnly(cohort.groupKey))) {
    return {
      reason: `escrow lock pubkeys ${xOnly(lock.pubkeys[0] as string)} is not cohort ${cohort.paramsVersion}'s group key ${cohort.groupKey}`,
    };
  }
  if (!lock.refund.some((r) => sameHex(xOnly(r), xOnly(bidderWallet)))) {
    return { reason: "escrow lock refund is not the bidder" };
  }
  for (let i = 1; i < proofs.length; i++) {
    const l = parseP2PK(proofs[i]!.secret);
    if (!l) return { reason: `escrow proof ${i} is not a strict P2PK condition` };
    if (l.data !== lock.data || l.tagsJson !== lock.tagsJson) {
      return { reason: `escrow proof ${i} does not share the first proof's condition` };
    }
  }
  return { locktime: lock.locktime };
}

/**
 * The set of keys a committed template output may pay for this outcome. A
 * refund pays the bidder; a plain settle pays the seller; a split settle pays
 * any of the seller or a committed V4V row's recipient. Each template output's
 * own P2PK secret names its lock and carries its own blinding factor, so no
 * denomination splitter is needed — the courier only checks the lock is one of
 * the committed destinations (contract §5).
 */
function allowedDestinations(
  bid: BidContent,
  create: CreateContent,
  outcome: "settle" | "refund",
): { allowed: string[] } | { reason: string } {
  if (outcome === "refund") {
    if (!bid.wallet) return { reason: "bid committed no wallet spend key" };
    return { allowed: [bid.wallet] };
  }
  if (!create.sellerWallet) return { reason: "auction committed no seller payout key" };
  const allowed = [create.sellerWallet];
  for (const row of create.v4vSplit ?? []) {
    if (!row.recipientPubkey) return { reason: "committed V4V split row names no recipient" };
    allowed.push(row.recipientPubkey);
  }
  return { allowed };
}

/**
 * Verify a committee signature and its committed template against the create
 * and bid, and produce the exact swap plan — or a named refusal. No network.
 *
 * `cohort` is the RESOLVED cohort of the bid's escrow (see `params.ts`); the
 * same key verifies the aggregate here and in `verifyCommitteeSignature`, and
 * the escrow lock is re-checked against it, so a signature can only ever settle
 * the escrow that was locked to its own cohort.
 */
export function planSwap(args: {
  committee: CommitteeSignatureContent;
  bid: BidContent;
  create: CreateContent;
  cohort: ResolvedCohort;
}): PlanResult {
  const { committee, bid, create, cohort } = args;
  const outcome = committee.outcome;

  const templates = bid.outcome_templates;
  if (!templates) return refuse("bid publishes no outcome templates");
  const template = outcome === "settle" ? templates.settle : templates.refund;
  if (!template) return refuse(`bid has no ${outcome} template`);

  if (template.digest && !sameHex(template.digest, committee.digest)) {
    return refuse("committee digest does not match the committed template digest");
  }

  const proofs = bid.proofs;
  if (proofs.length === 0) return refuse("bid has no escrow proofs");
  const inputs = committee.inputs;
  if (inputs.length !== proofs.length || inputs.length !== template.inputs.length) {
    return refuse("committee inputs, bid proofs and template inputs differ in count");
  }

  const lock = checkEscrowLock(proofs[0], bid.wallet, cohort, proofs);
  if ("reason" in lock) return refuse(lock.reason);

  // Inputs: the same escrow, in committed order, agreed by all three sources.
  const swapInputs: SwapInputProof[] = [];
  for (let i = 0; i < proofs.length; i++) {
    const p = proofs[i]!;
    const ci = inputs[i]!;
    const ti = template.inputs[i]!;
    if (!sameHex(p.secret, ci.secret) || p.C !== ci.C) {
      return refuse(`committee input ${i} is not the committed escrow proof`);
    }
    if (!sameHex(p.secret, ti.secret) || p.C !== ti.C || p.amount !== ti.amount || p.id !== ti.id) {
      return refuse(`template input ${i} is not the committed escrow proof`);
    }
    swapInputs.push({ amount: p.amount, id: p.id, secret: p.secret, C: p.C });
  }

  // Outputs: recompute B_ from the committed openings; the committee's outputs
  // and the template's must both match, in order.
  const recomputed = recomputeOutputs(template.outputs);
  if (committee.outputs.length !== template.outputs.length) {
    return refuse("committee outputs and template outputs differ in count");
  }
  const blinded: BlindedOutput[] = [];
  for (let j = 0; j < template.outputs.length; j++) {
    const out = template.outputs[j]!;
    const co = committee.outputs[j]!;
    const b = recomputed[j]!;
    if (co.amount !== out.amount || co.B_ !== b.B_) {
      return refuse(`committee output ${j} does not match the committed template output`);
    }
    if (!out.id) return refuse(`template output ${j} names no keyset`);
    blinded.push({ amount: out.amount, id: out.id, B_: b.B_ });
  }

  // Digest: recompute and require both signatures to cover it.
  const digest = sigAllDigestHex(committee.inputs, committee.outputs);
  if (digest !== committee.digest) return refuse("digest does not recompute from the committee inputs and outputs");

  const firstLock = parseP2PK(proofs[0]!.secret)!;
  const digestBytes = hexToBytes(digest);
  if (!schnorrVerifyDigest(digestBytes, firstLock.data, template.bidder_signature)) {
    return refuse("bidder signature does not verify on the reconstructed digest");
  }
  if (!schnorrVerifyDigest(digestBytes, cohort.groupKey, committee.signature)) {
    return refuse(`committee signature does not verify on the reconstructed digest under cohort ${cohort.paramsVersion}'s key`);
  }

  // Destinations: every output locks to one of the committed destinations. The
  // plan keeps each output's own lock so `settle.ts` still checks the unblinded
  // receipt against it; no single key per index is assumed.
  const allowed = allowedDestinations(bid, create, outcome);
  if ("reason" in allowed) return refuse(allowed.reason);
  if (allowed.allowed.length === 0) return refuse("no committed destination is allowed for this outcome");
  const allowedXOnly = new Set(allowed.allowed.map(xOnly));
  const recipients: string[] = [];
  for (let j = 0; j < template.outputs.length; j++) {
    const lock = parseP2PK(template.outputs[j]!.secret);
    if (!lock) return refuse(`template output ${j} is not a plain P2PK condition`);
    if (!allowedXOnly.has(xOnly(lock.data))) {
      return refuse(`template output ${j} is not locked to an allowed committed destination`);
    }
    recipients.push(lock.data);
  }

  // The witness rides on inputs[0] only (contract §4): bidder first, committee second.
  const witness = JSON.stringify({
    signatures: [template.bidder_signature, committee.signature],
  });
  const inputsWithWitness: SwapInputProof[] = swapInputs.map((inp, i) =>
    i === 0 ? { ...inp, witness } : inp,
  );

  return {
    ok: true,
    plan: {
      outcome,
      locktime: lock.locktime,
      digest,
      bidderSignature: template.bidder_signature,
      committeeSignature: committee.signature,
      inputs: inputsWithWitness,
      outputs: blinded,
      openings: template.outputs,
      recipients,
    },
  };
}

/** The exact `/v1/swap` request body for a plan (contract §4). */
export function buildSwapBody(plan: SwapPlan): SwapRequestBody {
  return { inputs: plan.inputs, outputs: plan.outputs };
}

export interface MatchedSignature {
  /** Index into the requested output list. */
  index: number;
  signature: MintBlindSignature;
}

/**
 * Match the mint's returned signatures to the requested outputs by
 * `(amount, id)` — NEVER by position (contract §4: the mint may return fewer,
 * or reorder). `tieBreak` disambiguates two requested outputs that share an
 * `(amount, id)`, typically by verifying the DLEQ against the candidate B_.
 */
export function matchSignatures(
  requested: BlindedOutput[],
  response: MintBlindSignature[],
  tieBreak?: (index: number, sig: MintBlindSignature) => boolean,
): MatchedSignature[] {
  const used = new Set<number>();
  const matched: MatchedSignature[] = [];
  for (const sig of response) {
    const candidates: number[] = [];
    for (let i = 0; i < requested.length; i++) {
      if (used.has(i)) continue;
      const r = requested[i]!;
      if (r.amount === sig.amount && r.id === sig.id) candidates.push(i);
    }
    if (candidates.length === 0) continue;
    let pick = candidates[0]!;
    if (candidates.length > 1 && tieBreak) {
      const verified = candidates.find((i) => tieBreak(i, sig));
      if (verified !== undefined) pick = verified;
    }
    used.add(pick);
    matched.push({ index: pick, signature: sig });
  }
  return matched;
}
