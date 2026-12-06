/**
 * Offline fixtures: a valid create/bid/committee-signature triple and a mint
 * keypair, built from real keys with the project's own primitives. No network.
 */

import { secp256k1, schnorr } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { blindMessage, createDLEQProof, pointFromHex } from "@cashu/cashu-ts";
import { finalizeEvent } from "nostr-tools";
import { recomputeOutputs, sigAllDigestHex, xOnly } from "../src/sigall.ts";
import { CohortTable, KIND_PARAMS, resolveBidCohort, type ResolvedCohort } from "../src/params.ts";
import type {
  BidContent,
  CommitteeSignatureContent,
  CreateContent,
  EscrowProof,
  NostrEvent,
  OutcomeTemplate,
  TemplateOutput,
} from "../src/types.ts";
import { KIND_COMMITTEE_SIGNATURE } from "../src/relay.ts";

const KEYSET_ID = "00".padEnd(16, "a");

const randScalar = (): Uint8Array => secp256k1.utils.randomSecretKey();
const compressedPub = (priv: Uint8Array): string => bytesToHex(secp256k1.getPublicKey(priv, true));
const randPoint = (): string => compressedPub(randScalar());

export function p2pkSecret(data: string, tags: string[][], nonce = bytesToHex(randScalar())): string {
  return JSON.stringify(["P2PK", { nonce, data, tags }]);
}

export interface Keys {
  bidderPriv: Uint8Array;
  bidderWallet: string; // compressed
  committeePriv: Uint8Array;
  committeePub: string; // compressed
  committeeXOnly: string;
  validatorPriv: Uint8Array;
  validatorPub: string; // x-only (event signer)
}

export function makeKeys(given: Partial<Keys> = {}): Keys {
  const bidderPriv = given.bidderPriv ?? randScalar();
  const committeePriv = given.committeePriv ?? randScalar();
  const validatorPriv = given.validatorPriv ?? randScalar();
  const committeePub = compressedPub(committeePriv);
  return {
    bidderPriv,
    bidderWallet: compressedPub(bidderPriv),
    committeePriv,
    committeePub,
    committeeXOnly: xOnly(committeePub),
    validatorPriv,
    validatorPub: xOnly(compressedPub(validatorPriv)),
  };
}

export function escrowSecret(keys: Keys, locktime: number, nonce?: string): string {
  return p2pkSecret(
    keys.bidderWallet,
    [
      ["locktime", String(locktime)],
      ["pubkeys", keys.committeePub],
      ["n_sigs", "2"],
      ["refund", keys.bidderWallet],
      ["sigflag", "SIG_ALL"],
    ],
    nonce,
  );
}

export function destinationSecret(recipient: string, nonce = bytesToHex(randScalar())): string {
  return p2pkSecret(recipient, [["sigflag", "SIG_INPUTS"]], nonce);
}

export interface Fixture {
  keys: Keys;
  locktime: number;
  bid: BidContent;
  create: CreateContent;
  committee: CommitteeSignatureContent;
  event: NostrEvent;
  escrowProofs: EscrowProof[];
  settleOutputs: TemplateOutput[];
}

/**
 * Build a settle fixture whose digest and signatures are genuine: recomputed
 * from the committed inputs and outputs with the project's own `sigall`
 * helpers, then signed with the bidder and committee keys.
 */
export function makeSettleFixture(
  overrides: { locktime?: number; splitRecipient?: string; keys?: Partial<Keys>; height?: number; bidId?: string } = {},
): Fixture {
  const keys = makeKeys(overrides.keys ?? {});
  const locktime = overrides.locktime ?? Math.floor(Date.now() / 1000) + 3600;
  const sellerWallet = randPoint();
  const splitRecipient = overrides.splitRecipient;
  const destinations = splitRecipient ? [sellerWallet, splitRecipient] : [sellerWallet, sellerWallet];

  const escrowProofs: EscrowProof[] = [
    { id: KEYSET_ID, amount: 64, secret: escrowSecret(keys, locktime), C: randPoint() },
    { id: KEYSET_ID, amount: 32, secret: escrowSecret(keys, locktime), C: randPoint() },
  ];

  const settleOutputs: TemplateOutput[] = destinations.map((dest, i) => ({
    amount: i === 0 ? 64 : 32,
    id: KEYSET_ID,
    secret: destinationSecret(dest),
    r: bytesToHex(randScalar()),
  }));

  const inputs = escrowProofs.map((p) => ({
    amount: p.amount,
    id: p.id,
    secret: p.secret,
    C: p.C,
  }));
  const blinded = recomputeOutputs(settleOutputs);
  const digest = sigAllDigestHex(inputs, blinded);
  const digestBytes = hexToBytes(digest);

  const bidderSig = bytesToHex(schnorr.sign(digestBytes, keys.bidderPriv));
  const committeeSig = bytesToHex(schnorr.sign(digestBytes, keys.committeePriv));

  const settle: OutcomeTemplate = {
    inputs,
    outputs: settleOutputs,
    digest,
    bidder_signature: bidderSig,
  };
  const refund: OutcomeTemplate = {
    inputs,
    outputs: settleOutputs,
    digest,
    bidder_signature: bidderSig,
  };

  const bid: BidContent = {
    auction: `1440:${keys.validatorPub}:listing-d`,
    amount: 96,
    wallet: keys.bidderWallet,
    name: "bidder",
    proofs: escrowProofs,
    outcome_templates: { settle, refund },
  };
  const create: CreateContent = { sellerWallet };
  if (splitRecipient) {
    create.v4vSplit = [{ role: "v4v", recipientPubkey: splitRecipient, allocationBps: 5000 }];
  }

  const content: CommitteeSignatureContent = {
    schema: "arena.committee_signature.v1",
    bid: overrides.bidId ?? "ab".repeat(32),
    auction: bid.auction,
    outcome: "settle",
    height: overrides.height ?? 100,
    block_hash: "cd".repeat(32),
    app_hash: "ef".repeat(32),
    digest,
    signature: committeeSig,
    inputs: inputs.map((i) => ({ secret: i.secret, C: i.C })),
    outputs: blinded.map((o) => ({ amount: o.amount, B_: o.B_ })),
  };

  return {
    keys,
    locktime,
    bid,
    create,
    committee: content,
    event: committeeEvent(content, keys.validatorPub),
    escrowProofs,
    settleOutputs,
  };
}

/** A kind-1451 Nostr event carrying `content`, signed by `validatorPub`. */
export function committeeEvent(content: CommitteeSignatureContent, validatorPub: string): NostrEvent {
  return {
    id: "00".repeat(32),
    pubkey: validatorPub,
    created_at: Math.floor(Date.now() / 1000),
    kind: KIND_COMMITTEE_SIGNATURE,
    tags: [
      ["bid", content.bid],
      ["auction", content.auction],
      ["outcome", content.outcome],
      ["height", String(content.height)],
      ["hash", content.block_hash],
      ["p", validatorPub],
    ],
    content: JSON.stringify(content),
    sig: "00".repeat(64),
  };
}

// --- kind-1448 params generations (the chain's published cohorts) -----------

/**
 * One chain generation, as the chain publishes it in a kind-1448 params event.
 * `paramsVersion` is the chain's own digest of Params; the facilitator carries
 * it as the cohort's durable identity and does NOT recompute it (it holds no
 * `Params` struct). `prevParamsVersion` is the lineage link Item 7 added.
 */
export interface CohortSpec {
  paramsVersion: string;
  prevParamsVersion: string;
  /** The cohort's FROST group key, compressed or x-only. */
  groupKey: string;
  /** Validator pubkeys (x-only), exactly as the chain's Params.Validators. */
  validators: string[];
  threshold?: number;
  height: number;
  appHash?: string;
  /** Overrides for the negative tests. */
  schema?: string;
  tagHeight?: string;
  tagHash?: string;
  pubkey?: string;
}

/**
 * A real, BIP-340-signed kind-1448 event, shaped exactly like the chain's
 * `BuildParamsEvent` (tags height/hash/p; content carries params_version,
 * prev_params_version, group_key, validators, threshold).
 */
export function paramsEvent(spec: CohortSpec, signerPriv: Uint8Array, createdAt?: number): NostrEvent {
  const appHash = spec.appHash ?? "ee".repeat(32);
  const pubkey = spec.pubkey ?? xOnly(bytesToHex(secp256k1.getPublicKey(signerPriv)));
  const content = {
    schema: spec.schema ?? "arena.params.v1",
    height: spec.height,
    app_hash: appHash,
    params_version: spec.paramsVersion,
    prev_params_version: spec.prevParamsVersion,
    group_key: spec.groupKey,
    mint_url: "https://mint.example.com",
    keyset_id: KEYSET_ID,
    keys: {},
    input_fee_ppk: 0,
    settlement_safety_sec: 600,
    bid_to_consensus_latency_sec: 60,
    min_increment_bps: 200,
    min_window_sec: 60,
    max_window_sec: 86400,
    min_duration_sec: 60,
    max_duration_sec: 2592000,
    max_proofs: 64,
    threshold: spec.threshold ?? 1,
    validators: spec.validators.map((pubkey, index) => ({ pubkey, name: `v${index}`, index: index + 1 })),
  };
  return finalizeEvent(
    {
      kind: KIND_PARAMS,
      created_at: createdAt ?? Math.floor(Date.now() / 1000),
      tags: [
        ["height", spec.tagHeight ?? String(spec.height)],
        ["hash", spec.tagHash ?? appHash],
        ["p", pubkey],
      ],
      content: JSON.stringify(content),
    },
    signerPriv,
  ) as unknown as NostrEvent;
}

/** A compressed committee keypair for a cohort, with its x-only form. */
export function committeeKeypair(priv: Uint8Array = randScalar()): { priv: Uint8Array; pub: string; xonly: string } {
  const pub = compressedPub(priv);
  return { priv, pub, xonly: xOnly(pub) };
}

/** A validator (1451 / 1448 author) keypair. */
export function validatorKeypair(priv: Uint8Array = randScalar()): { priv: Uint8Array; pub: string } {
  return { priv, pub: xOnly(compressedPub(priv)) };
}

/**
 * The one-generation chain a single-cohort deployment has, resolved for the
 * fixture's own escrow — the equivalence case's control.
 */
export function fixtureCohort(f: Fixture): ResolvedCohort {
  const table = new CohortTable([f.keys.validatorPub]);
  const added = table.add(
    paramsEvent(
      {
        paramsVersion: "f1".repeat(32),
        prevParamsVersion: "",
        groupKey: f.keys.committeePub,
        validators: [f.keys.validatorPub],
        height: f.committee.height,
      },
      f.keys.validatorPriv,
    ),
  );
  if (!added.ok) throw new Error(added.reason);
  const resolved = resolveBidCohort({ bid: f.bid, table });
  if (!resolved.ok) throw new Error(resolved.reason);
  return resolved.cohort;
}

export interface MintVector {
  secret: string;
  rHex: string;
  amount: number;
  id: string;
  recipient: string;
  /** keyset public key (compressed hex). */
  keyHex: string;
  /** the blinded message B_ (compressed hex). */
  B_: string;
  /** the mint's blinded signature C_ (compressed hex). */
  C_: string;
  dleq: { e: string; s: string };
}

/**
 * A NUT-12 mint vector: a keyset keypair, a blinded output, its blinded
 * signature `C_ = a·B_`, and a real DLEQ proof. Enough to prove the unblinding
 * math and DLEQ checks against a known vector.
 */
export function makeMintVector(): MintVector {
  const Apriv = randScalar();
  const keyHex = compressedPub(Apriv);
  const aScalar = BigInt("0x" + bytesToHex(Apriv));
  const secret = destinationSecret("02" + "aa".repeat(32));
  const rHex = bytesToHex(randScalar());
  const r = BigInt("0x" + rHex);
  const B_ = bytesToHex(blindMessage(utf8ToBytes(secret), r).B_.toBytes(true));
  const C_ = bytesToHex(pointFromHex(B_).multiply(aScalar).toBytes(true));
  const dleq = createDLEQProof(pointFromHex(B_), Apriv);
  return {
    secret,
    rHex,
    amount: 64,
    id: KEYSET_ID,
    recipient: "02" + "aa".repeat(32),
    keyHex,
    B_,
    C_,
    dleq: { e: bytesToHex(dleq.e), s: bytesToHex(dleq.s) },
  };
}

export { KEYSET_ID };
