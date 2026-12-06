/**
 * The chain's kind-1448 params generations — the facilitator's ONLY source of
 * a committee verification key.
 *
 * WHY HERE AND NOT CONFIG. A FROST group key belongs to a COHORT, and a cohort
 * is a generation of the chain's committed `Params`. The chain keeps every
 * superseded cohort so its escrows stay signable indefinitely
 * (`chain/app.go` `ResolveBidCohort`), and it PUBLISHES each generation in a
 * kind-1448 params event that carries `params_version` (the digest of `Params`
 * — the cohort's durable identity) and, since Item 7, `prev_params_version`
 * (the lineage link that lets a reader walk back to an older generation).
 * A single static config key is therefore stale the moment membership moves:
 * it drops every correct old-cohort signature and cannot carry a new one.
 *
 * WHERE THE COHORT OF A BID COMES FROM. Not from the 1451 (it carries no
 * cohort field), and not from config. It is the escrow's own `pubkeys` P2PK tag:
 * the chain pinned that tag to the committed committee key when it ADMITTED the
 * bid (`chain/sigall.go` `parseOneSigAllLock`, "lock pubkeys must be exactly the
 * committee key") and stamped the resolved cohort onto the committed `Bid`
 * (`chain/app.go` `ResolveBidCohort`, `committeeGroupKeyFor`). The facilitator
 * mirrors that rule on the relay-only view: the tag names the group key, and the
 * table says whether the CHAIN committed that key. `planSwap` independently
 * re-checks the same tag against the resolved key, so a 1451 cannot name a
 * cohort its escrow was not locked to.
 *
 * WHAT THIS DOES NOT PROVE — stated, not glossed. A relay-only courier cannot
 * check `params_version` against a `Params` struct it does not hold, nor the
 * app hash against a block hash it has no lookup for (the same limitation
 * `anchorRefusal` already records). Authority here is: the event is
 * BIP-340-signed by a validator the operator's roster names (a root), or by a
 * member of the predecessor generation it links to (a successor); its
 * `height`/`hash` tags agree with its content; and its lineage reaches a root
 * without a break. A compromised roster validator can therefore lie about a
 * generation — that is the trust boundary, and it is the same one the operator
 * accepted when pinning `validatorRoster`.
 */

import { verifyEvent } from "nostr-tools";
import { isLowerHex, parseP2PK, xOnly } from "./sigall.ts";
import type { BidContent, NostrEvent } from "./types.ts";

export const KIND_PARAMS = 1448;
export const PARAMS_SCHEMA = "arena.params.v1";

/** One validator row of a params generation (`Params.Validators`). */
export interface ParamsValidator {
  pubkey: string;
  name?: string;
  index?: number;
}

/**
 * The fields of the chain's `ParamsContent` this module reads. Everything else
 * the event carries (mint, keyset, window bounds, create rules) is published by
 * `chain/verdict.go BuildParamsEvent` and deliberately not modelled here.
 */
export interface ParamsContent {
  schema: string;
  height: number;
  app_hash: string;
  params_version: string;
  /** "" on the first generation, a predecessor digest otherwise. */
  prev_params_version: string;
  group_key: string;
  threshold: number;
  validators: ParamsValidator[];
}

/** One committed generation, as the chain published it. */
export interface CohortGeneration {
  /** The chain's digest of `Params`; the cohort's durable identity on the wire. */
  paramsVersion: string;
  /** The generation this one replaced, or "" for the first. */
  prevParamsVersion: string;
  /** The group key as published (compressed or x-only). */
  groupKey: string;
  /** The group key x-only; the comparison form, exactly as the chain does it. */
  groupKeyX: string;
  /** The cohort's validator set (x-only), the only allowed 1451 authors. */
  signers: string[];
  threshold: number;
  /** The anchored height the generation was published at. */
  height: number;
  appHash: string;
  eventId: string;
  createdAt: number;
}

/**
 * A cohort a bid's key was RESOLVED to. The hidden brand means only this module
 * can mint one: `planSwap` and `verifyCommitteeSignature` take this type, so a
 * config string cannot be passed where a resolved cohort is required.
 */
const RESOLVED = Symbol("resolved-cohort");

export interface ResolvedCohort {
  readonly [RESOLVED]: true;
  readonly paramsVersion: string;
  readonly prevParamsVersion: string;
  readonly groupKey: string;
  readonly signers: readonly string[];
  readonly threshold: number;
  readonly height: number;
}

function resolvedCohort(g: CohortGeneration): ResolvedCohort {
  return {
    [RESOLVED]: true,
    paramsVersion: g.paramsVersion,
    prevParamsVersion: g.prevParamsVersion,
    groupKey: g.groupKeyX,
    signers: g.signers,
    threshold: g.threshold,
    height: g.height,
  };
}

export type ParamsRefusalCode =
  | "params_wrong_kind"
  | "params_bad_signature"
  | "params_bad_schema"
  | "params_unanchored"
  | "params_bad_version"
  | "params_bad_group_key"
  | "params_no_validators"
  | "params_signer_not_in_chain_roster"
  | "params_signer_not_in_predecessor"
  | "params_unlinked"
  | "params_lineage_conflict";

export type AddResult =
  | { ok: true; added: boolean; generation?: CohortGeneration }
  | { ok: false; code: ParamsRefusalCode; reason: string };

export type CohortRefusalCode =
  | "committee_cohort_unresolved"
  | "committee_pin_not_committed"
  | "committee_pin_mismatch";

export type CohortResolution =
  | { ok: true; cohort: ResolvedCohort }
  | { ok: false; code: CohortRefusalCode; reason: string };

function tagValue(tags: string[][], name: string): string | undefined {
  for (const t of tags) if (t.length >= 2 && t[0] === name) return t[1];
  return undefined;
}

/** A group key is valid when it is 32-byte x-only or 33-byte compressed hex. */
function isGroupKey(s: unknown): s is string {
  return typeof s === "string" && (isLowerHex(s, 64) || isLowerHex(s, 66));
}

const isHexVersion = (s: unknown): s is string => typeof s === "string" && isLowerHex(s, 64);

function parseContent(ev: NostrEvent): { content: ParamsContent } | { code: ParamsRefusalCode; reason: string } {
  let raw: unknown;
  try {
    raw = JSON.parse(ev.content);
  } catch {
    return { code: "params_bad_schema", reason: "params_bad_schema: 1448 content is not JSON" };
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { code: "params_bad_schema", reason: "params_bad_schema: 1448 content is not an object" };
  }
  const c = raw as Record<string, unknown>;
  if (c.schema !== PARAMS_SCHEMA) {
    return { code: "params_bad_schema", reason: `params_bad_schema: 1448 schema is ${String(c.schema)}` };
  }
  if (!isHexVersion(c.params_version)) {
    return { code: "params_bad_version", reason: "params_bad_version: params_version is not 32-byte lowercase hex" };
  }
  // `prev_params_version` is deliberately NOT omitempty on the wire (Item 7), so
  // an absent key is a publisher that predates the field, not a first generation.
  if (typeof c.prev_params_version !== "string") {
    return {
      code: "params_unlinked",
      reason: "params_unlinked: prev_params_version is absent; the generation cannot be traced to any other",
    };
  }
  if (c.prev_params_version !== "" && !isHexVersion(c.prev_params_version)) {
    return { code: "params_bad_version", reason: "params_bad_version: prev_params_version is not 32-byte lowercase hex" };
  }
  if (typeof c.height !== "number" || !Number.isInteger(c.height) || c.height <= 0) {
    return { code: "params_unanchored", reason: "params_unanchored: height is not a positive integer" };
  }
  if (!isHexVersion(c.app_hash)) {
    return { code: "params_unanchored", reason: "params_unanchored: app_hash is not 32-byte lowercase hex" };
  }
  if (!isGroupKey(c.group_key)) {
    return { code: "params_bad_group_key", reason: "params_bad_group_key: group_key is not a 32/33-byte lowercase-hex key" };
  }
  const validators = c.validators;
  if (!Array.isArray(validators) || validators.length === 0) {
    return { code: "params_no_validators", reason: "params_no_validators: the generation names no validators" };
  }
  const rows: ParamsValidator[] = [];
  for (const row of validators) {
    if (row === null || typeof row !== "object") {
      return { code: "params_no_validators", reason: "params_no_validators: a validator row is not an object" };
    }
    const pubkey = (row as Record<string, unknown>).pubkey;
    if (!isHexVersion(pubkey)) {
      return { code: "params_no_validators", reason: `params_no_validators: validator pubkey ${String(pubkey)} is not 32-byte lowercase hex` };
    }
    rows.push(row as unknown as ParamsValidator);
  }
  const threshold = typeof c.threshold === "number" && Number.isInteger(c.threshold) && c.threshold > 0 ? c.threshold : 1;
  return {
    content: {
      schema: PARAMS_SCHEMA,
      height: c.height as number,
      app_hash: c.app_hash,
      params_version: c.params_version,
      prev_params_version: c.prev_params_version,
      group_key: c.group_key,
      threshold,
      validators: rows,
    },
  };
}

/**
 * The generations the chain has published, as the facilitator has seen them.
 *
 * Ingestion is the gate that keeps "the chain committed it" true: an event is
 * only stored when it is correctly signed AND its lineage is unbroken — a root
 * must be signed by a validator in the operator's roster, a successor by a
 * member of the generation it names as its predecessor. A successor that
 * arrives before its predecessor is HELD (`params_unlinked`) and promoted the
 * moment the predecessor lands, so relay ordering cannot silently hide a
 * cohort.
 */
export class CohortTable {
  private readonly byVersion = new Map<string, CohortGeneration>();
  /** prev params_version -> events waiting for that predecessor. */
  private readonly unlinked = new Map<string, NostrEvent[]>();

  constructor(private readonly chainRoster: readonly string[]) {}

  get size(): number {
    return this.byVersion.size;
  }

  /** Generations in publication order (height, then version) — deterministic. */
  generations(): CohortGeneration[] {
    return [...this.byVersion.values()].sort((a, b) =>
      a.height === b.height ? a.paramsVersion.localeCompare(b.paramsVersion) : a.height - b.height,
    );
  }

  byParamsVersion(version: string): CohortGeneration | undefined {
    return this.byVersion.get(version);
  }

  /** The cohort whose group key is `key`, compared x-only, or undefined. */
  byGroupKey(key: string): CohortGeneration | undefined {
    const x = xOnly(key);
    if (x.length !== 64) return undefined;
    for (const g of this.generations()) if (g.groupKeyX === x) return g;
    return undefined;
  }

  /** How many generations are waiting for a predecessor we have not seen. */
  get unlinkedCount(): number {
    let n = 0;
    for (const list of this.unlinked.values()) n += list.length;
    return n;
  }

  /** Add one kind-1448 event. Idempotent for a re-publication of a generation. */
  add(ev: NostrEvent): AddResult {
    if (!ev || ev.kind !== KIND_PARAMS) {
      return { ok: false, code: "params_wrong_kind", reason: `params_wrong_kind: kind ${String(ev?.kind)} is not 1448` };
    }

    const parsed = parseContent(ev);
    if ("code" in parsed) return { ok: false, code: parsed.code, reason: parsed.reason };
    const c = parsed.content;

    // The signature is the whole claim: without it this is an anonymous relay
    // post, not a chain publication. Verify a NORMALISED copy: nostr-tools'
    // `verifyEvent` trusts a `Symbol(verified)` cache that `finalizeEvent` sets,
    // and an object spread copies it — so a re-framed event could otherwise ride
    // a stale "already verified" flag instead of being checked on its bytes.
    let signed = false;
    try {
      signed = verifyEvent({
        id: ev.id,
        pubkey: ev.pubkey,
        created_at: ev.created_at,
        kind: ev.kind,
        tags: ev.tags,
        content: ev.content,
        sig: ev.sig,
      });
    } catch {
      signed = false;
    }
    if (!signed) {
      return { ok: false, code: "params_bad_signature", reason: `params_bad_signature: 1448 ${ev.id.slice(0, 16)}… is not BIP-340 signed` };
    }

    const tagHeight = tagValue(ev.tags, "height");
    const tagHash = tagValue(ev.tags, "hash");
    const tagP = tagValue(ev.tags, "p");
    if (
      tagHeight !== String(c.height) ||
      tagHash !== c.app_hash ||
      (tagP !== undefined && tagP !== ev.pubkey)
    ) {
      return {
        ok: false,
        code: "params_unanchored",
        reason: `params_unanchored: tags (height ${String(tagHeight)}, hash ${String(tagHash)}) do not match the content anchor (${c.height}, ${c.app_hash})`,
      };
    }

    const existing = this.byVersion.get(c.params_version);
    if (existing !== undefined) {
      if (existing.prevParamsVersion !== c.prev_params_version || existing.groupKeyX !== xOnly(c.group_key)) {
        return {
          ok: false,
          code: "params_lineage_conflict",
          reason: `params_lineage_conflict: ${c.params_version} is already held with prev ${existing.prevParamsVersion || "(root)"} and key ${existing.groupKeyX}`,
        };
      }
      return { ok: true, added: false, generation: existing };
    }

    const signer = xOnly(ev.pubkey);
    const predecessor = c.prev_params_version === "" ? undefined : this.byVersion.get(c.prev_params_version);

    if (c.prev_params_version !== "" && predecessor === undefined) {
      if (!this.unlinked.has(c.prev_params_version)) this.unlinked.set(c.prev_params_version, []);
      this.unlinked.get(c.prev_params_version)!.push(ev);
      return {
        ok: false,
        code: "params_unlinked",
        reason: `params_unlinked: generation ${c.params_version} names predecessor ${c.prev_params_version}, which has not been observed; held until it arrives`,
      };
    }

    if (predecessor === undefined) {
      if (!this.chainRoster.map(xOnly).includes(signer)) {
        return {
          ok: false,
          code: "params_signer_not_in_chain_roster",
          reason: `params_signer_not_in_chain_roster: ${signer} signed the first generation ${c.params_version} but is not in the configured validator roster`,
        };
      }
    } else {
      if (c.height <= predecessor.height) {
        return {
          ok: false,
          code: "params_lineage_conflict",
          reason: `params_lineage_conflict: generation ${c.params_version} at height ${c.height} does not follow its predecessor ${predecessor.paramsVersion} at height ${predecessor.height}`,
        };
      }
      if (!predecessor.signers.includes(signer)) {
        return {
          ok: false,
          code: "params_signer_not_in_predecessor",
          reason: `params_signer_not_in_predecessor: ${signer} signed generation ${c.params_version} but is not a validator of its predecessor ${predecessor.paramsVersion}`,
        };
      }
    }

    const generation: CohortGeneration = {
      paramsVersion: c.params_version,
      prevParamsVersion: c.prev_params_version,
      groupKey: c.group_key,
      groupKeyX: xOnly(c.group_key),
      signers: c.validators.map((v) => xOnly(v.pubkey)),
      threshold: c.threshold,
      height: c.height,
      appHash: c.app_hash,
      eventId: ev.id,
      createdAt: ev.created_at,
    };
    this.byVersion.set(generation.paramsVersion, generation);

    // Promote anything that was waiting for this generation as its predecessor.
    const waiting = this.unlinked.get(generation.paramsVersion);
    if (waiting !== undefined && waiting.length > 0) {
      this.unlinked.delete(generation.paramsVersion);
      for (const held of waiting) this.add(held);
    }
    return { ok: true, added: true, generation };
  }
}

/**
 * The committee keys an escrow was locked under: the `pubkeys` tag of the first
 * committed proof whose secret carries one, x-only. This is the same record
 * `chain/app.go pubkeysTagOf` reads — the only durable statement of which group
 * a committed bid was escrowed under (a `Bid` stores no key of its own).
 */
export function escrowCommitteeKeys(proofs: { secret: string }[]): string[] {
  for (const proof of proofs) {
    const lock = parseP2PK(proof.secret);
    if (lock !== null && lock.pubkeys.length > 0) return lock.pubkeys.map(xOnly);
  }
  return [];
}

/** The single committee key an escrow names, or null when it names none or many. */
export function escrowCommitteeKey(proofs: { secret: string }[]): string | null {
  const keys = escrowCommitteeKeys(proofs);
  return keys.length === 1 ? keys[0]! : null;
}

function observed(table: CohortTable): string {
  const versions = table.generations().map((g) => g.paramsVersion);
  const unlinked = table.unlinkedCount;
  return `${versions.length} generation(s) observed${versions.length === 0 ? "" : `: ${versions.join(", ")}`}${
    unlinked === 0 ? "" : `; ${unlinked} held unlinked`
  }`;
}

/**
 * Resolve the cohort a bid's kind-1451 belongs to — from committed facts only.
 *
 * `pin` is the operator's optional `committeeGroupPubkey`. It may only NARROW:
 * it must itself name a cohort the chain committed, and the bid's escrow must be
 * locked to that same cohort. It can never select a key the chain did not
 * publish, and it never becomes the key itself.
 */
export function resolveBidCohort(args: {
  bid: BidContent;
  table: CohortTable;
  pin?: string;
  /** The bid id the 1451 names — a LABEL for refusals, never an input to the resolution. */
  bidId?: string;
}): CohortResolution {
  const { bid, table, pin } = args;
  const label = args.bidId ?? "the bid";

  if (pin !== undefined && pin !== "") {
    const pinX = xOnly(pin);
    if (table.byGroupKey(pinX) === undefined) {
      return {
        ok: false,
        code: "committee_pin_not_committed",
        reason: `committee_pin_not_committed: configured committeeGroupPubkey ${pinX} names no cohort the chain committed (${observed(table)})`,
      };
    }
  }

  const keys = escrowCommitteeKeys(bid.proofs ?? []);
  if (keys.length === 0) {
    return {
      ok: false,
      code: "committee_cohort_unresolved",
      reason: `committee_cohort_unresolved: ${label} publishes no escrow committee key (no P2PK pubkeys tag) (${observed(table)})`,
    };
  }
  if (keys.length !== 1) {
    return {
      ok: false,
      code: "committee_cohort_unresolved",
      reason: `committee_cohort_unresolved: ${label} escrow names ${keys.length} committee keys (${keys.join(", ")}); exactly one is required (${observed(table)})`,
    };
  }

  const key = keys[0]!;
  if (pin !== undefined && pin !== "" && xOnly(pin) !== key) {
    const held = table.byGroupKey(key);
    return {
      ok: false,
      code: "committee_pin_mismatch",
      reason: `committee_pin_mismatch: ${label} escrow key ${key} names ${
        held === undefined ? "no committed cohort" : `cohort ${held.paramsVersion}`
      }, not the operator-pinned ${xOnly(pin)}`,
    };
  }

  const cohort = table.byGroupKey(key);
  if (cohort === undefined) {
    return {
      ok: false,
      code: "committee_cohort_unresolved",
      reason: `committee_cohort_unresolved: ${label} escrow key ${key} names no cohort the chain committed (${observed(table)})`,
    };
  }
  return { ok: true, cohort: resolvedCohort(cohort) };
}

/**
 * A refusal that a later kind-1448 can cure — the 1451 is held and re-checked,
 * never verified against anything else. A pin mismatch is not holdable: the
 * escrow names a committed cohort, and no publication will move it.
 */
export function isHoldableCohortRefusal(code: string | undefined): boolean {
  return code === "committee_cohort_unresolved" || code === "committee_pin_not_committed";
}