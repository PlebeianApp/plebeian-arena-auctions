/**
 * The live path: the facilitator's run loop must follow the chain's cohort
 * generations without a restart and without a config edit, and must hold (by
 * name) a 1451 whose cohort it cannot resolve — never fall back to config.
 *
 * A fake relay carries the four kinds the loop reads: 1441 bid, 1440 create,
 * 1447 commitment, 1448 params, 1451 committee signature. The mint is offline,
 * so "accepted" is observable as a swap ATTEMPT ("swap failed for <bid>")
 * rather than a drop.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { Facilitator } from "../src/index.ts";
import { validateConfig } from "../src/config.ts";
import { committeeKeypair, makeSettleFixture, paramsEvent, validatorKeypair, type CohortSpec } from "./fixtures.ts";
import type { NostrEvent } from "../src/types.ts";

const P1 = "11".repeat(32);
const P2 = "22".repeat(32);

class FakePool {
  subs: { kinds: number[]; onevent: (ev: NostrEvent) => void }[] = [];
  bids = new Map<string, NostrEvent>();
  create: NostrEvent | null = null;

  subscribeMany(_relays: string[], filter: { kinds?: number[] }, handlers: { onevent: (ev: NostrEvent) => void }) {
    this.subs.push({ kinds: filter.kinds ?? [], onevent: handlers.onevent });
    return { close: () => {} };
  }

  get(_relays: string[], filter: { ids?: string[]; kinds?: number[] }): NostrEvent | null {
    if (filter.ids && filter.ids[0]) return this.bids.get(filter.ids[0]) ?? null;
    if (filter.kinds && filter.kinds.includes(1440)) return this.create;
    return null;
  }

  async publish(): Promise<string> {
    return "ok";
  }

  close(): void {}

  deliver(ev: NostrEvent): void {
    for (const s of this.subs) if (s.kinds.includes(ev.kind)) s.onevent(ev);
  }
}

function config(roster: string[]) {
  return validateConfig({
    mintUrl: "http://127.0.0.1:3338",
    relays: ["ws://127.0.0.1:7000"],
    validatorRoster: roster,
    pollIntervalMs: 1000,
    heartbeatIntervalMs: 60_000,
    stateFile: "",
    unsettledAlertAfterSec: 300,
  });
}

const tick = () => new Promise((r) => setTimeout(r, 10));

async function waitFor(lines: string[], match: (line: string) => boolean, label: string): Promise<string> {
  for (let i = 0; i < 400; i++) {
    const hit = lines.find(match);
    if (hit !== undefined) return hit;
    await tick();
  }
  throw new Error(`timed out waiting for ${label}; lines:\n${lines.join("\n")}`);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the facilitator follows the chain's cohorts live", () => {
  it("accepts a 1451 on a cohort that arrives AFTER startup, with no restart and no config edit", async () => {
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => {
      lines.push(parts.join(" "));
    });

    const a = committeeKeypair();
    const b = committeeKeypair();
    const validator = validatorKeypair();
    const g1: CohortSpec = {
      paramsVersion: P1,
      prevParamsVersion: "",
      groupKey: a.pub,
      validators: [validator.pub],
      height: 100,
      appHash: "aa".repeat(32),
    };
    const g2: CohortSpec = {
      paramsVersion: P2,
      prevParamsVersion: P1,
      groupKey: b.pub,
      validators: [validator.pub],
      height: 200,
      appHash: "bb".repeat(32),
    };

    const pool = new FakePool();
    const cfg = config([validator.pub]);

    // The new cohort's escrow and its correct committee signature.
    const bidNew = "61".repeat(32);
    const fNew = makeSettleFixture({
      bidId: bidNew,
      height: 250,
      keys: { committeePriv: b.priv, validatorPriv: validator.priv },
    });
    pool.bids.set(bidNew, {
      id: bidNew,
      pubkey: validator.pub,
      created_at: 1,
      kind: 1441,
      tags: [["e", fNew.bid.auction]],
      content: JSON.stringify(fNew.bid),
      sig: "00".repeat(64),
    });
    pool.create = {
      id: "62".repeat(32),
      pubkey: validator.pub,
      created_at: 1,
      kind: 1440,
      tags: [["d", "listing-d"]],
      content: JSON.stringify(fNew.create),
      sig: "00".repeat(64),
    };

    const facilitator = new Facilitator(cfg, pool as never, new Uint8Array(32).fill(7), (async () => {
      throw new Error("mint unreachable (test)");
    }) as unknown as typeof fetch);
    const handle = facilitator.start();

    try {
      // The chain's committed view and its first generation.
      pool.deliver({
        id: "70".repeat(32),
        pubkey: validator.pub,
        created_at: 1,
        kind: 1447,
        tags: [],
        content: JSON.stringify({ schema: "arena.statecommit.v1", height: 100, app_hash: "aa".repeat(32), time: Math.floor(Date.now() / 1000) }),
        sig: "00".repeat(64),
      });
      pool.deliver(paramsEvent(g1, validator.priv));
      await waitFor(lines, (l) => l.includes(P1), "the first generation to be accepted");

      // Before the repoint the new cohort does not exist: the 1451 is HELD and
      // the reason names the cohort key it could not resolve.
      pool.deliver(fNew.event);
      const held = await waitFor(lines, (l) => l.includes("hold 1451"), "the 1451 to be held by name");
      expect(held).toContain("committee_cohort_unresolved");
      expect(held).toContain(b.xonly);
      expect(lines.some((l) => l.startsWith("drop 1451"))).toBe(false);

      // The repoint: one params event with prev_params_version linking back.
      pool.deliver(paramsEvent(g2, validator.priv, Math.floor(Date.now() / 1000) + 1));
      await waitFor(lines, (l) => l.includes("cohort " + P2), "the repoint to be accepted");
      // The chain has committed the new generation's height; the 1451 anchors there.
      pool.deliver({
        id: "72".repeat(32),
        pubkey: validator.pub,
        created_at: 2,
        kind: 1447,
        tags: [],
        content: JSON.stringify({ schema: "arena.statecommit.v1", height: 250, app_hash: "bb".repeat(32), time: Math.floor(Date.now() / 1000) }),
        sig: "00".repeat(64),
      });

      // No re-delivery, no restart: the HELD 1451 is retried and now settles.
      const accepted = await waitFor(lines, (l) => l.includes(`swap failed for ${bidNew}`), "the held 1451 to reach the swap");
      expect(accepted).toContain(bidNew);
      expect(lines.some((l) => l.includes("drop 1451"))).toBe(false);
    } finally {
      handle.close();
    }
  }, 20_000);

  it("refuses by name a 1451 whose escrow names a key the chain never published", async () => {
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => {
      lines.push(parts.join(" "));
    });

    const a = committeeKeypair();
    const rogue = committeeKeypair();
    const validator = validatorKeypair();
    const g1: CohortSpec = {
      paramsVersion: P1,
      prevParamsVersion: "",
      groupKey: a.pub,
      validators: [validator.pub],
      height: 100,
      appHash: "aa".repeat(32),
    };

    const pool = new FakePool();
    const cfg = config([validator.pub]);
    const bidId = "63".repeat(32);
    const f = makeSettleFixture({ bidId, height: 150, keys: { committeePriv: rogue.priv, validatorPriv: validator.priv } });
    pool.bids.set(bidId, {
      id: bidId,
      pubkey: validator.pub,
      created_at: 1,
      kind: 1441,
      tags: [],
      content: JSON.stringify(f.bid),
      sig: "00".repeat(64),
    });

    const facilitator = new Facilitator(cfg, pool as never, new Uint8Array(32).fill(9), (async () => {
      throw new Error("mint unreachable (test)");
    }) as unknown as typeof fetch);
    const handle = facilitator.start();

    try {
      pool.deliver({
        id: "71".repeat(32),
        pubkey: validator.pub,
        created_at: 1,
        kind: 1447,
        tags: [],
        content: JSON.stringify({ schema: "arena.statecommit.v1", height: 100, app_hash: "aa".repeat(32), time: Math.floor(Date.now() / 1000) }),
        sig: "00".repeat(64),
      });
      pool.deliver(paramsEvent(g1, validator.priv));
      await waitFor(lines, (l) => l.includes(P1), "the generation to be accepted");

      pool.deliver(f.event);
      const held = await waitFor(lines, (l) => l.includes("hold 1451"), "a named refusal");
      expect(held).toContain("committee_cohort_unresolved");
      expect(held).toContain(bidId);
      expect(held).toContain(rogue.xonly);
      expect(lines.some((l) => l.includes(`swap failed for ${bidId}`))).toBe(false);
      expect(lines.some((l) => l.startsWith("drop 1451"))).toBe(false);
    } finally {
      handle.close();
    }
  }, 20_000);
});