// Live probe: drive one full auction lifecycle over the RELAY path, against the
// live 2-of-2 chain and the committed real-sats mint. Nothing here touches the
// retired dev HTTP gateway (`/api/*`): every client event is a SIGNED Nostr
// event PUBLISHED to the relay, and the chain's own relay ingest turns it into a
// tx (`chain/relayobserve.go`: RelayKinds = [1440, 1441]; `chain/relayingest.go`).
//
//   node tests/probe-auction-lifecycle.mjs [stateBaseA] [stateBaseB] [relay]
//
// stateBaseA/B default to a loopback SSH tunnel into each validator's mesh-only
// /state listener (the read routes are gated to loopback + mesh peers):
//   ssh -N -L 17101:[<A-mesh>]:7101 -L 17102:[<B-mesh>]:7102 ovh-vps
//
// Walk: seller creates a 20 s fixed lot; bidder 1 bids 100; bidder 2 bids 110 and
// outbids bidder 1 (refund due); the lot closes at its end (the chain's closer
// broadcasts the close tx) and bidder 2 wins (settle due). After each step we
// print the COMMITTED state from a validator's mesh listener (status, bid
// statuses, txCount, height, rejections) and, at the end, the relay's own record
// (kinds 1447 state commit / 1449 lot+admission / 1450 refusal / 1451 committee
// signature / 1445 outcome), plus the mint's NUT-07 answer for each escrow.
import { ArenaClient, newIdentity, idPub } from '../web/src/lib/arena.js';
import { Relay } from '../web/node_modules/nostr-tools/lib/esm/relay.js';

const STATE_A = process.argv[2] || 'http://127.0.0.1:17101'; // validator 1 (A) mesh /state
const STATE_B = process.argv[3] || 'http://127.0.0.1:17102'; // validator 2 (B) mesh /state
const RELAY = process.argv[4] || 'wss://relay.playday.it';
const MINT = 'https://mint.playday.it';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Date.now() / 1000;
let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) { pass++; console.log('  PASS', msg); } else { fail++; console.log('  FAIL', msg); } };
const step = (n, t) => console.log(`\n[${n}] ${t}`);
const J = (v, n = 900) => { const s = JSON.stringify(v); return s.length > n ? s.slice(0, n) + ` …(+${s.length - n})` : s; };
async function until(f, ms = 30000, label = 'condition', interval = 400) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { const v = await f().catch(() => null); if (v) return v; await sleep(interval); }
  throw new Error('timeout waiting for ' + label);
}
// Wait budgets are env-overridable: the live relay ingest can be backed up (see
// the run report), so a caller may widen them without editing the probe.
const T_CREATE = Number(process.env.PROBE_CREATE_MS || 30000);
const T_BID = Number(process.env.PROBE_BID_MS || 60000);
const T_CLOSE = Number(process.env.PROBE_CLOSE_MS || 180000);
const T_SIGNAL = Number(process.env.PROBE_SIGNAL_MS || 180000);
const DURATION_SEC = Number(process.env.PROBE_DURATION_SEC || 20);

// ── committed state, read from a validator's mesh-only listener ─────────────
async function readState(base) {
  const r = await fetch(base + '/state', { cache: 'no-store' });
  if (!r.ok) throw new Error(`${base}/state -> ${r.status}`);
  return r.json();
}
// what every step prints: status, each bid's status, txCount, height, rejections
function snap(st, label, auctionId, bidIds) {
  const a = auctionId ? st.auctions[auctionId] : null;
  const bids = {};
  for (const id of bidIds) if (st.bids[id]) bids[id.slice(0, 12)] = { status: st.bids[id].status, amount: st.bids[id].amount, height: st.bids[id].height, locktime: st.bids[id].locktime };
  const line = {
    label, height: st.height, txCount: st.txCount,
    auction: a ? { status: a.status, mode: a.mode, endAt: a.endAt, highBid: a.highBid ? a.highBid.slice(0, 12) : '', highAmount: a.highAmount, winner: a.winner ? a.winner.slice(0, 12) : '', rootId: a.rootId ? a.rootId.slice(0, 12) : '', versionId: a.versionId ? a.versionId.slice(0, 12) : '', closedAt: a.closedAt, extensions: a.extensions } : null,
    bids,
  };
  console.log('  STATE ' + JSON.stringify(line));
  return line;
}

// ── the relay: publish + read the chain's own record back ───────────────────
const relay = await Relay.connect(RELAY);
console.log(`relay connected: ${relay.url}`);
const relayAnswers = [];   // { id, kind, answer } for every publish
const record = { 1445: [], 1447: [], 1449: [], 1450: [], 1451: [] };
relay.subscribe([{ kinds: [1445, 1447, 1449, 1450, 1451] }], {
  onevent(ev) { (record[ev.kind] ||= []).push(ev); },
});

async function publish(ev) {
  const answer = await relay.publish(ev);
  relayAnswers.push({ id: ev.id, kind: ev.kind, answer });
  console.log(`  PUBLISH kind ${ev.kind} id ${ev.id} -> relay OK ${JSON.stringify(answer)}`);
  return answer;
}

// ── the client: same ArenaClient, two overrides ─────────────────────────────
// 1. `submit(ev)` publishes the signed event to the relay (never POST /api/tx),
//    keeping the shape the callers expect.
// 2. `state()` reads the committed snapshot from a validator's mesh listener.
const c = new ArenaClient('');
c.mintUrl = MINT;
c.state = () => readState(STATE_A);
c.submit = async (ev) => { const answer = await publish(ev); return { relay: RELAY, accepted: answer === '', answer, id: ev.id }; };

const seller = newIdentity('Lifecycle Seller');
const alice = newIdentity('Lifecycle Alice');   // bidder 1
const bob = newIdentity('Lifecycle Bob');       // bidder 2

const tagOf = (ev, n) => (ev.tags.find((t) => t[0] === n) || [])[1];
const contentOf = (ev) => { try { return JSON.parse(ev.content); } catch { return null; } };
let COORD = '', B1 = '', B2 = '';
const relatedEvents = (kind) => record[kind].filter((ev) => {
  const ct = contentOf(ev) || {};
  return ct.auction_id === COORD || ct.auction === COORD || ct.bid_id === B1 || ct.bid_id === B2
    || ct.bid === B1 || ct.bid === B2 || tagOf(ev, 'a') === COORD || tagOf(ev, 'auction') === COORD
    || tagOf(ev, 'bid') === B1 || tagOf(ev, 'bid') === B2 || relayAnswers.some((r) => r.id === ct.event_id);
});

const st0 = await c.state();
const st0b = await readState(STATE_B);
console.log(`\nchain: A height ${st0.height} txCount ${st0.txCount} · B height ${st0b.height} txCount ${st0b.txCount}`);
console.log(`params: mint=${st0.params.mintUrl} minDurationSec=${st0.params.minDurationSec} maxDurationSec=${st0.params.maxDurationSec} minWindowSec=${st0.params.minWindowSec} maxWindowSec=${st0.params.maxWindowSec} settlementSafetySec=${st0.params.settlementSafetySec} bidToConsensusLatencySec=${st0.params.bidToConsensusLatencySec}`);
ok(st0.params.mintUrl === MINT, `the committed mint is ${st0.params.mintUrl}`);

// ── step 1: create ──────────────────────────────────────────────────────────
step(1, 'Seller creates a 20 s fixed lot, published to the relay');
const d = 'lifecycle-' + Date.now();
const cr = await c.createAuction(seller, {
  title: 'Lifecycle probe', description: '', image: '', category: 'Art',
  startPrice: 100, minIncrement: 10, durationSec: DURATION_SEC, mode: 'fixed',
}, d);
COORD = cr.coord;
console.log(`  create event id ${cr.id} (coord ${COORD})`);
const s1 = await until(async () => { const st = await c.state(); return st.auctions[COORD] && st; }, T_CREATE, 'create to commit', 1000);
snap(s1, 'after create', COORD, []);
ok(s1.auctions[COORD].status === 'open', `lot is OPEN (status=${s1.auctions[COORD].status}, mode=${s1.auctions[COORD].mode})`);
ok(s1.auctions[COORD].rootId === cr.id, `the create IS the root (auctions[coord].rootId === published event id)`);
ok(s1.auctions[COORD].versionId === cr.id, 'root version id === the published event id (first 1440 for the coordinate)');
ok(s1.auctions[COORD].endAt - s1.auctions[COORD].createdAt === 20, `fixed lot: endAt - createdAt = ${s1.auctions[COORD].endAt - s1.auctions[COORD].createdAt} s`);

// ── step 2: fund + bid 100 ──────────────────────────────────────────────────
step(2, 'Fund both bidders from the committed mint, then bidder 1 bids 100');
for (const u of [alice, bob]) { const b = await c.faucet(u, 1000); console.log(`  faucet ${u.name}: ${b} sats`); ok(b === 1000, `${u.name} funded: balance ${b} sats at ${MINT}`); }

async function placeBid(u, amount) {
  const st = await c.state();
  const a = st.auctions[COORD];
  const { locked } = await c.lockForBid(u, amount, st.params, a, { state: st });
  const lt = Number(JSON.parse(locked[0].secret)[1].tags.find((t) => t[0] === 'locktime')[1]);
  console.log(`  ${u.name}: escrow ${locked.length} proof(s), locktime ${lt} (floor end+safety+latency = ${a.endAt + st.params.settlementSafetySec + st.params.bidToConsensusLatencySec})`);
  const r = await c.bid(u, a, amount, locked);
  const committed = await until(async () => { const s2 = await c.state(); return s2.bids[r.id] && s2; }, T_BID, 'bid to commit', 500);
  return { id: r.id, locked, state: committed };
}

const b1 = await placeBid(alice, 100);
B1 = b1.id;
console.log(`  bid1 event id ${b1.id}`);
const s2 = snap(await c.state(), 'after bid1', COORD, [B1]);
ok(b1.state.bids[B1].status === 'leading', `bid1 status = ${b1.state.bids[B1].status}`);
ok(s2.auction.highBid === B1.slice(0, 12) && s2.auction.highAmount === 100, 'auction leads with bid1 at 100');

// ── step 3: bid 110 outbids bidder 1 (refund due) ───────────────────────────
step(3, 'Bidder 2 bids 110 -> bidder 1 is OUTBID (refund due)');
const b2 = await placeBid(bob, 110);
B2 = b2.id;
console.log(`  bid2 event id ${b2.id}`);
const s3 = snap(await c.state(), 'after bid2', COORD, [B1, B2]);
ok(s3.bids[B1.slice(0, 12)].status === 'outbid', `bid1 status = ${s3.bids[B1.slice(0, 12)].status} (outbid -> refund due)`);
ok(s3.bids[B2.slice(0, 12)].status === 'leading', `bid2 status = ${s3.bids[B2.slice(0, 12)].status}`);
ok(s3.auction.highAmount === 110, 'auction leads with bid2 at 110');

// ── settlement evidence helper: NUT-07 on the escrow ────────────────────────
async function waitSpent(proofs, label, ms = T_SIGNAL) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const sp = await c.spent(proofs).catch(() => null);
    if (sp && sp.length === proofs.length && sp.every(Boolean)) return { spent: sp, ms: Date.now() - t0 };
    await sleep(1000);
  }
  const sp = await c.spent(proofs).catch(() => null);
  return { spent: sp, ms: Date.now() - t0 };
}
async function wait1451(bidId, outcome, ms = T_SIGNAL) {
  try { return await until(() => relatedEvents(1451).find((ev) => { const ct = contentOf(ev); return ct && ct.bid === bidId && ct.outcome === outcome; }), ms, `kind-1451 ${outcome} for ${bidId.slice(0, 12)}`); }
  catch { return null; }
}

step('R', "Refund: the outbid escrow moves (kind-1451 refund + mint /v1/swap)");
const r1451 = await wait1451(B1, 'refund');
const rSpent = await waitSpent(b1.locked, 'refund escrow');
ok(!!r1451, `kind-1451 committee signature for the REFUND of bid1: ${r1451 ? r1451.id : 'NONE within 60 s'}`);
if (r1451) console.log('  RAW 1451 REFUND ' + r1451.id + '\n' + J(contentOf(r1451), 1200));
ok(rSpent.spent && rSpent.spent.every(Boolean), `bid1's escrow is SPENT at the mint (${J(rSpent.spent)}) after ${rSpent.ms} ms -- the executor's /v1/swap landed`);

// ── step 4: close + settle ──────────────────────────────────────────────────
step(4, 'Wait for the lot to close at its end, then the winner settles');
const endAt = (await c.state()).auctions[COORD].endAt;
const closed = await until(async () => { const st = await c.state(); return st.auctions[COORD].status === 'closed' && st; }, T_CLOSE, 'lot to close', 2000);
const s4 = snap(closed, 'after close', COORD, [B1, B2]);
console.log(`  closed ${(now() - endAt).toFixed(1)} s after endAt (${endAt}); closedAt=${closed.auctions[COORD].closedAt}`);
ok(closed.auctions[COORD].winner === B2, 'the winner is bid2');
ok(s4.bids[B2.slice(0, 12)].status === 'won', `bid2 status = ${s4.bids[B2.slice(0, 12)].status} (won -> settle due)`);

step('S', "Settlement: the winning escrow moves (kind-1451 settle + mint /v1/swap)");
const s1451 = await wait1451(B2, 'settle');
const sSpent = await waitSpent(b2.locked, 'settle escrow');
ok(!!s1451, `kind-1451 committee signature for the SETTLE of bid2: ${s1451 ? s1451.id : 'NONE within 60 s'}`);
if (s1451) console.log('  RAW 1451 SETTLE ' + s1451.id + '\n' + J(contentOf(s1451), 1200));
ok(sSpent.spent && sSpent.spent.every(Boolean), `bid2's escrow is SPENT at the mint (${J(sSpent.spent)}) after ${sSpent.ms} ms -- the executor's /v1/swap landed`);

// ── the relay's own record ──────────────────────────────────────────────────
step('V', "The relay's own published record (read back from " + RELAY + ')');
console.log(`  counts on the relay during the run: 1445=${record[1445].length} 1447=${record[1447].length} 1449=${record[1449].length} 1450=${record[1450].length} 1451=${record[1451].length}`);
for (const kind of [1445, 1449, 1450, 1451]) {
  for (const ev of relatedEvents(kind)) {
    console.log(`  RAW ${kind} ${ev.id} pubkey ${ev.pubkey.slice(0, 12)} tags ${J(ev.tags)}\n      ${J(contentOf(ev), 700)}`);
  }
}
const last1447 = record[1447].slice(-2);
for (const ev of last1447) console.log(`  RAW 1447 ${ev.id} ${J(contentOf(ev), 300)}`);

// ── rejections (chain's own reason, by our event ids) ───────────────────────
step('X', 'Rejections the chain recorded for our events');
const finalSt = await c.state();
const ourIds = new Set([cr.id, B1, B2]);
const ours = (finalSt.rejections || []).filter((r) => ourIds.has(r.event));
if (ours.length === 0) console.log('  (none: no rejection names our create or either bid)');
for (const r of ours) console.log(`  REJECTION kind ${r.kind} event ${r.event} height ${r.height}: "${r.reason}"`);
const refusal1450 = relatedEvents(1450);
ok(ours.length === 0 && refusal1450.length === 0, 'no refusal (kind 1450) and no rejections[] entry names our create or bids');

// ── final snapshot from both listeners ──────────────────────────────────────
step('Z', 'Final committed state from both validators');
const fa = await readState(STATE_A);
const fb = await readState(STATE_B);
snap(fa, 'final A', COORD, [B1, B2]);
snap(fb, 'final B', COORD, [B1, B2]);
ok(fa.height === fb.height || Math.abs(fa.height - fb.height) <= 2, `both listeners agree on height (A ${fa.height}, B ${fb.height})`);

console.log('\nrelay answers:');
for (const r of relayAnswers) console.log(`  kind ${r.kind} ${r.id} -> OK ${JSON.stringify(r.answer)}`);

await relay.close();
await c.close();
console.log(`\nprobe: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
