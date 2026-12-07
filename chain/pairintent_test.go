package main

// RULING-2026-12-06 §10 AMENDMENT (owner, 2026-12-07): A TIME-LIMITED WINDOW
// WITH NO RETRY IS AN ANTI-PATTERN.
//
// The ruling, verbatim: "these kind of fragile designs - limited window scans
// with no retries are anti-patterns here. A validator's intent is to pair with
// others, there should be no reason for it giving up apart from another
// validator going fully offline for a prolonged period of time. ... if I start
// my validator today and only in 3 days does it receive a pairing request, that
// should still be a valid scenario."
//
// THE CONCRETE FAILURE: a real two-machine run reached a live FIPS link — the
// first ever — and then the ceremony died on a 3-minute deadline race. The
// requester waited 10 minutes, the announcer accepted 4 minutes after the
// request, and the two windows did not overlap. That must become impossible.
//
// WHAT THESE TESTS PROVE.
//  1. The pairing INTENT is durable: written to disk, readable by the NEXT
//     process, and never destroyed by a timer.
//  2. The pre-admission is RENEWED while the intent lives and REVOKED when the
//     intent ends. It is still PORT-SCOPED and the ACL mode is never touched.
//  3. A request issued at T can be answered DAYS later: no timer destroys the
//     intent, and the retry path is driven by the persisted record rather than
//     by one process's lifetime. (Proved by CONSTRUCTION, not by waiting 3
//     days — see TestAPairingIntentSurvivesThreeDaysAndAProcessRestart.)
//  4. A MISSED ATTEMPT RETRIES: a second attempt succeeds after a first was
//     ignored.
//  5. `pair-accept` WAITS for a request instead of being handed an id and
//     racing a clock.
//
// The file references types and methods that do not exist before the change
// (pairIntent, upsertPairIntent, removePairIntent, livePairIntentSet,
// findPairIntent, FIPSMesh.IntentFile, FIPSMesh.RenewalWindow,
// FIPSPreAdmissionStatus.Renewed/Intent, PreAdmissionRequest.Intent,
// runPairDKGWithRetry, waitForPairRequest, runPairResume), so before the
// implementation it fails to COMPILE. That is stated as compile-level evidence,
// not behavioural evidence.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fixtures.

// intentMesh is preAdmitMesh plus the durable intent store, wired the way the
// node wires it: the mesh reads the SAME file the CLI writes.
func intentMesh(t *testing.T, f *fakeFIPS, h *fakeAllowPeer) (m *FIPSMesh, acl, intents string) {
	t.Helper()
	m, acl = preAdmitMesh(t, f, h)
	intents = filepath.Join(filepath.Dir(h.acl), "pair_intents.json")
	m.IntentFile = intents
	return m, acl, intents
}

// testIntent is a request-mode intent for npub, the shape the requester writes
// the moment it publishes a request.
func testIntent(npub string, port int) pairIntent {
	return pairIntent{
		ID:           "request:" + strings.Repeat("cd", 32),
		Mode:         pairIntentRequest,
		RosterPubkey: strings.Repeat("ab", 32),
		FIPSNpub:     npub,
		PeerName:     "validator-a",
		CeremonyPort: port,
		NodeURL:      "http://127.0.0.1:7101",
		Relay:        "ws://relay.example",
	}
}

// preAdmitRecordOf reads the durable record file the pre-admission wrote.
func preAdmitRecordOf(t *testing.T, m *FIPSMesh, npub string) preAdmissionRecord {
	t.Helper()
	recs, err := m.readPreFile()
	if err != nil {
		t.Fatalf("read the record file: %v", err)
	}
	i := findPreRec(recs, npub)
	if i < 0 {
		t.Fatalf("no pre-admission record for %s", npub)
	}
	return recs[i]
}

// ---------------------------------------------------------------------------
// 1. THE INTENT IS DURABLE.

func TestPairIntentIsDurableAndReadableByTheNextProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair_intents.json")
	in := testIntent(fipsTestNPub(t), 7201)

	got, err := upsertPairIntent(path, in)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if got.ID != in.ID || got.CreatedAt == 0 {
		t.Fatalf("upsert returned %+v, want the intent with a CreatedAt", got)
	}
	// A SECOND process — a fresh reader with no in-memory state — sees it. This
	// is what "the intent survives a restart" means, and it is why the retry
	// path cannot be a property of one process's lifetime.
	live := livePairIntentSet(path)
	if !live[in.ID] {
		t.Fatalf("the intent is not live for the next process: %v", live)
	}
	back, ok := findPairIntent(path, in.ID)
	if !ok {
		t.Fatal("findPairIntent did not find the persisted intent")
	}
	if back.FIPSNpub != in.FIPSNpub || back.CeremonyPort != 7201 || back.Mode != pairIntentRequest {
		t.Fatalf("persisted intent = %+v, want %+v", back, in)
	}
	// Upserting the SAME id is a RESUME, not a second intent: re-running the
	// command must not stack records.
	in.Attempts = 3
	if _, err := upsertPairIntent(path, in); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	all, err := readPairIntents(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(all) != 1 || all[0].Attempts != 3 {
		t.Fatalf("re-running the same intent stacked records: %+v", all)
	}
	// Ending it removes it, and nothing else does.
	if err := removePairIntent(path, in.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if live := livePairIntentSet(path); live[in.ID] {
		t.Fatal("a removed intent is still live")
	}
}

// ---------------------------------------------------------------------------
// 2. RENEWED WHILE THE INTENT LIVES, REVOKED WHEN IT ENDS.

func TestFIPSPreAdmissionIsRenewedWhileTheIntentLives(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl, intents := intentMesh(t, f, h)
	npub := fipsTestNPub(t)
	now := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return now }

	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	req := preAdmitReq(npub, 7201, time.Minute)
	req.Intent = intent.ID
	req.Now = now
	if _, err := m.PreAdmitForCeremony(req); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	if got := preAdmitRecordOf(t, m, npub); got.Intent != intent.ID {
		t.Fatalf("the record does not carry the intent: %+v", got)
	}

	// Past the window with the intent LIVE: RENEWED, not revoked. This is the
	// ruling's core: a peer that was reachable a minute ago must not become
	// unreachable because a timer fired.
	out := m.ReapExpiredPreAdmissions(now.Add(2 * time.Minute))
	if len(out) != 1 || !out[0].Renewed || out[0].Revoked {
		t.Fatalf("reap past the window with a live intent = %+v, want one RENEWED entry", out)
	}
	if out[0].Intent != intent.ID {
		t.Fatalf("the renewal did not report the intent: %+v", out[0])
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("ports after the renewal = %v, want exactly [7201] — the port must not close mid-negotiation", ports)
	}
	if got := readACL(t, acl); len(got) != 1 {
		t.Fatalf("the renewal changed the ACL: %v", got)
	}
	// And the window really moved: a reap INSIDE the renewed window is a no-op.
	if got := m.ReapExpiredPreAdmissions(now.Add(2 * time.Minute).Add(30 * time.Second)); len(got) != 0 {
		t.Fatalf("a renewed entry was reaped inside its new window: %+v", got)
	}
	// Renewing does NOT promote and does NOT touch committed state.
	if st, ok := m.PreAdmissionFor(npub); !ok || st.Promoted {
		t.Fatalf("a renewed entry is not a promotion: %+v ok=%v", st, ok)
	}
}

func TestFIPSPreAdmissionIsRevokedWhenTheIntentEnds(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl, intents := intentMesh(t, f, h)
	npub := fipsTestNPub(t)
	now := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return now }

	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	req := preAdmitReq(npub, 7201, time.Minute)
	req.Intent = intent.ID
	req.Now = now
	if _, err := m.PreAdmitForCeremony(req); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// The pairing succeeded (or was abandoned): the intent ends.
	if err := removePairIntent(intents, intent.ID); err != nil {
		t.Fatalf("end the intent: %v", err)
	}
	// Past the window with NO live intent: REVOKED, exactly as before. The
	// intent is what keeps the entry alive, and nothing else.
	out := m.ReapExpiredPreAdmissions(now.Add(2 * time.Minute))
	if len(out) != 1 || !out[0].Revoked || out[0].Renewed {
		t.Fatalf("reap with no live intent = %+v, want one REVOKED entry", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("an entry whose intent ended still has open ports: %v", ports)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("an entry whose intent ended is still in the ACL: %v", got)
	}
	// An UNBOUND entry (no intent at all) keeps the old behaviour: time-boxed.
	req2 := preAdmitReq(fipsTestNPub(t), 7201, time.Minute)
	req2.Now = now
	if _, err := m.PreAdmitForCeremony(req2); err != nil {
		t.Fatalf("pre-admit an unbound entry: %v", err)
	}
	out2 := m.ReapExpiredPreAdmissions(now.Add(2 * time.Minute))
	if len(out2) != 1 || !out2[0].Revoked {
		t.Fatalf("an unbound entry past its window = %+v, want REVOKED", out2)
	}
}

// THE RULING'S OWN TEST, BY CONSTRUCTION. A request issued at T is answered
// much later — days, not minutes — and the pairing still completes. No timer
// destroys the intent, and the retry path is driven by the PERSISTED record:
// a process that has never seen the intent before reads it from disk and
// carries it forward.
func TestAPairingIntentSurvivesThreeDaysAndAProcessRestart(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl, intents := intentMesh(t, f, h)
	npub := fipsTestNPub(t)
	day := 24 * time.Hour
	t0 := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return t0 }

	// DAY 0 — the requester publishes and WAITS. Its intent is on disk and the
	// ceremony port is open to the announcer.
	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	req := preAdmitReq(npub, 7201, time.Minute)
	req.Intent = intent.ID
	req.Now = t0
	if _, err := m.PreAdmitForCeremony(req); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}

	// DAYS 1..3 — every window boundary is crossed, and every one RENEWS. This
	// is the construction proof: the only thing that ends an entry is the
	// INTENT ending, and the intent has no timer.
	for d := 1; d <= 3; d++ {
		at := t0.Add(time.Duration(d) * day)
		out := m.ReapExpiredPreAdmissions(at)
		if len(out) != 1 || !out[0].Renewed || out[0].Revoked {
			t.Fatalf("day %d: reap = %+v, want the entry RENEWED", d, out)
		}
		if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
			t.Fatalf("day %d: ports = %v, want [7201]: the waiting peer must still be pairable", d, ports)
		}
		if live := livePairIntentSet(intents); !live[intent.ID] {
			t.Fatalf("day %d: the intent is gone — a timer destroyed it", d)
		}
	}
	if got := readACL(t, acl); len(got) != 1 || got[0] != npub {
		t.Fatalf("day 3: the ACL is %v, want the one admitted peer", got)
	}

	// A PROCESS RESTART ON DAY 4. The process that wrote the intent is gone; a
	// NEW mesh over the SAME files — a different FIPSMesh, a different clock —
	// reads the intent from disk and keeps the admission alive. Nothing about
	// this depends on the original process still running.
	m2, _ := preAdmitMesh(t, f, h)
	m2.IntentFile = intents
	t4 := t0.Add(4 * day)
	m2.Now = func() time.Time { return t4 }
	out := m2.ReapExpiredPreAdmissions(t4)
	if len(out) != 1 || !out[0].Renewed || out[0].Revoked {
		t.Fatalf("after the restart the entry was not renewed: %+v", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("after the restart the waiting peer's port is closed: %v", ports)
	}
	if _, ok := findPairIntent(intents, intent.ID); !ok {
		t.Fatal("the intent did not survive the restart")
	}
	// AND THE END: only ending the intent closes it. No elapsed time does.
	if err := removePairIntent(intents, intent.ID); err != nil {
		t.Fatalf("end the intent: %v", err)
	}
	ended := m2.ReapExpiredPreAdmissions(t4.Add(2 * time.Minute))
	if len(ended) != 1 || !ended[0].Revoked {
		t.Fatalf("ending the intent did not revoke the entry: %+v", ended)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("ports after the intent ended = %v, want none", ports)
	}
}

// THE SAME PROPERTY, BEHAVIOURALLY: with REAL timers and a short window, the
// port never closes while the intent lives — across several window boundaries —
// and the node's reaper closes it once the intent ends.
func TestNoTimerClosesThePortWhileTheIntentLives(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _, intents := intentMesh(t, f, h)
	m.RenewalWindow = 120 * time.Millisecond
	npub := fipsTestNPub(t)

	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	// 120 ms: five window boundaries in the 600 ms below.
	if _, err := m.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: npub, Name: "joiner", Port: 7201, Window: 120 * time.Millisecond,
		Intent: intent.ID, Why: "no-timer test",
	}); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// The node's long-lived loop, exactly as node.go starts it.
	go m.StartPreAdmissionReaper(20 * time.Millisecond)

	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
			t.Fatalf("the timer closed the port while the intent lived: %v", ports)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The intent ends. The entry goes — promptly, and without anything else
	// being touched.
	if err := removePairIntent(intents, intent.ID); err != nil {
		t.Fatalf("end the intent: %v", err)
	}
	stop := time.Now().Add(3 * time.Second)
	for {
		if ports := reachablePorts(t, h, npub); len(ports) == 0 {
			break
		}
		if time.Now().After(stop) {
			t.Fatalf("the entry survived the intent ending: %v", reachablePorts(t, h, npub))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// 3. THE WINDOW IS THE INTENT'S LIFE, NOT -dkg-deadline.

func TestThePreAdmissionWindowIsNotTheDKGDeadline(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	npub := fipsTestNPub(t)
	home := t.TempDir()
	intents := filepath.Join(home, "config", "pair_intents.json")
	opts := pairAcceptOpts{
		Home: home, DKGAddr: "127.0.0.1:7201",
		// The per-ATTEMPT bound. It must not become the admission's life.
		DKGDeadline: 90 * time.Second, DKGAttempts: 1,
		IntentFile: intents,
		PreAdmit: ceremonyPreAdmitOpts{
			Enabled: true, ACL: h.acl, FIPSCtl: "fipsctl",
			AllowPeer:  "/usr/local/sbin/fips-allow-peer",
			PreFile:    filepath.Join(home, "config", "fips_preadmissions.json"),
			LocalIndex: 1,
			Run:        (&dualRunner{fips: f, helper: h}).run,
		},
	}
	req := &PendingPairRequest{
		RequestID: strings.Repeat("cd", 32), RosterPubkey: strings.Repeat("ab", 32),
		FIPSNpub: npub, ValidatorName: "joiner", DKGAddr: "127.0.0.1:7202",
		RespondsTo: strings.Repeat("ef", 32),
	}
	// The ceremony cannot complete (no verdict key in the home); what matters is
	// the entry the pre-admission wrote before it ran.
	if _, _, err := pairAcceptGroupKey(opts, req, io.Discard); err == nil {
		t.Fatal("the ceremony was expected to fail in this test")
	}
	raw, err := os.ReadFile(opts.PreAdmit.PreFile)
	if err != nil {
		t.Fatalf("read the record file: %v", err)
	}
	var file preAdmissionFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse the record file: %v", err)
	}
	if len(file.Entries) != 1 {
		t.Fatalf("record file = %+v, want one entry", file)
	}
	e := file.Entries[0]
	if e.Intent == "" {
		t.Fatalf("the pre-admission carries no intent, so nothing can renew it: %+v", e)
	}
	if _, ok := findPairIntent(intents, e.Intent); !ok {
		t.Fatalf("the intent %q was never persisted, so the retry path cannot be driven by it", e.Intent)
	}
	if got := time.Unix(e.ExpiresAt, 0).Sub(time.Unix(e.CreatedAt, 0)); got != fipsPreAdmissionCeiling {
		t.Fatalf("the admission window is %s; it must be the RENEWAL window (%s), not -dkg-deadline (%s): the pairing must not die when one attempt's clock runs out",
			got, fipsPreAdmissionCeiling, opts.DKGDeadline)
	}
	// And the failed attempt does NOT end the intent: the pairing is still live.
	if _, ok := findPairIntent(intents, e.Intent); !ok {
		t.Fatal("a failed ceremony attempt destroyed the intent")
	}
}

// ---------------------------------------------------------------------------
// 4. A MISSED ATTEMPT RETRIES.

func TestPairCeremonyRetriesAMissedAttempt(t *testing.T) {
	var attempts int32
	run := func(pairDKGOpts) (dkgRunResult, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			return dkgRunResult{}, errors.New("the peer's listener was not up yet")
		}
		return dkgRunResult{Final: dkgFinal{GroupKey: strings.Repeat("11", 33)}, SpecHash: "abc"}, nil
	}
	var reasserts int32
	var out bytes.Buffer
	res, err := runPairDKGWithRetry(pairRetryOpts{
		Attempts: 4, Interval: time.Millisecond, Run: run, Out: &out,
		Reassert: func() error { atomic.AddInt32(&reasserts, 1); return nil },
	}, pairDKGOpts{})
	if err != nil {
		t.Fatalf("the retry gave up after a missed attempt: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2: the second attempt must run after the first was ignored", got)
	}
	if res.Final.GroupKey != strings.Repeat("11", 33) {
		t.Fatalf("the retry did not return the successful attempt's result: %+v", res)
	}
	// The pre-admission is RE-ASSERTED between attempts: the retry loop must
	// ensure the outbound path is admitted for as long as the intent lives.
	if got := atomic.LoadInt32(&reasserts); got < 1 {
		t.Fatalf("the retry did not re-assert the pre-admission (%d re-assertions)", got)
	}
	// A bounded retry still reports the LAST failure by name rather than
	// pretending it succeeded.
	fail := func(pairDKGOpts) (dkgRunResult, error) { return dkgRunResult{}, errors.New("still offline") }
	if _, err := runPairDKGWithRetry(pairRetryOpts{Attempts: 3, Interval: time.Millisecond, Run: fail, Out: io.Discard}, pairDKGOpts{}); err == nil {
		t.Fatal("a bounded retry that never succeeded reported success")
	}
}

// ---------------------------------------------------------------------------
// 5. pair-accept WAITS FOR A REQUEST.

func TestPairAcceptWaitsForARequestThatArrivesLater(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	announce, _ := f.announce(t, tNow)
	// The request that answers OUR announce, signed by the OTHER machine.
	request, _ := f.request(t, announce.ID, tNow+1)
	rows := PendingPairsStored([]StoredPair{
		{Event: announce.Event, Announce: announce},
		{Event: request.Event, Request: request},
	})

	// The node has NOTHING for the first two polls: the request arrives later,
	// exactly the case the old `-request <id>` requirement could not express.
	var calls int32
	fetch := func(_ context.Context, _ string) ([]PendingPair, error) {
		if atomic.AddInt32(&calls, 1) < 3 {
			return nil, nil
		}
		return rows, nil
	}
	recorder := &pairRecorder{}
	var out bytes.Buffer
	err := runPairAccept(pairAcceptOpts{
		KeyPath: keyPath, GenesisSHA256: strings.Repeat("ab", 32),
		Relay: "ws://relay.example", At: tNow + 2,
		NodeURL: "http://127.0.0.1:7101",
		// NO -request: the announcer WAITS for one instead of racing a clock.
		Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 3 * time.Second,
	}, &out, recorder.publish, fetch)
	if err != nil {
		t.Fatalf("pair-accept with -wait: %v", err)
	}
	ev := recorder.only(t)
	if ev.Kind != KindPairAccept {
		t.Fatalf("published kind %d, want %d", ev.Kind, KindPairAccept)
	}
	accept, err := ParsePairAccept(&ev)
	if err != nil {
		t.Fatalf("the accept does not parse: %v", err)
	}
	if accept.RequestID != request.ID {
		t.Fatalf("accepted request %q, want the one that arrived %q", accept.RequestID, request.ID)
	}
	// Without -wait an id is still required: the change is a WAIT, not a licence
	// to guess.
	err = runPairAccept(pairAcceptOpts{
		KeyPath: keyPath, GenesisSHA256: strings.Repeat("ab", 32),
		Relay: "ws://relay.example", At: tNow + 2, NodeURL: "http://127.0.0.1:7101",
	}, io.Discard, recorder.publish, fetch)
	if !errors.Is(err, ErrPairPayloadInvalid) {
		t.Fatalf("pair-accept with neither -request nor -wait: err = %v, want pair_payload_invalid", err)
	}
}

// A validator that starts FRESH can still pair with a peer that has been
// waiting: the waiting peer's intent survives, and the fresh validator's side
// waits for nothing but the request appearing.
func TestAFreshValidatorPairsWithAPeerThatHasBeenWaiting(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	announce, _ := f.announce(t, tNow)
	request, _ := f.request(t, announce.ID, tNow+3*24*3600)
	rows := PendingPairsStored([]StoredPair{
		{Event: announce.Event, Announce: announce},
		{Event: request.Event, Request: request},
	})

	// The waiting side: an intent recorded DAYS ago, renewed by the node, and a
	// process that has just started.
	home := t.TempDir()
	intents := pairIntentPath(home)
	waiting := pairIntent{
		ID: "announce:" + announce.ID, Mode: pairIntentAnnounce,
		RosterPubkey: f.roster, FIPSNpub: f.npub, AnnounceID: announce.ID,
		CreatedAt: tNow, UpdatedAt: tNow + 3*24*3600,
	}
	if _, err := upsertPairIntent(intents, waiting); err != nil {
		t.Fatalf("record the waiting intent: %v", err)
	}
	if live := livePairIntentSet(intents); !live[waiting.ID] {
		t.Fatal("the waiting peer's intent did not survive")
	}
	recorder := &pairRecorder{}
	var out bytes.Buffer
	if err := runPairAccept(pairAcceptOpts{
		KeyPath: keyPath, GenesisSHA256: strings.Repeat("ab", 32),
		Relay: "ws://relay.example", At: tNow + 3*24*3600 + 1,
		NodeURL: "http://127.0.0.1:7101", Home: home, IntentFile: intents,
		Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 2 * time.Second,
	}, &out, recorder.publish, func(context.Context, string) ([]PendingPair, error) { return rows, nil }); err != nil {
		t.Fatalf("the waiting peer could not accept the request that arrived days later: %v", err)
	}
	if ev := recorder.only(t); ev.Kind != KindPairAccept {
		t.Fatalf("published kind %d, want an accept", ev.Kind)
	}
}

// ---------------------------------------------------------------------------
// 6. SAFETY IS PRESERVED: port-scoped, and the ACL mode is never touched.

// A HOST POINTED AT THE WRONG STORE MUST NOT DESTROY A LIVE PAIRING. The
// immediate revoke is gated on the store file EXISTING, so "the pairing ended"
// (an existing store that no longer lists the intent) is acted on, while "this
// host is not looking at the file the CLI wrote" is not.
func TestAnIntentBoundEntrySurvivesAMisconfiguredStorePath(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)
	now := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return now }

	// The store does not exist at this path. That is either "nothing has ever
	// been recorded" or a misconfiguration — and neither is a reason to drop a
	// live pairing.
	m.IntentFile = filepath.Join(t.TempDir(), "not-here.json")
	if _, err := m.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: npub, Port: 7201, Window: time.Minute, Intent: "request:somewhere", Now: now,
	}); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	if out := m.ReapExpiredPreAdmissions(now.Add(30 * time.Second)); len(out) != 0 {
		t.Fatalf("a MISSING intent store destroyed a live pairing: %+v", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("ports after a reap against a missing store = %v, want [7201]", ports)
	}

	// An EXISTING store that does not list the intent means the pairing ENDED.
	// That one goes immediately, without waiting for the window.
	store := filepath.Join(t.TempDir(), "pair_intents.json")
	if err := writePairIntents(store, nil); err != nil {
		t.Fatalf("write the empty store: %v", err)
	}
	m.IntentFile = store
	out := m.ReapExpiredPreAdmissions(now.Add(30 * time.Second))
	if len(out) != 1 || !out[0].Revoked {
		t.Fatalf("an ENDED intent did not revoke the entry: %+v", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("an ended intent left ports open: %v", ports)
	}
}

func TestRenewalKeepsThePortScopeAndNeverTouchesTheACLMode(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl, intents := intentMesh(t, f, h)
	npub := fipsTestNPub(t)
	now := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return now }

	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	// One-minute renewal cycles, so five boundaries fall inside the loop below.
	m.RenewalWindow = time.Minute
	req := preAdmitReq(npub, 7201, time.Minute)
	req.Intent = intent.ID
	req.Now = now
	if _, err := m.PreAdmitForCeremony(req); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	before := len(f.calls)
	for i := 1; i <= 5; i++ {
		out := m.ReapExpiredPreAdmissions(now.Add(time.Duration(i) * 2 * time.Minute))
		if len(out) != 1 || !out[0].Renewed {
			t.Fatalf("renewal %d = %+v", i, out)
		}
		// The ONE port, and never the node's mesh HTTP port.
		ports := reachablePorts(t, h, npub)
		if len(ports) != 1 || ports[0] != 7201 {
			t.Fatalf("renewal %d opened %v, want exactly [7201]", i, ports)
		}
		if ports[0] == 7101 {
			t.Fatal("a renewal opened the node's mesh HTTP port")
		}
	}
	// The renewal must not be able to WIDEN: every helper call is the one
	// single-port add, and no call carries a mode/allow-all argument.
	for _, call := range helperCalls(h) {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "allow_all") || strings.Contains(joined, "default_decision") {
			t.Fatalf("a renewal touched the ACL mode: %v", call)
		}
	}
	// The default-deny check is the same gate as before, and it still refuses.
	f.allowAll = true
	if _, err := m.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: fipsTestNPub(t), Port: 7201, Window: time.Minute, Now: now,
	}); !errors.Is(err, ErrFIPSDefaultDenyViolated) {
		t.Fatalf("the default-deny gate was lost: %v", err)
	}
	_ = before
	_ = acl
}
