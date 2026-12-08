package main

// ITEM 4 acceptance tests: ADDITION NEVER WAITS -- two cohorts run in parallel.
//
// WHAT THIS ITEM IS. Item 4 is mostly architecture, not code: the mechanism that
// makes the overlap work is Item 1's MATERIALISATION rule (the pre-change set
// becomes a durable Cohorts entry before the repoint) plus Item 3's SIX-SURFACE
// per-cohort resolution (signing key, quorum, election roster, mesh roster, the
// node's own share, the public key package). Together they mean an escrow always
// settles under ITS OWN cohort's key, whatever the top-level fields say. These
// tests PROVE that composition; they are the acceptance for it.
//
// ⛔ THE DEFECT THIS ITEM EXISTS TO PREVENT: an implementation that refuses an
// ADDITION because an escrow is unsettled. Acceptance 3 is the test for it, and
// it is written to fail loudly for any such implementation. Adding a cohort does
// not touch any existing cohort's key, so no escrow is orphaned and there is
// nothing to refuse -- the overlap is the NORMAL state, not an exception.
//
// THE ONE RULE THAT IS REQUIRED is a REMOVAL rule with NO LIVE CALL SITE
// (membershipremoval.go, acceptance 4). It is unit-tested against hand-built
// state here, and it is stated plainly in the report that nothing calls it.
//
// FAILS BEFORE THE CHANGE. This file references ErrMembershipOrphansEscrow and
// (*State).removalOrphansEscrow, neither of which exists before
// membershipremoval.go lands, so the package does NOT COMPILE until the change
// -- the same "fails first" evidence cohort_item1_test.go and
// cohort_item2_test.go document for their items. Acceptances 1, 2, 3 and 5 then
// verify the behaviour Items 1+3 already provide.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// ---------------------------------------------------------------------------
// The fact, built from keys the test holds.

// item4Approvals signs ONE approval from every member of the PRE-CHANGE roster
// over the fact's ADMISSION DIGEST -- the message the chain binds an approval
// to. A partial set is refused by the fact's validation, so this must cover the
// whole roster.
func item4Approvals(t *testing.T, c *MembershipFactContent, keys map[string]*btcec.PrivateKey, roster []ValidatorKey) []MembershipApproval {
	t.Helper()
	msg, err := c.admissionDigest()
	if err != nil {
		t.Fatalf("admission digest: %v", err)
	}
	out := make([]MembershipApproval, 0, len(roster))
	for _, m := range roster {
		sk := keys[m.Pubkey]
		if sk == nil {
			t.Fatalf("no private key held for pre-change roster member %s", m.Pubkey)
		}
		sig, err := schnorr.Sign(sk, msg)
		if err != nil {
			t.Fatalf("sign approval: %v", err)
		}
		out = append(out, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
	}
	return out
}

// item4FactEvent builds a signed kind-1453 fact carrying a complete approval set
// from the given pre-change roster.
func item4FactEvent(t *testing.T, signer *btcec.PrivateKey, c MembershipFactContent, keys map[string]*btcec.PrivateKey, roster []ValidatorKey) *Event {
	t.Helper()
	c.Schema = MembershipFactSchema
	c.Approvals = item4Approvals(t, &c, keys, roster)
	ev, err := BuildMembershipFactEvent(signer, c, tNow)
	if err != nil {
		t.Fatalf("build the membership fact: %v", err)
	}
	return ev
}

// ---------------------------------------------------------------------------
// The rig: a two-cohort chain with REAL FROST material for both cohorts.
//
// The legacy set is one real 2-of-2 group (gkA) held by two mesh peers; the
// cohort the fact adds is a second real 2-of-2 group (gkB). FROST cannot do
// 1-of-1 (the tool rejects min=1), so every cohort here is 2-of-2.

type item4Rig struct {
	app  *App
	mint *testMint
	lot  string // the PRE-CHANGE lot's coordinate

	ss     *frostSessions
	k1, k2 *btcec.PrivateKey
	p1, p2 *item3Peer

	keysA []json.RawMessage
	pkpA  json.RawMessage
	gkA   string

	keysB []json.RawMessage
	pkpB  json.RawMessage
	gkB   string

	legacy []ValidatorKey
}

func newItem4Rig(t *testing.T) *item4Rig {
	t.Helper()
	app, m, lot := liveApp(t)
	keysA, pkpA, gkA := item3Ceremony(t)
	keysB, pkpB, gkB := item3Ceremony(t)

	k1, k2 := item3SortedKeys(t)
	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)
	legacy := []ValidatorKey{
		{Pubkey: p1.pub, Name: "v1", Index: 1},
		{Pubkey: p2.pub, Name: "v2", Index: 2},
	}

	// The LEGACY state: Cohorts == nil, so the top-level fields ARE the
	// pre-change set (Item 1 rule 2). A bid admitted now carries NO cohort id.
	app.st.Params.GroupKey = gkA
	app.st.Params.FrostPublic = pkpA
	app.st.Params.Threshold = 2
	app.st.Params.Validators = legacy
	app.st.Params.ValidatorNames = []string{"v1", "v2"}
	app.st.Params.Cohorts = nil

	// The per-cohort shares `arena dkg` writes: config/cohorts/<cohort>/frost_key.json.
	// BOTH cohorts have shares BEFORE the fact lands -- that is the runbook order
	// (ceremony, receipts, then the fact), and it is what lets the next release
	// pick up the new cohort with no restart.
	item3WriteShare(t, p1.home, legacyCohortID, gkA, keysA[0])
	item3WriteShare(t, p2.home, legacyCohortID, gkA, keysA[1])
	item3WriteShare(t, p1.home, "cohort-2", gkB, keysB[0])
	item3WriteShare(t, p2.home, "cohort-2", gkB, keysB[1])

	return &item4Rig{app: app, mint: m, lot: lot, ss: ss, k1: k1, k2: k2, p1: p1, p2: p2,
		keysA: keysA, pkpA: pkpA, gkA: gkA, keysB: keysB, pkpB: pkpB, gkB: gkB, legacy: legacy}
}

// fact builds the rig's membership fact: cohort-2 on gkB, approved by the whole
// pre-change roster, anchored to the PARENT of the block being finalised
// (spec §7.5). The anchor is a freshness stamp and is not signed.
func (r *item4Rig) fact(t *testing.T, anchor int64) (*Event, MembershipFactContent) {
	t.Helper()
	c := MembershipFactContent{
		Schema:      MembershipFactSchema,
		CohortID:    "cohort-2",
		Members:     []ValidatorKey{{Pubkey: r.p1.pub, Name: "v1", Index: 1}, {Pubkey: r.p2.pub, Name: "v2", Index: 2}},
		Threshold:   2,
		Max:         2,
		GroupKey:    r.gkB,
		FrostPublic: r.pkpB,
		RequestID:   strings.Repeat("7e", 32),
		Height:      anchor,
		BlockHash:   testBlockHash(anchor),
	}
	keys := map[string]*btcec.PrivateKey{r.p1.pub: r.k1, r.p2.pub: r.k2}
	return item4FactEvent(t, r.k1, c, keys, r.legacy), c
}

// applyFact pushes the rig's fact through the REAL applier with the anchor seam
// wired, and returns the applier's error.
func (r *item4Rig) applyFact(t *testing.T, anchor int64) error {
	t.Helper()
	ev, _ := r.fact(t, anchor)
	withSeam(t, func(height int64) (string, error) {
		if height != anchor {
			return "", fmt.Errorf("%w: no block metadata at height %d", ErrFactUnanchored, height)
		}
		return testBlockHash(height), nil
	})
	return r.app.st.applyMembershipFact(ev, membershipEnv{Height: anchor + 1, Resolve: true})
}

// item4CreateLot creates a real 1440 root through FinalizeBlock and returns the
// lot's coordinate, so a lot can be created strictly AFTER a fact lands.
func item4CreateLot(t *testing.T, app *App, height, at int64, d string) string {
	t.Helper()
	seller := newBidder(t)
	c := CreateContent{Title: "lot", StartPrice: 100, MinIncrement: 10, DurationSec: 100,
		SellerWallet: seller.wallet, Mode: "fixed", MintURL: testMintAddr}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	root := signEventTags(t, seller.sk, KindCreate, string(b), at, [][]string{{"d", d}})
	tx, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	finalize(t, app, height, at, tx)
	return coordOf(seller.pub, d)
}

// item4CommitteeEvent returns the kind-1451 event naming bidID, or nil.
func item4CommitteeEvent(rec *recordingRelay, bidID string) *Event {
	for _, ev := range eventsOfKind(rec, KindCommitteeSignature) {
		var c CommitteeSignatureContent
		if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
			continue
		}
		if c.Bid == bidID {
			return ev
		}
	}
	return nil
}

// item4VerifiesUnder parses a published 1451 against groupKey. The roster passed
// to the parser is the publisher's own key; the GROUP KEY under test is the
// argument, which is what makes this an assertion about the key actually used.
func item4VerifiesUnder(ev *Event, groupKey string) error {
	_, err := ParseCommitteeSignature(ev, map[string]ValidatorKey{ev.Pubkey: {Pubkey: ev.Pubkey}}, groupKey)
	return err
}

// ---------------------------------------------------------------------------
// ACCEPTANCE 1 -- a bid admitted BEFORE any fact still signs and verifies under
// its OWN cohort's key after the fact has repointed the chain.

func TestItem4Acc1PreFactBidSignsUnderItsOwnCohortKey(t *testing.T) {
	r := newItem4Rig(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := r.mint.bidTx(t, r.app, alice, r.lot, 200, "a1")
	_, tx2 := r.mint.bidTx(t, r.app, bob, r.lot, 250, "a2")
	finalize(t, r.app, 11, tNow+1, tx1, tx2)

	pre := r.app.st.Bids[ev1.ID]
	if pre == nil || pre.Status != "outbid" {
		t.Fatalf("setup: bid = %+v, want an outbid (refund-due) escrow", pre)
	}
	// ADMITTED BEFORE ANY FACT: no cohort id, and no cohort record exists.
	if pre.Cohort != "" {
		t.Fatalf("a bid admitted before the first fact must carry no cohort id, got %q", pre.Cohort)
	}
	if r.app.st.Params.Cohorts != nil {
		t.Fatal("setup: the chain must start in the LEGACY state (Cohorts == nil)")
	}

	// The FIRST fact: materialise the pre-change set, add the new cohort, repoint.
	if err := r.applyFact(t, 11); err != nil {
		t.Fatalf("the first membership fact must apply: %v", err)
	}
	p := r.app.st.Params
	if len(p.Cohorts) != 2 || p.Cohorts[0].ID != legacyCohortID || p.Cohorts[1].ID != "cohort-2" {
		t.Fatalf("cohorts after the fact = %+v, want [cohort-1 cohort-2]", p.Cohorts)
	}
	if groupKeyX(p.GroupKey) != groupKeyX(r.gkB) {
		t.Fatal("the top-level fields must be repointed at the new cohort")
	}
	// ...and the PRE-CHANGE escrow still resolves, under its OWN cohort -- never
	// by reading the repointed top level.
	got, err := p.ResolveBidCohort(pre.Cohort, pre.Proofs)
	if err != nil {
		t.Fatalf("a pre-fact bid must still resolve after the repoint: %v", err)
	}
	if got.ID != legacyCohortID || groupKeyX(got.GroupKey) != groupKeyX(r.gkA) {
		t.Fatalf("the pre-fact bid resolved to %+v, want the materialised legacy cohort on gkA", got)
	}

	finalize(t, r.app, 12, tNow+2)
	rc := item3Coordinator(t, r.app, r.k1, r.p1, r.p2)
	rec := &recordingRelay{}
	state := item3Settle(t, r.app, rc, r.p1.pub, rec)
	if !state.signed[ev1.ID+"|refund"] {
		t.Fatal("the pre-fact bid did not settle after the repoint")
	}
	ev1451 := item4CommitteeEvent(rec, ev1.ID)
	if ev1451 == nil {
		t.Fatal("no KindCommitteeSignature event was published for the pre-fact bid")
	}
	// ASSERT THE KEY USED, not merely success.
	if err := item4VerifiesUnder(ev1451, r.gkA); err != nil {
		t.Fatalf("the pre-fact aggregate must verify under its OWN cohort's key: %v", err)
	}
	if err := item4VerifiesUnder(ev1451, r.gkB); err == nil {
		t.Fatal("the pre-fact aggregate must NOT verify under the NEW cohort's key")
	}
}

// ---------------------------------------------------------------------------
// ACCEPTANCE 2 -- NO INTERRUPTION. A NEW lot created AFTER the fact binds to the
// NEW cohort and settles, WHILE the pre-change lot is still open and settles too.
// Both lots live at once, on different cohorts. This is the owner's requirement.

func TestItem4Acc2NewLotBindsToTheNewCohortWhileTheOldLotIsLive(t *testing.T) {
	r := newItem4Rig(t)

	// --- the PRE-CHANGE lot: created and bid before any fact ---
	alice, bob := newBidder(t), newBidder(t)
	evA, txA1 := r.mint.bidTx(t, r.app, alice, r.lot, 200, "b1")
	_, txA2 := r.mint.bidTx(t, r.app, bob, r.lot, 250, "b2")
	finalize(t, r.app, 11, tNow+1, txA1, txA2)

	// --- the fact lands while that lot is still OPEN and mid-flight ---
	if s := r.app.st.Auctions[r.lot].Status; s != "open" {
		t.Fatalf("setup: the pre-change lot = %q, want open when the fact lands", s)
	}
	if err := r.applyFact(t, 11); err != nil {
		t.Fatalf("the addition must be accepted while a lot is mid-flight: %v", err)
	}
	if s := r.app.st.Auctions[r.lot].Status; s != "open" {
		t.Fatal("the addition must NOT disturb the in-flight lot -- the overlap is the normal state")
	}
	finalize(t, r.app, 12, tNow+2)

	// --- a NEW lot, created strictly AFTER the fact ---
	carol, dave := newBidder(t), newBidder(t)
	lotB := item4CreateLot(t, r.app, 13, tNow+2, "lot-43")
	evB, txB1 := r.mint.bidTx(t, r.app, carol, lotB, 200, "c1")
	_, txB2 := r.mint.bidTx(t, r.app, dave, lotB, 250, "c2")
	finalize(t, r.app, 14, tNow+3, txB1, txB2)

	// A new lot binds to the NEW cohort...
	if got := r.app.st.Bids[evB.ID].Cohort; got != "cohort-2" {
		t.Fatalf("a lot created after the fact must bind to the NEW cohort, got %q", got)
	}
	// ...the old lot's escrow stays on ITS cohort...
	if got := r.app.st.Bids[evA.ID].Cohort; got != "" {
		t.Fatalf("the pre-change lot's escrow must stay on the legacy cohort, got %q", got)
	}
	// ...and BOTH LOTS ARE LIVE AT ONCE.
	if s := r.app.st.Auctions[r.lot].Status; s != "open" {
		t.Fatalf("the pre-change lot = %q, want open", s)
	}
	if s := r.app.st.Auctions[lotB].Status; s != "open" {
		t.Fatalf("the new lot = %q, want open", s)
	}

	// ONE settlement pass settles BOTH -- no ordering, no waiting, no restart.
	rc := item3Coordinator(t, r.app, r.k1, r.p1, r.p2)
	rec := &recordingRelay{}
	state := item3Settle(t, r.app, rc, r.p1.pub, rec)
	if !state.signed[evA.ID+"|refund"] {
		t.Fatal("the pre-change lot's escrow did not settle")
	}
	if !state.signed[evB.ID+"|refund"] {
		t.Fatal("the post-change lot's escrow did not settle")
	}
	evA1451, evB1451 := item4CommitteeEvent(rec, evA.ID), item4CommitteeEvent(rec, evB.ID)
	if evA1451 == nil || evB1451 == nil {
		t.Fatalf("both lots must publish a KindCommitteeSignature event: pre-change=%v new=%v", evA1451 != nil, evB1451 != nil)
	}
	if err := item4VerifiesUnder(evA1451, r.gkA); err != nil {
		t.Fatalf("the pre-change lot's aggregate must verify under cohort-1's key: %v", err)
	}
	if err := item4VerifiesUnder(evB1451, r.gkB); err != nil {
		t.Fatalf("the new lot's aggregate must verify under cohort-2's key: %v", err)
	}
	if err := item4VerifiesUnder(evA1451, r.gkB); err == nil {
		t.Fatal("the pre-change lot's aggregate must NOT verify under the new cohort's key")
	}
	if err := item4VerifiesUnder(evB1451, r.gkA); err == nil {
		t.Fatal("the new lot's aggregate must NOT verify under the old cohort's key")
	}
}

// ---------------------------------------------------------------------------
// ACCEPTANCE 3 -- ⛔ THE TEST THIS ITEM EXISTS FOR. A fact is ACCEPTED while a
// pre-change lot is mid-flight. An implementation that gates ADDITION on
// in-flight escrows fails here.

func TestItem4Acc3AdditionIsAcceptedWhileAPreChangeLotIsMidFlight(t *testing.T) {
	r := newItem4Rig(t)
	alice := newBidder(t)
	ev1, tx1 := r.mint.bidTx(t, r.app, alice, r.lot, 200, "d1")
	finalize(t, r.app, 11, tNow+1, tx1)

	b := r.app.st.Bids[ev1.ID]
	if b == nil || b.Status != "leading" {
		t.Fatalf("setup: bid = %+v, want a LEADING (in-flight) escrow", b)
	}
	if s := r.app.st.Auctions[r.lot].Status; s != "open" {
		t.Fatalf("setup: the lot = %q, want open (mid-flight)", s)
	}

	// NON-VACUITY. This is EXACTLY the state a REMOVAL would refuse: the open
	// lot holds a leading escrow bound to the legacy set. So the acceptance
	// below is genuinely about "an escrow is unsettled", not about a state that
	// happens to be clean. The removal predicate takes the cohort ID and
	// resolves it itself; before the first fact the only cohort is the legacy
	// set, which the top-level fields describe.
	if err := r.app.st.removalOrphansEscrow(legacyCohortID); !errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("setup: an unsettled escrow must make a REMOVAL refuse, got %v", err)
	}

	// ⛔ THE ANTI-DEFECT ASSERTION. The specific check MUST run before the
	// generic one, or it is dead code: a t.Fatalf on any error ends the test
	// before the errors.Is below can fire.
	err := r.applyFact(t, 11)
	if errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("the addition path consulted the REMOVAL predicate: %v", err)
	}
	if err != nil {
		t.Fatalf("ADDITION MUST NEVER WAIT: a membership fact must be ACCEPTED while a pre-change lot is mid-flight, got %v", err)
	}

	p := r.app.st.Params
	if len(p.Cohorts) != 2 {
		t.Fatalf("the fact must have added its cohort, got %+v", p.Cohorts)
	}
	// The mid-flight lot and its escrow are untouched by the addition...
	if s := r.app.st.Auctions[r.lot].Status; s != "open" {
		t.Fatalf("the addition disturbed the in-flight lot: status %q", s)
	}
	if r.app.st.Bids[ev1.ID].Status != "leading" {
		t.Fatalf("the addition disturbed the in-flight escrow: status %q", r.app.st.Bids[ev1.ID].Status)
	}
	// ...and the escrow now resolves to the MATERIALISED legacy cohort while the
	// chain sits on the new one. That is the overlap, exactly as the owner
	// described it: old lots on the old cohort, new lots on the new.
	c, err := p.ResolveBidCohort(b.Cohort, b.Proofs)
	if err != nil || c.ID != legacyCohortID {
		t.Fatalf("the mid-flight escrow must resolve to the materialised legacy cohort, got %+v err=%v", c, err)
	}
	if groupKeyX(p.GroupKey) != groupKeyX(r.gkB) {
		t.Fatal("new lots must bind to the new cohort")
	}
}

// ---------------------------------------------------------------------------
// ACCEPTANCE 4 -- the REMOVAL predicate, unit-tested against HAND-BUILT state.
//
// It has NO LIVE CALL SITE: removal is a future fact kind (DESIGN §6.4), and
// nothing in this tree calls removalOrphansEscrow. This test says so by
// construction rather than by implication.

// item4RemovalState hand-builds ONE COHORT PER COMMITTED STATUS plus a cohort
// that holds no escrow, and a second axis of tag-bound cohorts.
//
// ONE STATUS PER COHORT IS THE POINT. The earlier fixture mixed five statuses
// across two cohorts and asserted only their disjunction, so a carve-out in
// escrowProvablyMoved for any single status -- including `won`, the most
// dangerous one, where the settle is due but not executed -- still found a
// different status in the same cohort and left every test green. With one
// status per cohort, a carve-out makes exactly that status's case answer "safe"
// and fail on its own.
func item4RemovalState(t *testing.T) (*State, string) {
	t.Helper()
	gk := func(lead byte) string { return "02" + strings.Repeat(string(lead), 32) }
	key := map[string]string{
		"cohort-1":  gk('a'), // leading
		"cohort-2":  gk('b'), // outbid
		"cohort-3":  gk('c'), // NO escrow -- the accepted case
		"cohort-4":  gk('d'), // won
		"cohort-5":  gk('e'), // lost
		"cohort-6":  gk('f'), // void
		"cohort-7":  gk('g'), // unrecognised (empty) status
		"cohort-8":  gk('h'), // tag-bound leading
		"cohort-9":  gk('i'), // tag-bound outbid
		"cohort-10": gk('j'), // tag-bound void
	}
	members := []ValidatorKey{
		{Pubkey: strings.Repeat("11", 32), Name: "v1", Index: 1},
		{Pubkey: strings.Repeat("22", 32), Name: "v2", Index: 2},
	}
	st := newState()
	st.Params.GroupKey = key["cohort-2"] // repointed past cohort-1, as after a fact
	for _, id := range []string{"cohort-1", "cohort-2", "cohort-3", "cohort-4", "cohort-5",
		"cohort-6", "cohort-7", "cohort-8", "cohort-9", "cohort-10"} {
		st.Params.Cohorts = append(st.Params.Cohorts, Cohort{
			ID: id, Members: members, Threshold: 2, Max: 2, GroupKey: key[id],
		})
	}

	// Bound by the RECORDED id -- one escrow per committed status, alone in its
	// cohort (app.go:472: leading | outbid | won | lost | void).
	for _, b := range []struct{ id, status, cohort string }{
		{"c1-leading", "leading", "cohort-1"},
		{"c2-outbid", "outbid", "cohort-2"},
		{"c4-won", "won", "cohort-4"},
		{"c5-lost", "lost", "cohort-5"},
		{"c6-void", "void", "cohort-6"},
		{"c7-nostatus", "", "cohort-7"},
	} {
		st.Bids[b.id] = &Bid{ID: b.id, Status: b.status, Auction: "lot", Cohort: b.cohort}
	}
	// Bound ONLY by the bid's own committed `pubkeys` tag (the pre-cohort
	// shape), compared x-only.
	for _, b := range []struct{ id, status, cohort string }{
		{"t8-leading", "leading", "cohort-8"},
		{"t9-outbid", "outbid", "cohort-9"},
		{"t10-void", "void", "cohort-10"},
	} {
		bd := fixtureBidWithPubkeysTag(key[b.cohort])
		bd.ID, bd.Status, bd.Cohort, bd.Auction = b.id, b.status, "", "lot"
		st.Bids[bd.ID] = bd
	}
	return st, key["cohort-1"]
}

func TestItem4Acc4RemovalOrphanPredicateIsNotAlwaysRefuse(t *testing.T) {
	st, gkA := item4RemovalState(t)
	canonical := string(st.canonical())
	params, err := json.Marshal(st.Params)
	if err != nil {
		t.Fatal(err)
	}

	// (a) REFUSED, by NAME, for EVERY committed status -- each in a cohort of
	// its own, so a carve-out for that status cannot hide behind a different
	// status in the same cohort. `won` is the case that matters most: the settle
	// is due and signed under this cohort's key, so it is the LEAST safe to
	// declare moved.
	for _, tc := range []struct{ status, cohort string }{
		{"leading", "cohort-1"},
		{"outbid", "cohort-2"},
		{"won", "cohort-4"},
		{"lost", "cohort-5"},
		{"void", "cohort-6"},
		{"", "cohort-7"}, // unrecognised: not proof of anything either
	} {
		tc := tc
		name := tc.status
		if name == "" {
			name = "unrecognised-status"
		}
		t.Run(name, func(t *testing.T) {
			// PIN THE ISOLATION ITSELF: the cohort holds exactly one escrow,
			// and it carries the status this case is about.
			var bound []string
			for id, b := range st.Bids {
				if b.Cohort == tc.cohort {
					bound = append(bound, id+" (status "+fmt.Sprintf("%q", b.Status)+")")
				}
			}
			if len(bound) != 1 || !strings.Contains(bound[0], fmt.Sprintf("%q", tc.status)) {
				t.Fatalf("cohort %s must hold exactly one %q escrow in isolation, got %v",
					tc.cohort, tc.status, bound)
			}
			err := st.removalOrphansEscrow(tc.cohort)
			if !errors.Is(err, ErrMembershipOrphansEscrow) {
				t.Fatalf("%s holds a %q escrow and must be refused with %q, got %v",
					tc.cohort, tc.status, ErrMembershipOrphansEscrow, err)
			}
			if !strings.Contains(err.Error(), ErrMembershipOrphansEscrow.Error()) {
				t.Fatalf("the refusal must be NAMED: %v", err)
			}
			if !strings.Contains(err.Error(), "status "+fmt.Sprintf("%q", tc.status)) {
				t.Fatalf("the refusal must name the status %q: %v", tc.status, err)
			}
		})
	}

	// (a2) The SECOND binding axis: a bid bound only by its own committed
	// `pubkeys` tag is held to the same rule, per cohort.
	for _, id := range []string{"cohort-8", "cohort-9", "cohort-10"} {
		err := st.removalOrphansEscrow(id)
		if !errors.Is(err, ErrMembershipOrphansEscrow) {
			t.Fatalf("%s holds a tag-bound escrow and must be refused with %q, got %v",
				id, ErrMembershipOrphansEscrow, err)
		}
	}

	// (b) ACCEPTED for a cohort that holds NO escrow at all -- "accepted
	// WITHOUT" -- which is what proves it is not "always refuse". cohort-3 is a
	// live cohort with a real key and members; it simply has no bid bound to it.
	if err := st.removalOrphansEscrow("cohort-3"); err != nil {
		t.Fatalf("a cohort holding NO escrow must be removable, got %v", err)
	}

	// (c) It is SCOPED, not global. Nine unsettled escrows across nine cohorts
	// do not make the tenth unremovable: the predicate answers "does THIS
	// cohort hold an escrow?", never "is anything unsettled?".
	if n := len(st.Bids); n != 9 {
		t.Fatalf("setup: the fixture holds Nine unsettled escrows, got %d", n)
	}
	if err := st.removalOrphansEscrow("cohort-3"); err != nil {
		t.Fatalf("other cohorts' escrows must not make cohort-3 unremovable, got %v", err)
	}

	// (d) The CONSERVATIVE default, stated separately so a future carve-out
	// cannot silently start admitting it: a bid whose status is empty or
	// unrecognised is NOT proof that its escrow has moved.
	only := newState()
	only.Params.GroupKey = gkA
	only.Params.Cohorts = []Cohort{{ID: "cohort-1", GroupKey: gkA}}
	only.Bids["unknown-status"] = &Bid{ID: "unknown-status", Cohort: "cohort-1"}
	if err := only.removalOrphansEscrow("cohort-1"); !errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("a bid with no recognised status must still refuse removal, got %v", err)
	}

	// (e) IT IS READ-ONLY. Every refusal and every acceptance leaves the
	// canonical encoding AND the Params encoding byte-identical: a removal
	// refusal must be a non-event, exactly as a refused fact must be.
	if got := string(st.canonical()); got != canonical {
		t.Fatalf("the predicate mutated state:\n got %s\nwant %s", got, canonical)
	}
	if got, err := json.Marshal(st.Params); err != nil || string(got) != string(params) {
		t.Fatalf("the predicate mutated Params (err=%v):\n got %s\nwant %s", err, got, params)
	}
}

// ---------------------------------------------------------------------------
// FIX 1 (MAJOR) -- THE REFUSAL TEXT BECOMES HASHED STATE.
//
// FinalizeBlock records a refusal as Rejection.Reason and appends it to
// State.Rejections; canonical() marshals all of State. So a text that names
// "whichever binding bid Go's map iteration yielded first" gives two validators
// two app hashes for the same block. The predicate visits bids in SORTED id
// order: the decision was already order-independent (an OR), the bytes are now
// too.

// item4SixEscrowState builds ONE cohort holding six leading escrows, inserted
// in the given order.
func item4SixEscrowState(order []string) *State {
	gkA := "02" + strings.Repeat("aa", 32)
	st := newState()
	st.Params.GroupKey = gkA
	st.Params.Cohorts = []Cohort{{ID: "cohort-1", GroupKey: gkA}}
	for _, id := range order {
		st.Bids[id] = &Bid{ID: id, Status: "leading", Auction: "lot", Cohort: "cohort-1"}
	}
	return st
}

func TestItem4Acc4RefusalTextIsDeterministic(t *testing.T) {
	ids := []string{"bid-0", "bid-1", "bid-2", "bid-3", "bid-4", "bid-5"}

	// Two hundred calls on a six-escrow state must yield ONE message. Before the
	// fix this produced six (Go randomises map iteration).
	st := item4SixEscrowState(ids)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		err := st.removalOrphansEscrow("cohort-1")
		if err == nil {
			t.Fatal("want a refusal")
		}
		seen[err.Error()] = true
	}
	if len(seen) != 1 {
		msgs := make([]string, 0, len(seen))
		for m := range seen {
			msgs = append(msgs, m)
		}
		sort.Strings(msgs)
		t.Fatalf("%d distinct refusal texts across 200 calls -- map order leaked into hashed state: %q",
			len(seen), msgs)
	}
	for only := range seen {
		// The named bid is a function of committed facts: the lexicographically
		// first binding id, not a runtime accident.
		if !strings.Contains(only, shortHex("bid-0")) {
			t.Fatalf("the refusal must name the first binding id in sorted order: %q", only)
		}
	}

	// Two states that differ ONLY in insertion order record the same rejection
	// and must therefore produce byte-identical canonical state and Params.
	reversed := []string{"bid-5", "bid-4", "bid-3", "bid-2", "bid-1", "bid-0"}
	a, b := item4SixEscrowState(ids), item4SixEscrowState(reversed)
	ea, eb := a.removalOrphansEscrow("cohort-1"), b.removalOrphansEscrow("cohort-1")
	if ea == nil || eb == nil {
		t.Fatalf("want refusals, got %v and %v", ea, eb)
	}
	rej := func(reason string) []Rejection {
		return []Rejection{{Height: 7, Time: 8, Kind: 1, Pubkey: "pk", Event: "ev", Reason: reason}}
	}
	a.Rejections, b.Rejections = rej(ea.Error()), rej(eb.Error())
	if string(a.canonical()) != string(b.canonical()) {
		t.Fatalf("insertion order changes the app hash:\n a reason: %v\n b reason: %v", ea, eb)
	}
	ja, err := json.Marshal(a.Params)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b.Params)
	if err != nil {
		t.Fatal(err)
	}
	if string(ja) != string(jb) {
		t.Fatalf("insertion order changes Params:\n a %s\n b %s", ja, jb)
	}
}

// ---------------------------------------------------------------------------
// FIX 2 (MAJOR) -- THE COHORT IS RESOLVED INSIDE THE PREDICATE.
//
// The audit's probe: on a repointed chain, Params.legacyCohort() names cohort-1
// but describes it with the CURRENT key. The old predicate took that struct and
// answered nil ("safe to remove") while cohort-1 actually held a leading escrow
// on the OLD key. It now takes the id and resolves it with CohortByID, so the
// caller cannot hand it a cohort that is not the one settlement will use.

func TestItem4Acc4RemovalResolvesTheCohortByID(t *testing.T) {
	gkA := "02" + strings.Repeat("aa", 32)
	gkB := "02" + strings.Repeat("bb", 32)

	st := newState()
	st.Params.GroupKey = gkB // top-level repointed at the NEW cohort
	st.Params.Cohorts = []Cohort{
		{ID: legacyCohortID, GroupKey: gkA},
		{ID: "cohort-2", GroupKey: gkB},
	}
	// One pre-cohort bid: tag gkA, leading -- it will settle under cohort-1.
	pre := fixtureBidWithPubkeysTag(gkA)
	pre.ID, pre.Status, pre.Cohort, pre.Auction = "pre", "leading", "", "lot"
	st.Bids[pre.ID] = pre

	// THE HAZARD, stated as a property of the value: legacyCohort() still names
	// cohort-1 yet now carries gkB. It is not an identity and the predicate no
	// longer accepts one.
	legacy := st.Params.legacyCohort()
	if legacy.ID != legacyCohortID {
		t.Fatalf("setup: legacyCohort() id = %q, want %q", legacy.ID, legacyCohortID)
	}
	if groupKeyX(legacy.GroupKey) != groupKeyX(gkB) || groupKeyX(legacy.GroupKey) == groupKeyX(gkA) {
		t.Fatalf("setup: legacyCohort() must describe cohort-1 with the CURRENT key, got %+v", legacy)
	}

	// THE AUDIT PROBE: cohort-1 must refuse, because the stored cohort-1 is on
	// gkA and still holds the leading escrow.
	err := st.removalOrphansEscrow(legacyCohortID)
	if !errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("predicate(legacyCohort id) = %v, want membership_orphans_escrow", err)
	}
	if !strings.Contains(err.Error(), legacyCohortID) {
		t.Fatalf("the refusal must name cohort-1: %v", err)
	}

	// ...and settlement resolves that same escrow to cohort-1 under gkA. The
	// refusal and the settlement agree; that agreement is the point.
	c, err := st.Params.ResolveBidCohort(pre.Cohort, pre.Proofs)
	if err != nil || c.ID != legacyCohortID || groupKeyX(c.GroupKey) != groupKeyX(gkA) {
		t.Fatalf("settlement must resolve the escrow to cohort-1 on gkA, got %+v err=%v", c, err)
	}

	// cohort-2 is safe: the escrow is not on it. Proves the predicate is still
	// answering per cohort, not always refusing.
	if err := st.removalOrphansEscrow("cohort-2"); err != nil {
		t.Fatalf("cohort-2 holds no escrow and must be removable, got %v", err)
	}

	// A zero id is not a wildcard and an unknown id is not "safe": both refuse
	// BY NAME with the applier's own error.
	for _, id := range []string{"", "cohort-99"} {
		err := st.removalOrphansEscrow(id)
		if !errors.Is(err, ErrMembershipUnknownCohort) {
			t.Fatalf("predicate(%q) = %v, want %q", id, err, ErrMembershipUnknownCohort)
		}
	}

	// The legacy state (no Cohorts at all): cohort-1 is the top-level set and
	// resolves; any other id does not.
	legacyState := newState()
	legacyState.Params.GroupKey = gkA
	mid := fixtureBidWithPubkeysTag(gkA)
	mid.ID, mid.Status = "midflight", "leading"
	legacyState.Bids[mid.ID] = mid
	if err := legacyState.removalOrphansEscrow(legacyCohortID); !errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("a pre-cohort chain's cohort-1 must still refuse while it holds an escrow, got %v", err)
	}
	if err := legacyState.removalOrphansEscrow("cohort-2"); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("cohort-2 does not exist on a cohort-less chain, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// FIX 3 (MINOR) -- AN UNPLACEABLE BID FAILS CLOSED.
//
// Not reachable from committed state today (applyBid stamps a valid id and
// checkSigAllLock pins the tag), but this predicate is the last line of defence
// and it used to answer "safe" for a bid it could not locate. A delayed removal
// is recoverable; a stranded escrow is not.

func TestItem4Acc4UnplaceableBidsFailClosed(t *testing.T) {
	gkA := "02" + strings.Repeat("aa", 32)
	gkB := "02" + strings.Repeat("bb", 32)
	unknownGroup := "02" + strings.Repeat("dd", 32)

	cases := []struct {
		name string
		bid  *Bid
	}{
		// A recorded id the chain does not have. It used to compare unequal to
		// every cohort and be read as "unbound".
		{"absent-recorded-cohort", &Bid{ID: "bad-id", Status: "leading", Auction: "lot", Cohort: "cohort-99"}},
		// Neither an id nor a usable tag.
		{"no-id-no-tag", &Bid{ID: "untagged", Status: "leading", Auction: "lot"}},
		// A tag naming a group the chain does not have (the chain is
		// cohort-bearing, so rule 3's legacy fallback does not apply).
		{"tag-names-unknown-group", func() *Bid {
			b := fixtureBidWithPubkeysTag(unknownGroup)
			b.ID, b.Status, b.Cohort, b.Auction = "orphan-tag", "leading", "", "lot"
			return b
		}()},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			st := newState()
			st.Params.GroupKey = gkB
			st.Params.Cohorts = []Cohort{
				{ID: "cohort-1", GroupKey: gkA},
				{ID: "cohort-2", GroupKey: gkB},
			}
			st.Bids[tc.bid.ID] = tc.bid

			// It must refuse for BOTH cohorts: the predicate cannot prove the
			// bid is unbound, so it must not say either removal is safe.
			for _, id := range []string{"cohort-1", "cohort-2"} {
				err := st.removalOrphansEscrow(id)
				if !errors.Is(err, ErrMembershipOrphansEscrow) {
					t.Fatalf("removal of %s with an unplaceable bid was answered %v, want a refusal", id, err)
				}
				if !errors.Is(err, ErrMembershipUnknownCohort) {
					t.Fatalf("the refusal must name the placement failure with %q: %v", ErrMembershipUnknownCohort, err)
				}
				if !strings.Contains(err.Error(), shortHex(tc.bid.ID)) {
					t.Fatalf("the refusal must name the unplaceable bid: %v", err)
				}
			}

			// POSITIVE CONTROL: the same cohorts answer "safe" once the
			// unplaceable bid is gone. Fail-closed is not always-refuse.
			delete(st.Bids, tc.bid.ID)
			if err := st.removalOrphansEscrow("cohort-1"); err != nil {
				t.Fatalf("an empty cohort must be removable, got %v", err)
			}
		})
	}
}

// TestItem4RemovalPredicateIsRemovalOnly: the SAME state that makes a REMOVAL
// refuse ACCEPTS an ADDITION. That is the whole division of labour this item
// pins, and it is evidence that the predicate has no live call site -- nothing
// on the addition path consults it.
func TestItem4RemovalPredicateIsRemovalOnly(t *testing.T) {
	f := newMembershipFixture(t)
	// A mid-flight escrow bound to the LEGACY set, by its own committed tag.
	pre := fixtureBidWithPubkeysTag(f.state.Params.GroupKey)
	pre.ID, pre.Status = "midflight", "leading"
	f.state.Bids[pre.ID] = pre

	// The REMOVAL predicate refuses: the legacy cohort still holds that escrow.
	// It is named by ID; on a cohort-less chain that id resolves to the
	// top-level set, and on a repointed chain to the STORED entry.
	if err := f.state.removalOrphansEscrow(legacyCohortID); !errors.Is(err, ErrMembershipOrphansEscrow) {
		t.Fatalf("a mid-flight escrow must make a REMOVAL refuse, got %v", err)
	}

	// ...and the ADDITION on the very same state is ACCEPTED and APPLIED.
	ev, _ := f.fact(t, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("the ADDITION on the same state must be accepted, got %v", err)
	}

	// The addition did NOT touch the pre-change escrow; it only gave it a
	// durable cohort to settle under.
	if len(f.state.Params.Cohorts) != 2 || f.state.Bids[pre.ID].Status != "leading" {
		t.Fatalf("the addition must leave the in-flight escrow alone: %+v", f.state.Bids[pre.ID])
	}
	c, err := f.state.Params.ResolveBidCohort(f.state.Bids[pre.ID].Cohort, pre.Proofs)
	if err != nil || c.ID != legacyCohortID {
		t.Fatalf("the in-flight escrow must resolve to the materialised legacy cohort, got %+v err=%v", c, err)
	}
}

// ---------------------------------------------------------------------------
// ACCEPTANCE 5 -- cohorts bind to BIDS/ESCROWS, not to lots.

func TestItem4Acc5CohortsBindToBidsNotLots(t *testing.T) {
	r := newItem4Rig(t)
	alice, bob := newBidder(t), newBidder(t)

	// ONE lot. Alice's escrow is admitted BEFORE the fact...
	evA, txA := r.mint.bidTx(t, r.app, alice, r.lot, 200, "e1")
	finalize(t, r.app, 11, tNow+1, txA)

	// ...the fact lands, repointing the chain at cohort-2...
	if err := r.applyFact(t, 11); err != nil {
		t.Fatalf("the addition must be accepted: %v", err)
	}
	finalize(t, r.app, 12, tNow+2)

	// ...and Bob's escrow on the SAME LOT is admitted AFTER it.
	evB, txB := r.mint.bidTx(t, r.app, bob, r.lot, 250, "e2")
	finalize(t, r.app, 13, tNow+3, txB)

	bA, bB := r.app.st.Bids[evA.ID], r.app.st.Bids[evB.ID]
	if bA == nil || bB == nil {
		t.Fatal("setup: both bids must be committed")
	}
	// ONE LOT, two escrows: a lot cannot be the unit of cohort binding.
	if bA.Auction != bB.Auction {
		t.Fatalf("setup: the two escrows must be on ONE lot, got %s and %s", shortHex(bA.Auction), shortHex(bB.Auction))
	}
	if bA.Auction != r.lot {
		t.Fatalf("setup: the lot = %s, want %s", shortHex(bA.Auction), shortHex(r.lot))
	}
	// Each escrow resolves to its OWN cohort.
	p := r.app.st.Params
	cA, err := p.ResolveBidCohort(bA.Cohort, bA.Proofs)
	if err != nil {
		t.Fatalf("the pre-fact escrow must resolve: %v", err)
	}
	cB, err := p.ResolveBidCohort(bB.Cohort, bB.Proofs)
	if err != nil {
		t.Fatalf("the post-fact escrow must resolve: %v", err)
	}
	if cA.ID != legacyCohortID || groupKeyX(cA.GroupKey) != groupKeyX(r.gkA) {
		t.Fatalf("the pre-fact escrow resolved to %+v, want cohort-1 on gkA", cA)
	}
	if cB.ID != "cohort-2" || groupKeyX(cB.GroupKey) != groupKeyX(r.gkB) {
		t.Fatalf("the post-fact escrow resolved to %+v, want cohort-2 on gkB", cB)
	}
	if cA.ID == cB.ID {
		t.Fatal("two escrows on one lot must be able to sit on different cohorts")
	}

	// Close the lot: Bob's leg wins, Alice's is lost. Both outcomes are due at
	// once, on one lot, on two cohorts -- and ONE pass settles each under its
	// own cohort's key.
	finalize(t, r.app, 14, tNow+101)
	if got := r.app.st.Auctions[r.lot].Status; got != "closed" {
		t.Fatalf("setup: the lot must be closed, got %q", got)
	}
	if got := r.app.st.Bids[evB.ID].Status; got != "won" {
		t.Fatalf("setup: the winning leg = %q, want won", got)
	}
	if got := r.app.st.Bids[evA.ID].Status; got != "lost" {
		t.Fatalf("setup: the losing leg = %q, want lost", got)
	}

	rc := item3Coordinator(t, r.app, r.k1, r.p1, r.p2)
	rec := &recordingRelay{}
	state := item3Settle(t, r.app, rc, r.p1.pub, rec)
	if !state.signed[evA.ID+"|refund"] {
		t.Fatal("the losing leg's refund did not settle")
	}
	if !state.signed[evB.ID+"|settle"] {
		t.Fatal("the winning leg's payout did not settle")
	}
	evA1451, evB1451 := item4CommitteeEvent(rec, evA.ID), item4CommitteeEvent(rec, evB.ID)
	if evA1451 == nil || evB1451 == nil {
		t.Fatalf("both legs must publish a KindCommitteeSignature event: loser=%v winner=%v", evA1451 != nil, evB1451 != nil)
	}
	if err := item4VerifiesUnder(evA1451, r.gkA); err != nil {
		t.Fatalf("the losing leg must settle under cohort-1's key: %v", err)
	}
	if err := item4VerifiesUnder(evB1451, r.gkB); err != nil {
		t.Fatalf("the winning leg must settle under cohort-2's key: %v", err)
	}
}

// ---------------------------------------------------------------------------
// RETENTION -- the count-cap decision, made in code.
//
// DECISION: NO COUNT CAP. Cohorts is append-only and nothing bounds its length.
// A cap would be a NEW refusal surface with no commensurate benefit, because the
// safe case is already refused by the removal rule (acceptance 4) and an
// addition is never refused at all. A superseded cohort stays signable
// indefinitely: acceptance 1 demonstrates the CHAIN-STATE half end to end (its
// entry and key survive every later append). THE CAVEAT: chain state is not the
// whole condition. Signing also needs the node's per-cohort share on disk
// (loadShareForCohort, frost.go:236-238), so an operator who deletes
// config/cohorts/<id>/frost_key.json or never wrote it makes that cohort
// un-signable even though the chain still lists it. The chain alone is
// necessary, not sufficient. The operator policy (keep at most two live) stays a
// policy -- the chain does not enforce it.
//
// The only two writes to Params.Cohorts in the tree are APPENDS
// (app.go:366 in MaterialiseLegacyCohort, membershipfact.go:664 in
// applyMembership). Neither removes, rewrites or caps an entry.

func TestItem4RetentionIsAppendOnlyWithNoCountCap(t *testing.T) {
	gk1 := "02" + strings.Repeat("11", 32)
	gk2 := "02" + strings.Repeat("22", 32)
	gk3 := "02" + strings.Repeat("33", 32)
	members := []ValidatorKey{
		{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1},
		{Pubkey: strings.Repeat("b2", 32), Name: "v2", Index: 2},
	}
	pkg := func(gk string) json.RawMessage { return json.RawMessage(`{"verifying_key":"` + gk + `"}`) }

	st := newState()
	st.Params.GroupKey = gk2
	st.Params.Validators = members
	st.Params.Threshold = 2
	st.Params.FrostPublic = pkg(gk2)
	bundle := &MintBundle{MintURL: "https://mint.example.test", KeysetID: testKeysetID, Keys: testKeysetKeys()}
	first := Cohort{ID: legacyCohortID, Members: members, Threshold: 2, Max: 2, GroupKey: gk1, FrostPublic: pkg(gk1), CreatedH: 1, Mint: bundle}
	second := Cohort{ID: "cohort-2", Members: members, Threshold: 2, Max: 2, GroupKey: gk2, FrostPublic: pkg(gk2), CreatedH: 10, Mint: bundle}
	st.Params.Cohorts = []Cohort{first, second}
	wantFirst, _ := json.Marshal(first)
	wantSecond, _ := json.Marshal(second)

	third := MembershipFactContent{
		CohortID: "cohort-3", Members: members, Threshold: 2, Max: 2,
		GroupKey: gk3, FrostPublic: pkg(gk3), Height: 20,
	}
	// Appending a THIRD cohort is not refused: there is no cap to hit.
	if err := st.applyMembership(&third); err != nil {
		t.Fatalf("appending a third cohort must not be refused: %v", err)
	}
	p := st.Params
	if len(p.Cohorts) != 3 {
		t.Fatalf("cohorts = %d, want 3 (append-only, no cap): %+v", len(p.Cohorts), p.Cohorts)
	}
	// The superseded entries are BYTE-IDENTICAL: nothing was removed, rewritten
	// or re-minted on the way past.
	gotFirst, _ := json.Marshal(p.Cohorts[0])
	gotSecond, _ := json.Marshal(p.Cohorts[1])
	if string(gotFirst) != string(wantFirst) {
		t.Fatalf("the legacy entry was rewritten:\n got %s\nwant %s", gotFirst, wantFirst)
	}
	if string(gotSecond) != string(wantSecond) {
		t.Fatalf("the superseded entry was rewritten:\n got %s\nwant %s", gotSecond, wantSecond)
	}
	if p.Cohorts[2].ID != "cohort-3" || p.Cohorts[2].CreatedH != 20 {
		t.Fatalf("the new cohort = %+v, want cohort-3 created at 20", p.Cohorts[2])
	}
	// The top-level fields are the CURRENT set, repointed at the newest cohort.
	if groupKeyX(p.GroupKey) != groupKeyX(gk3) {
		t.Fatal("the top-level fields must be repointed at the newest cohort")
	}
}
