package main

// REVIEW-FIX acceptance tests for spec Item 3 (branch feat/item-3-cohort-signing).
//
// Each test below FAILS on 659e211 and passes only with its fix:
//
//	A  a legacy config/frost_key.json must not shadow config/cohorts/<c>/frost_key.json
//	B  a /frost/commit transport failure must keep its cause, not become "offline"
//	C  a cohort with no member list is refused by name, never replaced by the
//	   chain-level roster captured at startup
//	D  the coordinator resolves the cohort from the committed BID and refuses a
//	   request whose cohort field disagrees with it
//	E  a mis-addressed peer is refused BY NAME, naming the expected and the
//	   answering identity

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// FIX A — the legacy file must fall through to the cohort scan.

// item3FixAHome builds a home with the legacy single-cohort file ONLY.
func item3FixALegacy(t *testing.T, home string, participant int, groupKey string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, "config", "frost_key.json"), frostKeyFile{
		Participant: participant,
		KeyPackage:  json.RawMessage(`{"legacy":true}`),
		GroupKey:    groupKey,
	})
}

// TestItem3FixACohortShareWinsOverTheLegacyFile is the parent's probe: a home
// with BOTH layouts must load the cohort share, whatever the legacy file says.
func TestItem3FixACohortShareWinsOverTheLegacyFile(t *testing.T) {
	const oldGroup = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const newGroup = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	me, other := newKey(t), newKey(t)
	myPub := NostrPubkeyHex(me)
	// This node is #2 in the new cohort's roster, and runs as -i 2 locally.
	roster := []ValidatorKey{
		{Pubkey: NostrPubkeyHex(other), Name: "v1", Index: 1},
		{Pubkey: myPub, Name: "v2", Index: 2},
	}
	posIdx := 1

	t.Run("participant mismatch (the parent's probe)", func(t *testing.T) {
		home := t.TempDir()
		// `arena init` wrote this for the genesis key: participant 1.
		item3FixALegacy(t, home, 1, oldGroup)
		item3WriteShare(t, home, "cohort-2", newGroup, json.RawMessage(`{"cohort":true}`))

		fk, src, err := loadShareForGroup(home, newGroup, roster, myPub, posIdx)
		if err != nil {
			t.Fatalf("a legacy file for another participant shadowed the cohort: %v", err)
		}
		if !strings.Contains(src, filepath.Join("cohorts", "cohort-2")) {
			t.Fatalf("share came from %q, want the cohort-2 directory — the legacy file shadowed it", src)
		}
		if fk.Participant != 2 {
			t.Fatalf("participant = %d, want the ROSTER index 2", fk.Participant)
		}
	})

	t.Run("group mismatch (the onboarding flow)", func(t *testing.T) {
		home := t.TempDir()
		// The same participant number, but for the OLD (genesis) group: this is
		// the state of every existing validator after a repoint.
		item3FixALegacy(t, home, 2, oldGroup)
		item3WriteShare(t, home, "cohort-2", newGroup, json.RawMessage(`{"cohort":true}`))

		fk, src, err := loadShareForGroup(home, newGroup, roster, myPub, posIdx)
		if err != nil {
			t.Fatalf("a legacy file for an older group shadowed the cohort: %v", err)
		}
		if !strings.Contains(src, filepath.Join("cohorts", "cohort-2")) || fk.Participant != 2 {
			t.Fatalf("share came from %q as participant %d, want the cohort-2 directory as 2", src, fk.Participant)
		}
	})

	// The control: without the legacy file the same home loads. This is what
	// the parent's probe called the working case; the two subtests above must
	// behave like it, so the suite cannot pass vacuously.
	t.Run("control: cohort directory only", func(t *testing.T) {
		home := t.TempDir()
		item3WriteShare(t, home, "cohort-2", newGroup, json.RawMessage(`{"cohort":true}`))
		fk, src, err := loadShareForGroup(home, newGroup, roster, myPub, posIdx)
		if err != nil || fk.Participant != 2 || !strings.Contains(src, "cohort-2") {
			t.Fatalf("control failed: %q %d %v", src, fk.Participant, err)
		}
	})

	// The negative: NOTHING matches. That must stay a loud, NAMED refusal --
	// never a silent fallback to whatever file happens to be there.
	t.Run("neither layout matches the requested group", func(t *testing.T) {
		home := t.TempDir()
		item3FixALegacy(t, home, 1, oldGroup)
		item3WriteShare(t, home, "cohort-9", oldGroup, json.RawMessage(`{"cohort":true}`))
		_, _, err := loadShareForGroup(home, newGroup, roster, myPub, posIdx)
		if err == nil {
			t.Fatal("a home whose only shares are for another group must fail loudly")
		}
		if !strings.Contains(err.Error(), filepath.Join("config", "frost_key.json")) {
			t.Fatalf("the refusal must name the legacy path it found: %v", err)
		}
		if !strings.Contains(err.Error(), "cohort-9") {
			t.Fatalf("the refusal must name the cohorts it found: %v", err)
		}
	})
}

// TestItem3FixAExistingValidatorSignsForANewerCohort is the LIVE consequence:
// every existing validator keeps its legacy file and must still sign, THROUGH
// THE REAL HANDLERS, for a cohort whose key is newer than that file.
func TestItem3FixAExistingValidatorSignsForANewerCohort(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item3Ceremony(t)
	k1, k2 := item3SortedKeys(t)

	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)

	// `arena init` wrote one of these on every existing validator, for the
	// genesis key. The chain has since repointed; the file is stale.
	oldKey := "02" + strings.Repeat("cc", 32)
	for i, p := range []*item3Peer{p1, p2} {
		item3FixALegacy(t, p.home, i+1, oldKey)
	}
	// `arena dkg` wrote the new cohort's share to each machine only now.
	item3WriteShare(t, p1.home, "cohort-2", gk, keys[0])
	item3WriteShare(t, p2.home, "cohort-2", gk, keys[1])

	app.st.Params.GroupKey = oldKey
	app.st.Params.FrostPublic = json.RawMessage(`{"verifying_key":"` + oldKey + `"}`)
	app.st.Params.Threshold = 2
	app.st.Params.Validators = []ValidatorKey{
		{Pubkey: p1.pub, Name: "v1", Index: 1},
		{Pubkey: p2.pub, Name: "v2", Index: 2},
	}
	app.st.Params.Cohorts = []Cohort{{
		ID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: p1.pub, Name: "v1", Index: 1},
			{Pubkey: p2.pub, Name: "v2", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: gk, FrostPublic: pkp, CreatedH: 100, Mint: mintBundleOf(app.st.Params),
	}}
	app.st.Bids[bidEv.ID].Cohort = "cohort-2"
	finalize(t, app, 12, tNow+2)

	rc := item3Coordinator(t, app, k1, p1, p2)
	rec := &recordingRelay{}
	state := item3Settle(t, app, rc, p1.pub, rec)
	if !state.signed[bidEv.ID+"|refund"] {
		t.Fatal("a validator holding a stale legacy file could not sign for the new cohort — the onboarding flow is blocked")
	}
	evs := eventsOfKind(rec, KindCommitteeSignature)
	if len(evs) != 1 {
		t.Fatalf("published committee signatures = %d, want 1", len(evs))
	}
	roster := map[string]ValidatorKey{evs[0].Pubkey: {Pubkey: evs[0].Pubkey}}
	if _, err := ParseCommitteeSignature(evs[0], roster, gk); err != nil {
		t.Fatalf("the aggregate must verify under the NEW cohort's key: %v", err)
	}
}

// ---------------------------------------------------------------------------
// FIX B — the round must carry the real cause of a failed post.

func TestItem3FixBTheRoundKeepsTheMeshFailure(t *testing.T) {
	c := Cohort{
		ID: "cohort-1", Threshold: 2, Max: 2,
		Members: []ValidatorKey{
			{Pubkey: "02" + strings.Repeat("11", 32), Index: 1},
			{Pubkey: "02" + strings.Repeat("22", 32), Index: 2},
		},
		GroupKey: "02" + strings.Repeat("33", 32),
	}
	req, err := json.Marshal(SignReq{Bid: "bid1", Outcome: "refund", Cohort: "cohort-1"})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no mesh address for a member", func(t *testing.T) {
		rc := &releaseCoordinator{peers: nil, id: 1, sk: newKey(t)}
		var res releaseResult
		if code, _ := rc.round(req, map[int]bool{}, &res, c); code != 409 {
			t.Fatalf("code = %d, want 409", code)
		}
		// The address fault must reach the operator BY NAME -- the name being
		// the IDENTITY (Item 8): "peer 2" named a position, which is exactly the
		// addressing this item removes, and "offline" named nothing.
		if !strings.Contains(res.Error, "no mesh address") {
			t.Fatalf("the refusal lost the address fault: %q", res.Error)
		}
		if !strings.Contains(res.Error, c.Members[0].Pubkey) {
			t.Fatalf("the refusal does not name the unaddressed identity %s: %q", c.Members[0].Pubkey, res.Error)
		}
		if strings.Contains(res.Error, "offline") {
			t.Fatalf("the refusal flattened the cause to %q: %q", "offline", res.Error)
		}
	})

	t.Run("no signing identity", func(t *testing.T) {
		rc := &releaseCoordinator{peers: meshPositionalTable(t, "127.0.0.1:1"), id: 1}
		var res releaseResult
		rc.round(req, map[int]bool{}, &res, c)
		if !strings.Contains(res.Error, "no signing identity") {
			t.Fatalf("the refusal lost the missing-identity cause: %q", res.Error)
		}
	})

	t.Run("a peer that does not identify itself", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"participant":1,"session":"s","message":"m","commitments":{}}`)
		}))
		defer srv.Close()
		addr := strings.TrimPrefix(srv.URL, "http://")
		rc := &releaseCoordinator{peers: meshPositionalTable(t, addr, addr), id: 1, sk: newKey(t), client: srv.Client()}
		var res releaseResult
		rc.round(req, map[int]bool{}, &res, c)
		if !strings.Contains(res.Error, "did not identify itself") {
			t.Fatalf("an unidentified responder must be refused by name: %q", res.Error)
		}
	})

	// The reviewers' probe: a cohort larger than the FOUR-entry peer table. The
	// fifth member is unaddressable, and that must be a NAMED liveness fault --
	// never the old generic "offline", and never a bare position.
	//
	// Item 8 makes this shape unnecessary (a five-member cohort IS addressable --
	// TestItem8Acc1...), but the refusal must still be the named one: a member
	// the table cannot address is a liveness fault with an identity on it.
	t.Run("a cohort larger than the positional addresses named", func(t *testing.T) {
		big := Cohort{ID: "cohort-big", Threshold: 2, Max: 5}
		for i := 0; i < 5; i++ {
			big.Members = append(big.Members, ValidatorKey{Pubkey: strings.Repeat(string(rune('a'+i)), 64), Index: i + 1})
		}
		rc := &releaseCoordinator{
			peers:  meshPositionalTable(t, "127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4"),
			id:     1,
			sk:     newKey(t),
			client: &http.Client{Timeout: 500 * time.Millisecond},
		}
		var res releaseResult
		rc.round(req, map[int]bool{}, &res, big)
		if !strings.Contains(res.Error, "no mesh address") {
			t.Fatalf("the unaddressable fifth member must be refused by name: %q", res.Error)
		}
		if !strings.Contains(res.Error, big.Members[4].Pubkey) {
			t.Fatalf("the refusal must name the fifth member's IDENTITY %s: %q", big.Members[4].Pubkey, res.Error)
		}
		if strings.Contains(res.Error, "offline") {
			t.Fatalf("the refusal flattened the cause to %q: %q", "offline", res.Error)
		}
	})
}

// ---------------------------------------------------------------------------
// FIX C — a cohort with no member list is a broken state, refused by name.

func TestItem3FixCCohortWithNoMemberListIsRefused(t *testing.T) {
	me := newKey(t)
	myPub := NostrPubkeyHex(me)

	t.Run("the election refuses it", func(t *testing.T) {
		st := newState()
		// The chain-level roster WOULD elect this node, which is exactly the
		// roster the old code substituted.
		st.Params.Validators = []ValidatorKey{{Pubkey: myPub, Name: "v1", Index: 1}}
		st.Params.Cohorts = []Cohort{{ID: "cohort-2", Threshold: 2, Max: 2,
			GroupKey: "02" + strings.Repeat("44", 32)}}
		st.Bids["bid1"] = &Bid{ID: "bid1", Cohort: "cohort-2"}

		_, _, err := electionRankFor(st, dueMove{Bid: st.Bids["bid1"]}, myPub)
		if err == nil {
			t.Fatal("a cohort with no member list must be refused, not elected")
		}
		if !strings.Contains(err.Error(), "no member list") {
			t.Fatalf("the refusal must name the fault: %v", err)
		}
	})

	t.Run("the settlement pass does not substitute the chain-level roster", func(t *testing.T) {
		app, _, _, ev := dueRefundApp(t)
		app.st.Params.Validators = []ValidatorKey{{Pubkey: myPub, Name: "v1", Index: 1}}
		app.st.Params.Cohorts = []Cohort{{ID: "cohort-2", Threshold: 2, Max: 2,
			GroupKey: "02" + strings.Repeat("44", 32), Mint: mintBundleOf(app.st.Params)}}
		app.st.Bids[ev.ID].Cohort = "cohort-2"
		finalize(t, app, 12, tNow+2)

		canonical := app.st.canonical()
		params, err := json.Marshal(app.st.Params)
		if err != nil {
			t.Fatal(err)
		}
		rec := &recordingRelay{}
		pub := newTestPublisher(t, app, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
		fake := &fakeCommitteeSigner{code: 200, res: releaseResult{}}
		state := newSignerState()
		settlementTick(app, pub, fake, myPub, state)

		if fake.calls != 0 {
			t.Fatal("the pass substituted the chain-level roster for a cohort with no member list")
		}
		if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 0 {
			t.Fatalf("published committee-signature events = %d, want 0", got)
		}
		if !bytes.Equal(canonical, app.st.canonical()) {
			t.Fatal("a refusal must leave State.canonical() byte-identical")
		}
		after, err := json.Marshal(app.st.Params)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(params, after) {
			t.Fatal("a refusal must leave json.Marshal(Params) byte-identical")
		}
	})
}

// ---------------------------------------------------------------------------
// FIX D — the coordinator must not be handed a cohort the bid does not bind.

func TestItem3FixDReleaseRefusesACohortThatIsNotTheBids(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	oldKey := "02" + strings.Repeat("55", 32)
	newGroupKey := "02" + strings.Repeat("66", 32)
	members := []ValidatorKey{
		{Pubkey: "02" + strings.Repeat("77", 32), Name: "v1", Index: 1},
		{Pubkey: "02" + strings.Repeat("88", 32), Name: "v2", Index: 2},
	}
	app.st.Params.GroupKey = newGroupKey
	app.st.Params.Threshold = 2
	app.st.Params.Cohorts = []Cohort{
		{ID: "cohort-1", Members: members, Threshold: 2, Max: 2, GroupKey: oldKey, Mint: mintBundleOf(app.st.Params)},
		{ID: "cohort-2", Members: members, Threshold: 2, Max: 2, GroupKey: newGroupKey, Mint: mintBundleOf(app.st.Params)},
	}
	// The committed bid is escrowed on cohort-1.
	app.st.Bids[bidEv.ID].Cohort = "cohort-1"
	finalize(t, app, 12, tNow+2)

	canonical := app.st.canonical()
	rc := &releaseCoordinator{
		params: func() Params { return committedParams(app) },
		bidCohort: func(bidID string) (Cohort, error) {
			return cohortForBid(app, bidID)
		},
		peers: meshPositionalTable(t, "127.0.0.1:1", "127.0.0.1:2"),
		id:    1,
		sk:    newKey(t),
	}

	// A request naming a cohort that EXISTS but is not the bid's: refused by
	// name, naming both, before any peer is contacted.
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-2"})
	if code != 409 {
		t.Fatalf("code = %d, want 409", code)
	}
	if !strings.Contains(res.Error, "cohort-2") || !strings.Contains(res.Error, "cohort-1") {
		t.Fatalf("the refusal must name the requested and the bid's cohort: %q", res.Error)
	}
	if strings.Contains(res.Error, "mesh address") || strings.Contains(res.Error, "no mesh") {
		t.Fatalf("the coordinator reached the mesh before checking the bid: %q", res.Error)
	}

	// The control: the bid's OWN cohort is not refused by that check.
	_, ok := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-1"})
	if strings.Contains(ok.Error, "refusing to sign under a cohort") {
		t.Fatalf("a matching cohort must not be refused as a mismatch: %q", ok.Error)
	}

	// Fail CLOSED: a coordinator that cannot consult committed bids cannot check
	// the cohort against the bid, so it refuses instead of signing blind.
	bare := &releaseCoordinator{params: func() Params { return committedParams(app) }}
	if code, res := bare.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-1"}); code != 409 ||
		!strings.Contains(res.Error, "no committed-bid accessor") {
		t.Fatalf("a coordinator with no committed-bid accessor must refuse by name: %d %q", code, res.Error)
	}
	if !bytes.Equal(canonical, app.st.canonical()) {
		t.Fatal("a refusal must leave State.canonical() byte-identical")
	}
}

// ---------------------------------------------------------------------------
// FIX E — a mis-addressed peer fails BY NAME.

func TestItem3FixEMisAddressedPeerIsNamed(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item3Ceremony(t)
	k1, k2 := item3SortedKeys(t)

	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)
	item3WriteShare(t, p1.home, "cohort-2", gk, keys[0])
	item3WriteShare(t, p2.home, "cohort-2", gk, keys[1])

	// The COHORT lists p2 first. The coordinator's peer table is in the OTHER
	// order (chain-index order), so position 1 holds p1: a mis-address.
	app.st.Params.GroupKey = gk
	app.st.Params.Threshold = 2
	app.st.Params.Validators = []ValidatorKey{
		{Pubkey: p1.pub, Name: "v1", Index: 1},
		{Pubkey: p2.pub, Name: "v2", Index: 2},
	}
	app.st.Params.Cohorts = []Cohort{{
		ID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: p2.pub, Name: "v2", Index: 1},
			{Pubkey: p1.pub, Name: "v1", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: gk, FrostPublic: pkp, Mint: mintBundleOf(app.st.Params),
	}}
	app.st.Bids[bidEv.ID].Cohort = "cohort-2"
	finalize(t, app, 12, tNow+2)

	rc := item3Coordinator(t, app, k1, p1, p2)
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-2"})
	if code == 200 {
		t.Fatal("a mis-addressed round must not produce a signature")
	}
	// The refusal must name the identity the cohort expected AND the one that
	// actually answered, so an operator can tell a wrong peer table from a
	// wrong roster.
	if !strings.Contains(res.Error, shortHex(p1.pub)) {
		t.Fatalf("the refusal does not name the peer that answered (%s): %q", shortHex(p1.pub), res.Error)
	}
	if !strings.Contains(res.Error, shortHex(p2.pub)) {
		t.Fatalf("the refusal does not name the peer the cohort expected (%s): %q", shortHex(p2.pub), res.Error)
	}
	if !strings.Contains(res.Error, "mis-addressed") {
		t.Fatalf("the refusal is not named a mis-address: %q", res.Error)
	}

	// And the live pass must not settle or publish on it.
	rec := &recordingRelay{}
	state := item3Settle(t, app, rc, p1.pub, rec)
	if state.signed[bidEv.ID+"|refund"] {
		t.Fatal("a mis-addressed round marked the move signed")
	}
	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 0 {
		t.Fatalf("published committee-signature events = %d, want 0", got)
	}
}
