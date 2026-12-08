package main

// ITEM 3 acceptance tests: cohort-aware signing, quorum, election roster, mesh
// roster, the node's own share, the public key package -- AND the verification
// half.
//
// These deliberately reference the new per-cohort API (releaseCohort,
// cohortMax/cohortMin, loadShareForCohort, verifyMeshEnvelopeFor,
// electionRankFor, committeeGroupKeyFor, the coordinator's live `params
// func() Params`, the two new settlementTick/runSettlementSigner signatures),
// so the file does NOT COMPILE until Item 3 lands: that is the "fails before
// the change" evidence for the whole item, exactly as cohort_item1_test.go
// documents for Item 1.
//
// The two integration tests drive the REAL settlement pass (settlementTick ->
// settlementSign -> the release coordinator -> real signed mesh envelopes ->
// the real /frost/commit and /frost/sign handlers -> the real arena-frost
// binary), so nothing in the signing path is faked except the relay sink.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// ---------------------------------------------------------------------------
// Helpers

// item3Sign is a plain BIP-340 signature over sha256(msg) under sk. It stands
// in for a FROST aggregate when a test needs a signature under a CHOSEN key
// (the real aggregate is exercised by the two integration tests).
func item3Sign(t *testing.T, sk *btcec.PrivateKey, msg string) string {
	t.Helper()
	h := sha256Sum(msg)
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return hex.EncodeToString(sig.Serialize())
}

// item3Compressed is the 33-byte compressed encoding of a key, i.e. the shape
// a chain commits as a group key.
func item3Compressed(sk *btcec.PrivateKey) string {
	return hex.EncodeToString(sk.PubKey().SerializeCompressed())
}

// item3SortedKeys returns two keys with keys[0] having the lexically smaller
// pubkey, so settlementRank(keys, keys[0].pub) == 0 (the elected rank).
func item3SortedKeys(t *testing.T) (*btcec.PrivateKey, *btcec.PrivateKey) {
	t.Helper()
	a, b := newKey(t), newKey(t)
	if NostrPubkeyHex(a) <= NostrPubkeyHex(b) {
		return a, b
	}
	return b, a
}

// item3Keys3 returns three keys ordered by pubkey (a < b < c), so a rank test
// can tell "the cohort's member list" from "the chain-level roster".
func item3Keys3(t *testing.T) (a, b, c *btcec.PrivateKey) {
	t.Helper()
	ks := []*btcec.PrivateKey{newKey(t), newKey(t), newKey(t)}
	sort.Slice(ks, func(i, j int) bool { return NostrPubkeyHex(ks[i]) < NostrPubkeyHex(ks[j]) })
	return ks[0], ks[1], ks[2]
}

// item3Ceremony runs a REAL 2-of-2 FROST ceremony with arena-frost. FROST
// cannot do 1-of-1 (the tool rejects min=1), so a test ceremony is 2-of-2.
func item3Ceremony(t *testing.T) (keys []json.RawMessage, pkp json.RawMessage, groupKey string) {
	t.Helper()
	if os.Getenv("ARENA_FROST") == "" {
		t.Skip("ARENA_FROST is not set, so no real FROST ceremony can run")
	}
	var err error
	keys, pkp, groupKey, err = frostDKG(2, 2)
	if err != nil {
		t.Fatalf("2-of-2 ceremony: %v", err)
	}
	return keys, pkp, groupKey
}

// item3WriteShare writes the distributed layout `arena dkg` produces:
// config/cohorts/<cohort>/frost_key.json (no participant field -- the index is
// a property of the roster).
func item3WriteShare(t *testing.T, home, cohortID, groupKey string, kp json.RawMessage) {
	t.Helper()
	dir := filepath.Join(home, "config", "cohorts", cohortID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "frost_key.json"), map[string]any{"group_key": groupKey, "key_package": kp})
}

// item3Peer is one mesh peer: its own home, its own verdict identity and a
// listener wired to the REAL /frost/commit and /frost/sign handlers.
type item3Peer struct {
	home string
	sk   *btcec.PrivateKey
	pub  string
	srv  *httptest.Server
}

func item3NewPeer(t *testing.T, app *App, ss *frostSessions, sk *btcec.PrivateKey, idx int) *item3Peer {
	t.Helper()
	home := t.TempDir()
	myPub := NostrPubkeyHex(sk)
	pos := idx - 1
	mux := http.NewServeMux()
	mux.HandleFunc("/frost/commit", func(w http.ResponseWriter, r *http.Request) {
		handleCommit(w, r, app, ss, pos, home, myPub, pos)
	})
	mux.HandleFunc("/frost/sign", func(w http.ResponseWriter, r *http.Request) {
		handleShare(w, r, app, ss, pos, home, myPub, pos)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &item3Peer{home: home, sk: sk, pub: myPub, srv: srv}
}

func (p *item3Peer) addr() string { return strings.TrimPrefix(p.srv.URL, "http://") }

// item3Coordinator builds a coordinator over LIVE app state (never a Params
// captured at startup), posting to the given peers in cohort-member order.
//
// The table is POSITIONAL (bare host:port entries, slot i = participant i+1):
// that is the single-host shape these Item 3 cases were written against, and it
// is why FIX E's mis-address check stays reachable. Item 8's identity-keyed
// table is exercised in meshpeers_item8_test.go.
func item3Coordinator(t *testing.T, app *App, sk *btcec.PrivateKey, peers ...*item3Peer) *releaseCoordinator {
	t.Helper()
	addrs := make([]string, 0, len(peers))
	for _, p := range peers {
		addrs = append(addrs, p.addr())
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	return &releaseCoordinator{
		params: func() Params {
			var p Params
			app.Read(func(s *State) { p = s.Params })
			return p
		},
		// The cohort is the BID's (review FIX D), so a coordinator over live
		// app state resolves it from that same state.
		bidCohort: func(bidID string) (Cohort, error) { return cohortForBid(app, bidID) },
		peers:     meshPositionalTable(t, addrs...),
		client:    cl,
		sk:        sk,
	}
}

// item3Settle runs ONE real settlement pass and returns the pass's state. The
// chain-level fallback roster is nil, so every rank MUST come from the move's
// cohort -- a surface that fell back would elect nobody and sign nothing.
func item3Settle(t *testing.T, app *App, rc *releaseCoordinator, myPub string, rec *recordingRelay) *signerState {
	t.Helper()
	pub := newTestPublisher(t, app, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	state := newSignerState()
	settlementTick(app, pub, rc, myPub, state)
	return state
}

// ---------------------------------------------------------------------------
// Acceptance 4 + the signing half: a bid with an EMPTY cohort on a
// cohort-less chain settles under the TOP-LEVEL key.

func TestItem3Acc4LegacyBidSettlesUnderTheTopLevelKey(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item3Ceremony(t)
	k1, k2 := item3SortedKeys(t)

	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)
	item3WriteShare(t, p1.home, "cohort-1", gk, keys[0])
	item3WriteShare(t, p2.home, "cohort-1", gk, keys[1])

	// Cohorts == nil: the top-level fields ARE the legacy set (Item 1 rule 2).
	app.st.Params.GroupKey = gk
	app.st.Params.FrostPublic = pkp
	app.st.Params.Threshold = 2
	app.st.Params.Validators = []ValidatorKey{
		{Pubkey: p1.pub, Name: "v1", Index: 1},
		{Pubkey: p2.pub, Name: "v2", Index: 2},
	}
	app.st.Params.Cohorts = nil
	app.st.Bids[bidEv.ID].Cohort = ""
	finalize(t, app, 12, tNow+2)

	rc := item3Coordinator(t, app, k1, p1, p2)
	rec := &recordingRelay{}
	state := item3Settle(t, app, rc, p1.pub, rec)
	if !state.signed[bidEv.ID+"|refund"] {
		t.Fatal("the legacy (empty-cohort) bid did not settle")
	}
	evs := eventsOfKind(rec, KindCommitteeSignature)
	if len(evs) != 1 {
		t.Fatalf("published committee signatures = %d, want 1", len(evs))
	}
	roster := map[string]ValidatorKey{evs[0].Pubkey: {Pubkey: evs[0].Pubkey}}
	// ASSERT THE KEY USED, not merely success.
	if _, err := ParseCommitteeSignature(evs[0], roster, gk); err != nil {
		t.Fatalf("the aggregate must verify under the LEGACY (top-level) key: %v", err)
	}
	if _, err := ParseCommitteeSignature(evs[0], roster, "02"+strings.Repeat("11", 32)); err == nil {
		t.Fatal("the aggregate must NOT verify under an unrelated key")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 1 + 2: two cohorts, and a cohort arriving AFTER the coordinator
// and the peers started -- with NO restart, on all six surfaces.
//
// The chain-level (top-level) fields are a DIFFERENT set on a DIFFERENT key:
// three validators that hold no cohort share. So a release that resolved any
// surface from the chain-level value cannot complete:
//   - signing key / pkp  -> the aggregate cannot be produced or verified;
//   - quorum             -> the round asks a third peer that holds no share;
//   - election roster    -> this node would not be rank 0 and would not sign;
//   - mesh roster        -> this node is not on the chain-level roster, 401;
//   - the node's share   -> no share exists for the chain-level key.

func TestItem3Acc1Acc2TwoCohortsNoRestart(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keysA, pkpA, gkA := item3Ceremony(t)
	keysB, pkpB, gkB := item3Ceremony(t)
	k1, k2 := item3SortedKeys(t)

	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)

	// The chain-level value: a 3-of-3 of unrelated keys, on an unrelated key.
	chainKey := "02" + strings.Repeat("11", 32)
	app.st.Params.GroupKey = chainKey
	app.st.Params.FrostPublic = json.RawMessage(`{"verifying_key":"` + chainKey + `"}`)
	app.st.Params.Threshold = 3
	app.st.Params.Validators = []ValidatorKey{
		{Pubkey: "02" + strings.Repeat("d1", 32), Name: "x1", Index: 1},
		{Pubkey: "02" + strings.Repeat("d2", 32), Name: "x2", Index: 2},
		{Pubkey: "02" + strings.Repeat("d3", 32), Name: "x3", Index: 3},
	}
	// cohort-1 is a durable 2-of-2 entry; the bid is bound to it.
	app.st.Params.Cohorts = []Cohort{{
		ID: "cohort-1", Members: []ValidatorKey{{Pubkey: p1.pub, Name: "v1", Index: 1}, {Pubkey: p2.pub, Name: "v2", Index: 2}},
		Threshold: 2, Max: 2, GroupKey: gkA, FrostPublic: pkpA, CreatedH: 5, Mint: mintBundleOf(app.st.Params),
	}}
	app.st.Bids[bidEv.ID].Cohort = "cohort-1"

	// The coordinator and the peers exist BEFORE any of this is exercised.
	rc := item3Coordinator(t, app, k1, p1, p2)

	item3WriteShare(t, p1.home, "cohort-1", gkA, keysA[0])
	item3WriteShare(t, p2.home, "cohort-1", gkA, keysA[1])
	finalize(t, app, 12, tNow+2)

	rec := &recordingRelay{}
	state := item3Settle(t, app, rc, p1.pub, rec)
	if !state.signed[bidEv.ID+"|refund"] {
		t.Fatal("the cohort-1 release did not settle: a surface resolved from the chain-level value")
	}
	evs := eventsOfKind(rec, KindCommitteeSignature)
	if len(evs) != 1 {
		t.Fatalf("published committee signatures = %d, want 1", len(evs))
	}
	roster := map[string]ValidatorKey{evs[0].Pubkey: {Pubkey: evs[0].Pubkey}}
	if _, err := ParseCommitteeSignature(evs[0], roster, gkA); err != nil {
		t.Fatalf("the aggregate must verify under cohort-1's key: %v", err)
	}
	if _, err := ParseCommitteeSignature(evs[0], roster, chainKey); err == nil {
		t.Fatal("the aggregate must NOT verify under the chain-level key")
	}

	// --- A cohort arriving AFTER startup: NO restart on any surface. ---
	// Its share is written to disk only now, exactly as `arena dkg` would.
	app.st.Params.Cohorts = append(app.st.Params.Cohorts, Cohort{
		ID: "cohort-2", Members: []ValidatorKey{{Pubkey: p1.pub, Name: "v1", Index: 1}, {Pubkey: p2.pub, Name: "v2", Index: 2}},
		Threshold: 2, Max: 2, GroupKey: gkB, FrostPublic: pkpB, CreatedH: 100, Mint: mintBundleOf(app.st.Params),
	})
	app.st.Bids[bidEv.ID].Cohort = "cohort-2"
	item3WriteShare(t, p1.home, "cohort-2", gkB, keysB[0])
	item3WriteShare(t, p2.home, "cohort-2", gkB, keysB[1])
	finalize(t, app, 13, tNow+3)

	rec2 := &recordingRelay{}
	state2 := item3Settle(t, app, rc, p1.pub, rec2)
	if !state2.signed[bidEv.ID+"|refund"] {
		t.Fatal("the cohort that arrived after startup was not visible to the next release (no restart)")
	}
	evs2 := eventsOfKind(rec2, KindCommitteeSignature)
	if len(evs2) != 1 {
		t.Fatalf("published committee signatures = %d, want 1", len(evs2))
	}
	roster2 := map[string]ValidatorKey{evs2[0].Pubkey: {Pubkey: evs2[0].Pubkey}}
	if _, err := ParseCommitteeSignature(evs2[0], roster2, gkB); err != nil {
		t.Fatalf("the aggregate must verify under the NEW cohort's key: %v", err)
	}
	if _, err := ParseCommitteeSignature(evs2[0], roster2, gkA); err == nil {
		t.Fatal("the aggregate must NOT verify under cohort-1's key")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 3: on a single-cohort chain behaviour is exactly as before.

func TestItem3Acc3SingleCohortEquivalence(t *testing.T) {
	p := genesisParamsNoCohorts()
	c, err := p.releaseCohort("")
	if err != nil {
		t.Fatalf("a cohort-less chain must resolve the legacy set: %v", err)
	}
	if c.GroupKey != p.GroupKey || c.Threshold != p.Threshold || c.Max != len(p.Validators) {
		t.Fatalf("the legacy cohort must be the top-level set verbatim: %+v", c)
	}
	if !bytes.Equal(c.FrostPublic, p.FrostPublic) {
		t.Fatal("the legacy cohort must carry the top-level public key package verbatim")
	}

	// A new bid on a cohort-less chain carries NO cohort field, so a bid's
	// committed encoding is byte-identical to one that predates the field.
	stamp, err := p.bidCohortStamp()
	if err != nil {
		t.Fatalf("a cohort-less chain must stamp no cohort, got error %v", err)
	}
	if stamp != "" {
		t.Fatalf("a cohort-less chain must stamp no cohort, got %q", stamp)
	}
	b := &Bid{ID: "x", Cohort: stamp}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("cohort")) {
		t.Fatalf("an empty cohort must be omitted from a committed bid: %s", raw)
	}
}

// The stamp a NEW bid carries is the CURRENT cohort's id -- never "" once the
// chain has cohort records, and never the new cohort before a repoint.
func TestItem3BidStampFollowsTheCurrentCohort(t *testing.T) {
	p := genesisParamsNoCohorts()
	oldKey := p.GroupKey
	p.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold,
		Max: len(p.Validators), GroupKey: oldKey, FrostPublic: p.FrostPublic,
	}}
	if got, err := p.bidCohortStamp(); err != nil || got != legacyCohortID {
		t.Fatalf("stamp on a single-cohort chain = %q, %v; want %q", got, err, legacyCohortID)
	}
	// A repoint makes the top-level fields the NEW cohort.
	newKey := "02" + strings.Repeat("77", 32)
	p.GroupKey = newKey
	p.Cohorts = append(p.Cohorts, Cohort{
		ID: "cohort-2", Members: p.Validators[:2], Threshold: 2, Max: 2, GroupKey: newKey,
	})
	if got, err := p.bidCohortStamp(); err != nil || got != "cohort-2" {
		t.Fatalf("stamp after a repoint = %q, %v; want cohort-2 (a new lot binds to the newest cohort)", got, err)
	}
}

// ---------------------------------------------------------------------------
// Surface 2 (quorum): the size and the quorum are the COHORT's, and the
// compiled frostLegacyMax fallback must NOT be inherited by a cohort.

func TestItem3QuorumIsTheCohorts(t *testing.T) {
	if got := cohortMax(Cohort{ID: "cohort-2", Members: make([]ValidatorKey, 2), Threshold: 2}); got != 2 {
		t.Fatalf("cohortMax = %d, want 2 (the cohort's own size)", got)
	}
	if m, err := cohortMin(Cohort{ID: "cohort-2", Members: make([]ValidatorKey, 2), Threshold: 2}); err != nil || m != 2 {
		t.Fatalf("cohortMin = %d, %v; want 2, nil", m, err)
	}
	// An undeclared quorum is refused, never guessed (constraint 4).
	if _, err := cohortMin(Cohort{ID: "cohort-2", Members: make([]ValidatorKey, 2)}); err == nil {
		t.Fatal("a cohort with no declared threshold must be refused")
	}
	if _, err := cohortMin(Cohort{ID: "cohort-2", Members: make([]ValidatorKey, 2), Threshold: 3}); err == nil {
		t.Fatal("a threshold above the cohort's size can never be met and must be refused")
	}
	// ⚠️ An EMPTY cohort must NOT inherit the compiled frostLegacyMax fallback.
	empty := Cohort{ID: "cohort-3"}
	if got := cohortMax(empty); got != 0 {
		t.Fatalf("an empty cohort's size = %d, want 0 (the compiled fallback must not leak in)", got)
	}
	if _, err := cohortMin(empty); err == nil {
		t.Fatal("an empty cohort must be refused, not silently resolved to a legacy quorum")
	}
	// The chain-level legacy set (no cohort record at all) still resolves a
	// size, so a genesis that predates the roster is not a panic.
	c, err := (Params{Threshold: frostLegacyMin}).releaseCohort("")
	if err != nil {
		t.Fatalf("a pre-roster genesis must still resolve a size: %v", err)
	}
	if cohortMax(c) != frostLegacyMax {
		t.Fatalf("pre-roster size = %d, want %d", cohortMax(c), frostLegacyMax)
	}
	if m, err := cohortMin(c); err != nil || m != frostLegacyMin {
		t.Fatalf("pre-roster quorum = %d, %v; want %d, nil", m, err, frostLegacyMin)
	}
}

// ---------------------------------------------------------------------------
// Surface 3 (election roster): the rank a move is signed at is the move's
// COHORT's, not the chain-level roster's.

func TestItem3ElectionRosterIsTheCohorts(t *testing.T) {
	a, b, c := item3Keys3(t) // pubkey order a < b < c
	mePub := NostrPubkeyHex(b)
	// The SAME node is elected differently by each cohort's own member list:
	// rank 1 in cohort-1 (a, b, c), absent from cohort-2 (a, c), rank 0 in
	// cohort-3 (c, b) -- where the chain-level roster would give one answer for
	// all three.
	st := newState()
	st.Params.Cohorts = []Cohort{
		{ID: "cohort-1", Threshold: 3, Max: 3, Members: []ValidatorKey{
			{Pubkey: NostrPubkeyHex(a), Name: "v1", Index: 1},
			{Pubkey: NostrPubkeyHex(b), Name: "v2", Index: 2},
			{Pubkey: NostrPubkeyHex(c), Name: "v3", Index: 3},
		}},
		{ID: "cohort-2", Threshold: 2, Max: 2, Members: []ValidatorKey{
			{Pubkey: NostrPubkeyHex(a), Name: "v1", Index: 1},
			{Pubkey: NostrPubkeyHex(c), Name: "v2", Index: 2},
		}},
		{ID: "cohort-3", Threshold: 2, Max: 2, Members: []ValidatorKey{
			{Pubkey: NostrPubkeyHex(c), Name: "v1", Index: 1},
			{Pubkey: NostrPubkeyHex(b), Name: "v2", Index: 2},
		}},
	}
	r1, c1, err := electionRankFor(st, dueMove{Bid: &Bid{ID: "a", Cohort: "cohort-1"}}, mePub)
	if err != nil {
		t.Fatalf("cohort-1 rank: %v", err)
	}
	if r1 != 1 {
		t.Fatalf("rank in cohort-1 = %d, want 1", r1)
	}
	r2, c2, err := electionRankFor(st, dueMove{Bid: &Bid{ID: "b", Cohort: "cohort-2"}}, mePub)
	if err != nil {
		t.Fatalf("cohort-2 rank: %v", err)
	}
	if r2 != -1 {
		t.Fatalf("rank in cohort-2 = %d, want -1 (this node is not a member)", r2)
	}
	r3, c3, err := electionRankFor(st, dueMove{Bid: &Bid{ID: "c", Cohort: "cohort-3"}}, mePub)
	if err != nil {
		t.Fatalf("cohort-3 rank: %v", err)
	}
	if r3 != 0 {
		t.Fatalf("rank in cohort-3 = %d, want 0 (the cohort's order decides, not the chain-level roster)", r3)
	}
	if c1.ID != "cohort-1" || c2.ID != "cohort-2" || c3.ID != "cohort-3" {
		t.Fatalf("moves resolved to the wrong cohorts: %s, %s, %s", c1.ID, c2.ID, c3.ID)
	}
	// A cohort that cannot be attributed is refused, not elected.
	if _, _, err := electionRankFor(st, dueMove{Bid: &Bid{ID: "d", Cohort: "cohort-99"}}, mePub); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("an absent cohort must be refused with ErrMembershipUnknownCohort, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Surface 5 (the node's own share): the share is re-loaded per release, so one
// written by `arena dkg` AFTER startup is picked up with no restart.

func TestItem3ShareIsReloadedPerRelease(t *testing.T) {
	home := t.TempDir()
	gk := "02" + strings.Repeat("aa", 32)
	sk := newKey(t)
	myPub := NostrPubkeyHex(sk)
	c := Cohort{ID: "cohort-2", Members: []ValidatorKey{{Pubkey: myPub, Name: "v1", Index: 1}}, Threshold: 2, Max: 2, GroupKey: gk}

	if _, _, err := loadShareForCohort(home, c, myPub, 0); err == nil {
		t.Fatal("a node with no share for the cohort must be refused")
	}
	// The ceremony writes the share only now.
	item3WriteShare(t, home, "cohort-2", gk, json.RawMessage(`{"k":1}`))
	fk, src, err := loadShareForCohort(home, c, myPub, 0)
	if err != nil {
		t.Fatalf("a share written after startup must load with no restart: %v", err)
	}
	if fk.Participant != 1 {
		t.Fatalf("participant = %d, want the ROSTER index 1", fk.Participant)
	}
	if !strings.Contains(src, filepath.Join("cohorts", "cohort-2")) {
		t.Fatalf("source = %q, want the cohort-2 path", src)
	}
}

// ---------------------------------------------------------------------------
// The verification half (1/3): the aggregate must verify under the COHORT's
// key, never the chain-level one (settlementSign's re-verification).

func TestItem3AggregateMustVerifyUnderTheCohortKey(t *testing.T) {
	app, _, _, ev := dueRefundApp(t)
	me, other := item3SortedKeys(t)
	mePub, otherPub := NostrPubkeyHex(me), NostrPubkeyHex(other)
	cohortSk, chainSk := newKey(t), newKey(t)
	cohortKey, chainKey := item3Compressed(cohortSk), item3Compressed(chainSk)

	app.st.Params.GroupKey = chainKey
	app.st.Params.Cohorts = []Cohort{{
		ID: "cohort-1", Members: []ValidatorKey{{Pubkey: mePub, Name: "v1", Index: 1}, {Pubkey: otherPub, Name: "v2", Index: 2}},
		Threshold: 2, Max: 2, GroupKey: cohortKey, Mint: mintBundleOf(app.st.Params),
	}}
	app.st.Bids[ev.ID].Cohort = "cohort-1"
	finalize(t, app, 12, tNow+2)

	bid := app.st.Bids[ev.ID]
	_, outs, err := app.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	msg := sigAllMessage(bid.Proofs, outs)
	key := ev.ID + "|refund"
	rec := &recordingRelay{}
	pub := newTestPublisher(t, app, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })

	// (a) an aggregate that does not verify under the COHORT's key is refused,
	// even though it claims the cohort's key.
	wrong := &fakeCommitteeSigner{code: 200, res: releaseResult{GroupKey: cohortKey, Signature: item3Sign(t, chainSk, msg)}}
	st1 := newSignerState()
	settlementTick(app, pub, wrong, mePub, st1)
	if wrong.calls == 0 {
		t.Fatal("the move must reach the signer")
	}
	if st1.signed[key] {
		t.Fatal("an aggregate that does not verify under the cohort's key must be refused")
	}
	if len(eventsOfKind(rec, KindCommitteeSignature)) != 0 {
		t.Fatal("a refused aggregate must not be published")
	}

	// (b) the same aggregate under the COHORT's key is accepted.
	right := &fakeCommitteeSigner{code: 200, res: releaseResult{GroupKey: cohortKey, Signature: item3Sign(t, cohortSk, msg)}}
	st2 := newSignerState()
	settlementTick(app, pub, right, mePub, st2)
	if !st2.signed[key] {
		t.Fatal("an aggregate under the cohort's key must be accepted")
	}
}

// ---------------------------------------------------------------------------
// The verification half (2/3): the key handed to the kind-1451 parser is the
// COHORT's, resolved from the bid it names.

func TestItem3CommitteeSignatureKeyIsTheCohorts(t *testing.T) {
	st := newState()
	chainKey := "02" + strings.Repeat("11", 32)
	cohortKey := "02" + strings.Repeat("22", 32)
	st.Params.GroupKey = chainKey
	st.Params.Cohorts = []Cohort{{
		ID: "cohort-1", GroupKey: cohortKey, Members: make([]ValidatorKey, 2), Threshold: 2, Max: 2,
	}}
	st.Bids["bid1"] = &Bid{ID: "bid1", Cohort: "cohort-1"}
	st.Bids["bid2"] = &Bid{ID: "bid2"} // no cohort, and the chain HAS cohorts

	got, err := committeeGroupKeyFor(st, "bid1")
	if err != nil {
		t.Fatalf("a cohort-bound bid must resolve: %v", err)
	}
	if groupKeyX(got) != groupKeyX(cohortKey) {
		t.Fatalf("the parser's key = %s, want the cohort's %s (not the chain-level %s)", shortHex(got), shortHex(cohortKey), shortHex(chainKey))
	}
	if _, err := committeeGroupKeyFor(st, "bid2"); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("an unattributable bid must be refused with ErrMembershipUnknownCohort, got %v", err)
	}
	if _, err := committeeGroupKeyFor(st, "nope"); err == nil {
		t.Fatal("an unknown bid must be refused")
	}
}

// ---------------------------------------------------------------------------
// The wiring: loadCoordinator must be built on a LIVE committed-Params
// accessor, never on the genesis app_state (whose key goes stale at the first
// repoint).

func TestItem3LoadCoordinatorResolvesFromLiveParams(t *testing.T) {
	root := t.TempDir()
	home := homeOf(root, 0)
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	genesisKey := "02" + strings.Repeat("33", 32)
	write(t, filepath.Join(home, "config", "genesis.json"), map[string]any{
		"app_state": map[string]any{"groupKey": genesisKey, "frostPublic": map[string]any{"verifying_key": genesisKey}},
	})
	liveKey := "02" + strings.Repeat("44", 32)
	rc, err := loadCoordinator(root, func() Params { return Params{GroupKey: liveKey} })
	if err != nil {
		t.Fatalf("loadCoordinator: %v", err)
	}
	if rc.params == nil {
		t.Fatal("the coordinator must hold a committed-params accessor")
	}
	if got := rc.params().GroupKey; got != liveKey {
		t.Fatalf("the coordinator resolved from %s, want the LIVE committed key %s (never the genesis file)", shortHex(got), shortHex(liveKey))
	}
	// A release for a cohort the chain does not have is refused BY NAME rather
	// than silently signed under whatever key happens to be current.
	code, res := rc.Release(SignReq{Bid: "x", Outcome: "refund", Cohort: "cohort-99"})
	if code != 409 || res.Error == "" {
		t.Fatalf("an absent cohort must be refused by name, got %d %q", code, res.Error)
	}
	if !strings.Contains(res.Error, ErrMembershipUnknownCohort.Error()) {
		t.Fatalf("the refusal must name the cohort error: %q", res.Error)
	}
	// And a coordinator with no accessor at all is refused at construction: it
	// could only ever sign from the genesis state.
	if _, err := loadCoordinator(root, nil); err == nil {
		t.Fatal("loadCoordinator must refuse to build a coordinator with no committed-params accessor")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 5: a bid naming a NON-EMPTY, ABSENT cohort is refused, named.
// (Reachable only from hand-built state: BidContent carries no cohort, the
// chain stamps it, and Cohorts is never pruned.)

func TestItem3Acc5AbsentCohortRefusedNamed(t *testing.T) {
	p := genesisParamsNoCohorts()
	p.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold,
		Max: len(p.Validators), GroupKey: p.GroupKey, FrostPublic: p.FrostPublic,
	}}
	if _, err := p.releaseCohort("cohort-99"); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("an absent cohort must be refused with ErrMembershipUnknownCohort, got %v", err)
	}
	if _, err := p.ResolveBidCohort("cohort-99", nil); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("a bid naming an absent cohort must be refused, got %v", err)
	}

	// And the settlement pass must not reach the signer or publish for it.
	app, _, _, ev := dueRefundApp(t)
	app.st.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: app.st.Params.Validators, Threshold: 2, Max: 2, GroupKey: app.st.Params.GroupKey,
	}}
	app.st.Bids[ev.ID].Cohort = "cohort-99"
	finalize(t, app, 12, tNow+2)

	me := newKey(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, app, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	fake := &fakeCommitteeSigner{code: 200, res: releaseResult{}}
	state := newSignerState()
	settlementTick(app, pub, fake, NostrPubkeyHex(me), state)
	if fake.calls != 0 {
		t.Fatal("a bid naming an absent cohort must not reach the signer")
	}
	if len(eventsOfKind(rec, KindCommitteeSignature)) != 0 {
		t.Fatal("no committee signature may be published for an unattributable bid")
	}
}
