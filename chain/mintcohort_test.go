package main

// D1 acceptance tests: the mint is pinned PER COHORT. A committed bid settles at
// the mint of its OWN cohort -- never the live top-level fields, which after a
// repoint name a different cohort -- and a cohort that carries no mint is
// refused by name (ErrCohortNoMint) rather than settled at whatever the top
// level happens to say.
//
// The fixtures are the base's own (liveApp, dueRefundApp, newFakeArenaMint,
// genesisParamsNoCohorts, fixtureBidWithPubkeysTag, newMembershipFixture,
// v4vCreateApp/v4vBid), so these tests exercise the production resolution path
// and not a parallel one.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// ---------------------------------------------------------------------------
// Fixture helpers

// testKeysetID and testKeysetKeys give a fixture Params a WELL-FORMED mint
// bundle. A Params that names a mint but pins no keyset is a state a real chain
// cannot reach (`arena init` refuses an empty active keyset id, buildPairParams
// refuses an empty keyset id or key set), and D1 validates the bundle before it
// resolves it, so a fixture that pretends otherwise would be testing a state the
// chain does not have. The key is a REAL compressed secp256k1 point, exactly
// what a mint's NUT-01 keyset holds: MintBundle.validate (the ONE validator the
// resolver and the fact path share) refuses a keyset key that is not one, so a
// fixture with a made-up 66-hex string would be a chain the validator refuses.
const testKeysetID = "00testkeyset0001"

func testKeysetKeys() map[string]string {
	var s btcec.ModNScalar
	s.SetInt(21)
	return map[string]string{"1": hex.EncodeToString(mulG(&s).SerializeCompressed())}
}

// withTestMintBundle returns p with a well-formed top-level mint bundle: the
// keyset id and one denomination key, so a fixture that only cares about the
// mint URL is still a chain whose mint resolves. It is a no-op when the fixture
// already carries a keyset.
func withTestMintBundle(p Params) Params {
	if p.KeysetID == "" {
		p.KeysetID = testKeysetID
	}
	if len(p.Keys) == 0 {
		p.Keys = testKeysetKeys()
	}
	return p
}

// withCohortMint mirrors p's top-level mint bundle into the cohort entry whose
// group key is the top-level one (the CURRENT cohort), so a fixture that sets
// Params.Cohorts explicitly also carries the mint every cohort now needs. An
// entry that already has a bundle, and every non-current entry, is left alone.
func withCohortMint(p Params) Params {
	for i := range p.Cohorts {
		if p.Cohorts[i].Mint != nil {
			continue
		}
		if groupKeyX(p.Cohorts[i].GroupKey) != groupKeyX(p.GroupKey) {
			continue
		}
		m := MintBundle{MintURL: p.MintURL, KeysetID: p.KeysetID, Keys: p.Keys, InputFeePpk: p.InputFeePpk}
		p.Cohorts[i].Mint = &m
	}
	return p
}

// mintBundleOf snapshots p's top-level mint fields as a bundle: what a cohort
// created from this state carries.
func mintBundleOf(p Params) *MintBundle {
	return &MintBundle{MintURL: p.MintURL, KeysetID: p.KeysetID, Keys: p.Keys, InputFeePpk: p.InputFeePpk}
}

// bundleForTestMint is a complete bundle for a fake mint server: every
// denomination the fixtures use maps to that mint's single signing key, exactly
// as liveApp's Params does.
func bundleForTestMint(m *testMint, url string) *MintBundle {
	keys := map[string]string{}
	for _, amt := range []int64{1, 2, 4, 8, 16, 32, 64, 128, 256, 512} {
		keys[fmt.Sprint(amt)] = hex.EncodeToString(m.A.SerializeCompressed())
	}
	return &MintBundle{MintURL: url, KeysetID: m.id, Keys: keys}
}

// deadMintServer is a mint endpoint that must NEVER be dialled: it counts every
// request and answers 500, so a test can prove the resolution refused BEFORE any
// HTTP (the "dead server" pattern).
func deadMintServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Error(w, "this mint must not be dialled", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// ---------------------------------------------------------------------------
// 1. The mint is frozen into the cohort at materialisation.

func TestCohortMintIsFrozenAtMaterialisation(t *testing.T) {
	s := genesisStateNoCohorts()
	a := MintBundle{MintURL: "https://mint-a.example.test", KeysetID: "00keysetA", Keys: map[string]string{"1": realPub(t, 21)}}
	s.Params.MintURL, s.Params.KeysetID, s.Params.Keys = a.MintURL, a.KeysetID, a.Keys

	id, err := s.MaterialiseLegacyCohort(7)
	if err != nil {
		t.Fatalf("materialise: %v", err)
	}
	// Repoint the top-level fields at a NEW mint: the materialised entry must
	// keep the one it froze.
	s.Params.MintURL = "https://mint-b.example.test"
	s.Params.KeysetID = "00keysetB"
	s.Params.Keys = map[string]string{"1": realPub(t, 22)}

	c, ok := s.Params.CohortByID(id)
	if !ok || c.Mint == nil {
		t.Fatalf("the materialised cohort must carry a mint bundle: %+v", c)
	}
	if c.Mint.MintURL != a.MintURL || c.Mint.KeysetID != a.KeysetID {
		t.Fatalf("the cohort mint must be the PRE-repoint bundle: got %+v want %+v", *c.Mint, a)
	}
	got, err := s.Params.mintBundleFor(c)
	if err != nil || got.MintURL != a.MintURL {
		t.Fatalf("resolution of the materialised cohort = %+v, %v; want mint A", got, err)
	}
	// The committed-bid path resolves it through the cohort id.
	bid := fixtureBidWithPubkeysTag(s.Params.GroupKey)
	bid.Cohort = legacyCohortID
	mb, err := s.Params.bidMint(bid)
	if err != nil || mb.MintURL != a.MintURL {
		t.Fatalf("a bid on the materialised cohort resolved %+v, %v; want mint A", mb, err)
	}
}

// ---------------------------------------------------------------------------
// 2/3. A committed bid settles at the mint of ITS OWN cohort.

// twoCohortMintState is the state both tests below share: cohort-1 is the set the
// fixture's bid was admitted under (mint A), cohort-2 is a NEW cohort (mint B),
// and the top-level fields are repointed at cohort-2.
func twoCohortMintState(t *testing.T) (a *App, mintA, mintB *fakeArenaMint, urlA, urlB string, bid *Bid) {
	t.Helper()
	var mA *testMint
	a, mA, _, ev1 := dueRefundApp(t)
	var srvA *httptest.Server
	mintA, srvA = newFakeArenaMint(t, mA)
	mB := newTestMint(t)
	mintB, srvB := newFakeArenaMint(t, mB)
	urlA, urlB = srvA.URL, srvB.URL

	oldKey := a.st.Params.GroupKey
	newKey := "02" + strings.Repeat("77", 32)
	a.st.Params.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: a.st.Params.Validators, Threshold: 1, Max: 1,
			GroupKey: oldKey, Mint: bundleForTestMint(mA, urlA)},
		{ID: "cohort-2", Members: a.st.Params.Validators, Threshold: 1, Max: 1,
			GroupKey: newKey, Mint: bundleForTestMint(mB, urlB)},
	}
	// The repoint: the top-level fields now name cohort-2 and its mint.
	a.st.Params.GroupKey = newKey
	a.st.Params.MintURL = urlB
	a.st.Params.KeysetID = mB.id
	a.st.Params.Keys = bundleForTestMint(mB, urlB).Keys
	return a, mintA, mintB, urlA, urlB, a.st.Bids[ev1.ID]
}

func TestABidSettlesAtTheMintOfItsCohort(t *testing.T) {
	a, mintA, mintB, urlA, _, bid := twoCohortMintState(t)
	bid.Cohort = legacyCohortID

	got, err := committedMint(a.st, bid)
	if err != nil || got != urlA {
		t.Fatalf("committedMint = %q, %v; want cohort-1's mint %q", got, err, urlA)
	}
	if _, _, err := a.st.settlementOutputs(bid, "refund"); err != nil {
		t.Fatalf("settlementOutputs must accept cohort-1's keyset: %v", err)
	}
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if mintA.swaps != 1 || mintB.swaps != 0 {
		t.Fatalf("swaps at cohort-1's mint = %d, at cohort-2's = %d; want 1 and 0", mintA.swaps, mintB.swaps)
	}
}

func TestABidStampedWithTheNewCohortSettlesAtTheNewMint(t *testing.T) {
	a, mintA, mintB, _, urlB, bid := twoCohortMintState(t)
	bid.Cohort = "cohort-2"

	got, err := committedMint(a.st, bid)
	if err != nil || got != urlB {
		t.Fatalf("committedMint = %q, %v; want cohort-2's mint %q", got, err, urlB)
	}
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if mintB.swaps != 1 || mintA.swaps != 0 {
		t.Fatalf("swaps at cohort-2's mint = %d, at cohort-1's = %d; want 1 and 0", mintB.swaps, mintA.swaps)
	}
}

// ---------------------------------------------------------------------------
// 4/5. The two refusals, by name, with ZERO HTTP.

func TestABidWithAnUnknownCohortIsRefusedByName(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	srv, hits := deadMintServer(t)
	a.st.Params.MintURL = srv.URL
	bid := a.st.Bids[ev1.ID]
	bid.Cohort = "cohort-9"

	if _, err := committedMint(a.st, bid); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("committedMint on an unknown cohort = %v, want ErrMembershipUnknownCohort", err)
	}
	if _, _, err := a.st.settlementOutputs(bid, "refund"); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("settlementOutputs on an unknown cohort = %v, want ErrMembershipUnknownCohort", err)
	}
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", "00"); err == nil {
		t.Fatal("the executor must refuse a bid whose cohort is unknown")
	}
	if got := atomic.LoadInt32(hits); got != 0 {
		t.Fatalf("a refused resolution must make ZERO HTTP requests, got %d", got)
	}
}

func TestACohortWithNoMintIsRefusedByName(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	srv, hits := deadMintServer(t)
	// The TOP LEVEL names a perfectly good mint; the bid's OWN cohort does not.
	// The refusal must be ErrCohortNoMint and must NOT fall back to the top level.
	a.st.Params.MintURL = srv.URL
	a.st.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: a.st.Params.Validators, Threshold: 1, Max: 1,
		GroupKey: a.st.Params.GroupKey, Mint: nil,
	}}
	bid := a.st.Bids[ev1.ID]
	bid.Cohort = legacyCohortID

	if _, err := committedMint(a.st, bid); !errors.Is(err, ErrCohortNoMint) {
		t.Fatalf("committedMint on a mintless cohort = %v, want ErrCohortNoMint", err)
	}
	if _, _, err := a.st.settlementOutputs(bid, "refund"); !errors.Is(err, ErrCohortNoMint) {
		t.Fatalf("settlementOutputs on a mintless cohort = %v, want ErrCohortNoMint", err)
	}
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", "00"); err == nil {
		t.Fatal("the executor must refuse a bid whose cohort carries no mint")
	}
	if got := atomic.LoadInt32(hits); got != 0 {
		t.Fatalf("a mintless cohort must never dial the top-level mint, got %d requests", got)
	}
}

// ---------------------------------------------------------------------------
// 6/7. Admission: the stamp and the two refusals.

func TestAdmissionStampsTheCurrentCohortAndItsMint(t *testing.T) {
	a, mA, id := liveApp(t)
	mB := newTestMint(t)
	mB.id = "00keysetB"
	oldKey := a.st.Params.GroupKey
	newKey := "02" + strings.Repeat("77", 32)
	a.st.Params.Cohorts = []Cohort{
		{ID: legacyCohortID, GroupKey: oldKey, Mint: bundleForTestMint(mA, testMintAddr)},
		{ID: "cohort-2", GroupKey: newKey, Mint: bundleForTestMint(mB, testMintAddr)},
	}
	// The repoint: new work is admitted under cohort-2 and its mint.
	a.st.Params.GroupKey = newKey
	a.st.Params.KeysetID = mB.id
	a.st.Params.Keys = bundleForTestMint(mB, testMintAddr).Keys

	bob := newBidder(t)
	ev, tx := mB.bidTx(t, a, bob, id, 200, "c1")
	if res := finalize(t, a, 11, tNow+1, tx); res.TxResults[0].Code != 0 {
		t.Fatalf("a bid at the current cohort's mint was refused: %s", res.TxResults[0].Log)
	}
	if got := a.st.Bids[ev.ID].Cohort; got != "cohort-2" {
		t.Fatalf("the committed bid is stamped %q, want cohort-2", got)
	}

	// A proof from the OTHER cohort's keyset is refused by name.
	carol := newBidder(t)
	_, txA := mA.bidTx(t, a, carol, id, 300, "c2")
	res := finalize(t, a, 12, tNow+2, txA)
	if res.TxResults[0].Code == 0 || !strings.Contains(res.TxResults[0].Log, "proof from unpinned keyset") {
		t.Fatalf("a proof from cohort-1's keyset must be refused by name, got %q", res.TxResults[0].Log)
	}

	// A template naming the OTHER cohort's keyset is refused by name too.
	dave := newBidder(t)
	evD, _ := mB.bidTx(t, a, dave, id, 400, "c3")
	var c BidContent
	if err := json.Unmarshal([]byte(evD.Content), &c); err != nil {
		t.Fatal(err)
	}
	c.OutcomeTemplates.Settle.Outputs[0].ID = "00keysetA"
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	tampered := signEventTags(t, dave.sk, KindBid, string(body), tNow, [][]string{{"e", a.st.Auctions[id].RootID}})
	tamperedTx, _ := json.Marshal(tampered)
	res = finalize(t, a, 13, tNow+3, tamperedTx)
	if res.TxResults[0].Code == 0 || !strings.Contains(res.TxResults[0].Log, "not the pinned") {
		t.Fatalf("a template naming another cohort's keyset must be refused by name, got %q", res.TxResults[0].Log)
	}
}

func TestAdmissionRefusesABidWhenTheTopLevelKeyMatchesNoCohort(t *testing.T) {
	a, m, id := liveApp(t)
	a.st.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, GroupKey: "02" + strings.Repeat("99", 32), Mint: bundleForTestMint(m, testMintAddr),
	}}
	// Params.GroupKey is still the live key, and NO cohort carries it.
	bob := newBidder(t)
	ev, tx := m.bidTx(t, a, bob, id, 200, "k1")
	res := finalize(t, a, 11, tNow+1, tx)
	if res.TxResults[0].Code == 0 || !strings.Contains(res.TxResults[0].Log, ErrMembershipUnknownCohort.Error()) {
		t.Fatalf("a bid on a cohort-bearing chain whose key matches no cohort must be refused with %v, got %q",
			ErrMembershipUnknownCohort, res.TxResults[0].Log)
	}
	if _, ok := a.st.Bids[ev.ID]; ok {
		t.Fatal("a refused bid must not be recorded")
	}
}

// ---------------------------------------------------------------------------
// 8. A cohort-less chain is unchanged, byte for byte.

func TestACohortlessChainStampsTheEmptyCohortAndResolvesTheTopLevelMint(t *testing.T) {
	a, m, id := liveApp(t)
	if a.st.Params.Cohorts != nil {
		t.Fatalf("the fixture must be a cohort-less chain, got %+v", a.st.Params.Cohorts)
	}
	bob := newBidder(t)
	ev, tx := m.bidTx(t, a, bob, id, 150, "d1")
	if res := finalize(t, a, 11, tNow+1, tx); res.TxResults[0].Code != 0 {
		t.Fatalf("a bid on a cohort-less chain was refused: %s", res.TxResults[0].Log)
	}
	bid := a.st.Bids[ev.ID]
	if bid.Cohort != "" {
		t.Fatalf("a cohort-less chain must stamp no cohort, got %q", bid.Cohort)
	}
	// The bid's own committed encoding carries no cohort field at all, so a
	// cohort-less chain's state re-encodes exactly as it did before the field.
	raw, err := json.Marshal(bid)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"cohort"`) {
		t.Fatalf("an empty cohort must be omitted from a committed bid: %s", raw)
	}
	if strings.Contains(string(a.st.canonical()), `"cohort"`) {
		t.Fatal("a cohort-less chain's canonical state must not name a cohort")
	}
	// And settlement resolves the top-level mint through the legacy cohort.
	mb, err := a.st.Params.bidMint(bid)
	if err != nil {
		t.Fatalf("a cohort-less chain must resolve the legacy mint: %v", err)
	}
	if normalizeMint(mb.MintURL) != normalizeMint(testMintAddr) {
		t.Fatalf("resolved mint %q, want the top-level %q", mb.MintURL, testMintAddr)
	}
}

// ---------------------------------------------------------------------------
// 9. Both genesis writers freeze the mint into cohort-1.

func TestGenesisWritesTheMintIntoCohortOne(t *testing.T) {
	in := pairParamsIn{
		MintURL: "http://mint.test", Keyset: testMintKeyset(),
		GroupKey: testGroupKey, FrostPublic: pkpFor(t, testGroupKey, 2),
		Parties: []PairParty{
			{ConsensusPubkey: strings.Repeat("11", 32), RosterPubkey: strings.Repeat("a1", 32), Name: "validator-a", FIPSNpub: testNpub(t)},
			{ConsensusPubkey: strings.Repeat("22", 32), RosterPubkey: strings.Repeat("b2", 32), Name: "validator-b", FIPSNpub: testNpub(t)},
		},
		Threshold: 2,
	}
	p, err := buildPairParams(in)
	if err != nil {
		t.Fatalf("buildPairParams: %v", err)
	}
	if len(p.Cohorts) != 1 {
		t.Fatalf("a fresh pair genesis must carry exactly one cohort entry, got %d", len(p.Cohorts))
	}
	c := p.Cohorts[0]
	if c.Mint == nil {
		t.Fatal("the genesis cohort must carry the mint bundle")
	}
	if c.Mint.MintURL != p.MintURL || c.Mint.KeysetID != p.KeysetID || c.Mint.InputFeePpk != p.InputFeePpk {
		t.Fatalf("cohort-1's mint must be the top-level bundle: got %+v want %+v", *c.Mint, mintBundleOf(p))
	}
	if len(c.Mint.Keys) != len(p.Keys) {
		t.Fatalf("cohort-1's keyset carries %d keys, want the top-level %d", len(c.Mint.Keys), len(p.Keys))
	}
	for amt, key := range p.Keys {
		if c.Mint.Keys[amt] != key {
			t.Fatalf("cohort-1's key for amount %s = %q, want %q", amt, c.Mint.Keys[amt], key)
		}
	}
}

// ---------------------------------------------------------------------------
// 10. The MOVED startup gate probes every cohort's mint, deduped.

func TestStartupProbesEveryCohortMint(t *testing.T) {
	var good, bad int32
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&good, 1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"nuts":{"10":{},"11":{}}}`))
	}))
	defer goodSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&bad, 1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"nuts":{"10":{}}}`)) // NUT-11 missing
	}))
	defer badSrv.Close()

	p := genesisParamsNoCohorts()
	// The current bundle names the good mint with a trailing slash: the SAME
	// mint cohort-1 carries, so it must be dialled exactly once.
	p.MintURL = goodSrv.URL + "/"
	p.Cohorts = []Cohort{
		{ID: legacyCohortID, GroupKey: p.GroupKey, Mint: &MintBundle{MintURL: goodSrv.URL, KeysetID: testKeysetID, Keys: testKeysetKeys()}},
		{ID: "cohort-2", GroupKey: "02" + strings.Repeat("77", 32), Mint: &MintBundle{MintURL: badSrv.URL, KeysetID: "00keysetB", Keys: testKeysetKeys()}},
	}
	err := probeCommittedMintCapabilities(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), badSrv.URL) {
		t.Fatalf("the gate must fail and NAME the offending cohort mint %q, got %v", badSrv.URL, err)
	}
	if got := atomic.LoadInt32(&good); got != 1 {
		t.Fatalf("the good mint must be dialled exactly once (deduped by normalizeMint), got %d", got)
	}
	if got := atomic.LoadInt32(&bad); got != 1 {
		t.Fatalf("the bad cohort mint must be dialled once, got %d", got)
	}
}

// ---------------------------------------------------------------------------
// 11. The membership fact moves the mint for NEW cohorts only.

func TestTheMembershipFactRepointsTheMintForNewCohortsOnly(t *testing.T) {
	f := newMembershipFixture(t)
	oldBundle, err := f.state.Params.currentMintBundle()
	if err != nil {
		t.Fatalf("the fixture's committed mint must resolve: %v", err)
	}
	oldKey := f.state.Params.GroupKey
	rotated := MintBundle{MintURL: "https://mint-b.example.test", KeysetID: "00keysetB", Keys: map[string]string{"1": newPoint(t)}}

	ev, _ := f.factWith(t, f.keys[f.roster[0].Pubkey], func(c *MembershipFactContent) {
		c.Mint = &rotated
		// The approval round covers the ROTATED payload, so it is re-run over
		// the content that now names the mint.
		c.Approvals = f.approvalsFor(t, c, f.roster...)
	})
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("a rotation fact must apply: %v", err)
	}
	p := f.state.Params
	if len(p.Cohorts) != 2 {
		t.Fatalf("want cohort-1 plus the new cohort, got %d", len(p.Cohorts))
	}
	if p.Cohorts[0].Mint == nil || p.Cohorts[0].Mint.MintURL != oldBundle.MintURL {
		t.Fatalf("cohort-1 must keep the PRE-rotation mint, got %+v", p.Cohorts[0].Mint)
	}
	if p.Cohorts[1].Mint == nil || p.Cohorts[1].Mint.MintURL != rotated.MintURL {
		t.Fatalf("the new cohort must carry the ROTATED mint, got %+v", p.Cohorts[1].Mint)
	}
	if p.MintURL != rotated.MintURL || p.KeysetID != rotated.KeysetID {
		t.Fatalf("the top-level mint must be repointed at the rotation: %q/%q", p.MintURL, p.KeysetID)
	}
	// A bid committed BEFORE the rotation still resolves the OLD mint.
	pre := fixtureBidWithPubkeysTag(oldKey)
	mb, err := p.bidMint(pre)
	if err != nil || mb.MintURL != oldBundle.MintURL {
		t.Fatalf("a pre-rotation bid resolved %+v, %v; want the old mint", mb, err)
	}

	// The OTHER branch: a roster-only fact (Mint == nil) inherits the bundle and
	// cannot move the top-level mint at all.
	f2 := newMembershipFixture(t)
	inherited, err := f2.state.Params.currentMintBundle()
	if err != nil {
		t.Fatalf("the fixture's committed mint must resolve: %v", err)
	}
	before := f2.state.Params.MintURL
	ev2, _ := f2.fact(t, nil)
	withSeam(t, f2.lookup())
	if err := f2.state.applyMembershipFact(ev2, f2.env()); err != nil {
		t.Fatalf("a roster-only fact must apply: %v", err)
	}
	p2 := f2.state.Params
	if p2.MintURL != before || p2.KeysetID != inherited.KeysetID {
		t.Fatalf("a roster-only fact moved the top-level mint: %q/%q", p2.MintURL, p2.KeysetID)
	}
	last := p2.Cohorts[len(p2.Cohorts)-1]
	if last.Mint == nil || last.Mint.MintURL != inherited.MintURL {
		t.Fatalf("the appended cohort must INHERIT the current bundle, got %+v", last.Mint)
	}
}

// ---------------------------------------------------------------------------
// 12. The cohort mint is a committed term: paramsVersion moves with it.

func TestParamsVersionMovesWithACohortMint(t *testing.T) {
	mk := func(url string) Params {
		p := withTestMintBundle(genesisParamsNoCohorts())
		p.Cohorts = []Cohort{{ID: legacyCohortID, GroupKey: p.GroupKey}}
		p = withCohortMint(p)
		p.Cohorts[0].Mint.MintURL = url
		return p
	}
	a, b := mk("https://mint-a.example.test"), mk("https://mint-b.example.test")
	if paramsVersion(a) == paramsVersion(b) {
		t.Fatal("a cohort's mint must ride in paramsVersion, but the digest did not move")
	}
	// The cohort LIST is a committed term too: dropping the entry moves the
	// digest as well, so the assertion above cannot be satisfied by the top-level
	// fields alone.
	c := mk("https://mint-a.example.test")
	c.Cohorts = nil
	if paramsVersion(a) == paramsVersion(c) {
		t.Fatal("the cohort list must ride in paramsVersion")
	}
}

// ---------------------------------------------------------------------------
// 13. THE FEE-FLOOR TEST: a committed split template is judged against the fee
// of its OWN cohort, not the live top-level one.

func TestASplitBidSettlesAgainstItsCohortsFeeFloor(t *testing.T) {
	const f1, f2 = int64(0), int64(5000) // floors: 1 and 6
	if keysetDustFloor(f1) != 1 || keysetDustFloor(f2) != 6 {
		t.Fatalf("fixture floors are wrong: %d and %d", keysetDustFloor(f1), keysetDustFloor(f2))
	}
	rowRecipient := realPub(t, 21)
	// 500 sats at 100 bps owes the row 5 sats: PAID under floor 1, deferred
	// under floor 6.
	rows := []SplitRow{splitRow("v4v", rowRecipient, 100)}
	a, m, id, _ := v4vCreateApp(t, rows)
	a.st.Params.InputFeePpk = f1
	a.st.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, GroupKey: a.st.Params.GroupKey,
		Mint: bundleForTestMint(m, testMintAddr), // InputFeePpk 0 == F1
	}}

	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 500, "f1", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a split bid admitted under F1 must be admitted: %v", err)
	}
	bid := a.st.Bids[ev.ID]

	// The fee ROTATES at the top level; cohort-1 keeps F1.
	a.st.Params.InputFeePpk = f2

	terms, err := a.st.Params.escrowTermsFor(bid)
	if err != nil {
		t.Fatalf("resolution after the fee rotation: %v", err)
	}
	if terms.Mint.InputFeePpk != f1 {
		t.Fatalf("the bid's cohort must keep fee %d, got %d", f1, terms.Mint.InputFeePpk)
	}
	if _, _, err := a.st.settlementOutputs(bid, "settle"); err != nil {
		t.Fatalf("the committed template must still settle against its cohort's fee floor: %v", err)
	}
	dest, err := a.st.settlementDestinations(terms, bid, "settle")
	if err != nil {
		t.Fatalf("destinations: %v", err)
	}
	// The F1-derived split PAYS the row: its recipient is the first destination
	// (the 5-sat share decomposes into 1 + 4, both to that recipient). Under F2
	// the row would be omitted and only the seller would appear.
	if len(dest) < 2 || !sameKey(dest[0], rowRecipient) || !sameKey(dest[1], rowRecipient) {
		t.Fatalf("the destinations must be the F1 split (row, row, seller), got %v", dest)
	}
	if !sameKey(dest[len(dest)-1], a.st.Auctions[id].SellerWallet) {
		t.Fatalf("the last destination must be the seller remainder, got %v", dest)
	}
}

// ---------------------------------------------------------------------------
// 14. Defect 2: a NON-CANONICAL mint URL committed at genesis must not brick
// the chain.

// TestANonCanonicalGenesisMintDoesNotBrickTheChain is the acceptance test for
// the second defect the review found in D1. Both genesis writers store the
// operator's `-mint` value VERBATIM (node.go cmdInit, pairboot.go
// buildPairParams), so a chain initialised with `-mint http://127.0.0.1:3338/`
// carries a trailing slash in the committed top-level field and in cohort-1's
// frozen bundle for the life of the chain. MintBundle.validate() therefore
// requires a USABLE url, not a CANONICAL one: canonicity is imposed only where
// a url enters from the network (the fact path's checkMint). A validate() that
// demanded canonical form would refuse every create and every bid here with
// ErrCohortNoMint -- a chain that worked before D1.
func TestANonCanonicalGenesisMintDoesNotBrickTheChain(t *testing.T) {
	a, m, id := liveApp(t)
	// The committed genesis value, exactly as the operator typed it.
	a.st.Params.MintURL = testMintAddr + "/"
	if a.st.Params.MintURL == normalizeMint(a.st.Params.MintURL) {
		t.Fatal("the fixture must carry a non-canonical mint url")
	}
	// The current bundle (the legacy cohort, which mirrors the top level) must
	// still resolve -- this is what every create and every bid resolves through.
	trusted, err := a.st.Params.currentMintBundle()
	if err != nil {
		t.Fatalf("the committed mint must resolve despite the trailing slash: %v", err)
	}
	if trusted.MintURL != a.st.Params.MintURL {
		t.Fatalf("the resolved bundle = %q, want the committed %q", trusted.MintURL, a.st.Params.MintURL)
	}

	// 1. A create is still admitted. It names the mint the way a client would
	// (the canonical spelling): the check compares normalised, so the two agree.
	seller := newBidder(t)
	c := CreateContent{Title: "post-slash lot", StartPrice: 100, MinIncrement: 10, DurationSec: 100,
		SellerWallet: seller.wallet, Mode: "fixed", MintURL: testMintAddr}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	root := signEventTags(t, seller.sk, KindCreate, string(body), tNow, [][]string{{"d", "slash-lot"}})
	if err := a.st.applyCreate(root, tNow, 10, true); err != nil {
		t.Fatalf("a create on a chain whose genesis mint is non-canonical was refused: %v", err)
	}
	if _, ok := a.st.Auctions[coordOf(seller.pub, "slash-lot")]; !ok {
		t.Fatal("the create must have been applied")
	}

	// 2. A bid is still admitted.
	bob := newBidder(t)
	ev, tx := m.bidTx(t, a, bob, id, 200, "a1")
	if res := finalize(t, a, 11, tNow+1, tx); res.TxResults[0].Code != 0 {
		t.Fatalf("a bid on a chain whose genesis mint is non-canonical was refused: %s", res.TxResults[0].Log)
	}

	// 3. And the committed bid still resolves its escrow mint, non-canonically
	// spelled, so settlement reaches the right mint.
	mb, err := a.st.Params.bidMint(a.st.Bids[ev.ID])
	if err != nil {
		t.Fatalf("the committed bid must resolve its escrow mint: %v", err)
	}
	if normalizeMint(mb.MintURL) != normalizeMint(testMintAddr) {
		t.Fatalf("the bid resolved mint %q, want %q", mb.MintURL, testMintAddr)
	}
	if _, _, err := a.st.settlementOutputs(a.st.Bids[ev.ID], "refund"); err != nil {
		t.Fatalf("a bid on a non-canonical-mint chain must still settle: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 15. NUT-00 amounts are uint64: the largest denomination a real mint
// advertises is 2^63, which is one past int64's max. validate() must accept it.

// TestMintBundleValidateAcceptsFullUint64Range is the acceptance test for the
// keyset-amount range defect: mint.playday.it advertises 64 denominations whose
// largest is 2^63 = 9223372036854775808. A signed ParseInt refuses that key, so
// every create and every bid on a chain pinned to that mint was refused with
// ErrCohortNoMint -- through the ONE validator (MintBundle.validate) both the
// cohort resolution and the fact path's rotation check share. The fixture uses
// the realistic 64-key powers-of-two set (1 .. 2^63) a NUT-01 keyset holds, not
// a handful of small amounts, so this class of bug cannot hide behind a small
// denomination again.
func TestMintBundleValidateAcceptsFullUint64Range(t *testing.T) {
	// A real keyset: 64 denominations, 1 through 2^63 inclusive, all mapped to
	// one compressed point (the point identity does not matter to validate()).
	keys := map[string]string{}
	for i := uint(0); i < 64; i++ {
		keys[strconv.FormatUint(uint64(1)<<i, 10)] = realPub(t, 22)
	}
	b := MintBundle{
		MintURL:  "https://mint.playday.it",
		KeysetID: testKeysetID,
		Keys:     keys,
	}
	if err := b.validate(); err != nil {
		t.Fatalf("a keyset whose largest denomination is 2^63 must validate: %v", err)
	}

	// A non-numeric key is still refused, and the message still names it.
	bad := MintBundle{MintURL: b.MintURL, KeysetID: b.KeysetID,
		Keys: map[string]string{"1": realPub(t, 22), "notanumber": realPub(t, 23)}}
	if err := bad.validate(); err == nil || !strings.Contains(err.Error(), "notanumber") {
		t.Fatalf("a non-numeric keyset key must be refused naming the key: %v", err)
	}

	// "0" is not a positive amount and is still refused, naming the key.
	zero := MintBundle{MintURL: b.MintURL, KeysetID: b.KeysetID,
		Keys: map[string]string{"0": realPub(t, 22)}}
	if err := zero.validate(); err == nil || !strings.Contains(err.Error(), `"0"`) {
		t.Fatalf("a zero keyset key must be refused naming the key: %v", err)
	}
}
