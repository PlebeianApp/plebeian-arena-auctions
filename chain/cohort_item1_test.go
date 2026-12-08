package main

// Item 1 acceptance tests: Params.Cohorts and the LEGACY cohort model.
//
// These deliberately reference the new field, type and helpers, so the file
// does not compile until the data model lands: that is the "fails before the
// change" evidence for the whole item (see the report). The digest test below
// (acceptance 1) is a regression test: its golden values were captured from a
// genesis-shaped State BEFORE the field was added, and must still hold after.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// genesisParamsNoCohorts is a genesis-shaped Params with no Cohorts field set.
// It is byte-identical to the fixture the pre-change golden was captured with.
func genesisParamsNoCohorts() Params {
	hx := strings.Repeat
	return Params{
		MintURL:                  "https://mint.example.test",
		KeysetID:                 "009a1f293253e41e",
		Keys:                     map[string]string{"1": "02" + hx("11", 32), "2": "02" + hx("22", 32), "4": "02" + hx("33", 32)},
		GroupKey:                 "02" + hx("aa", 32),
		FrostPublic:              []byte(`{"verifying_key":"02` + hx("aa", 32) + `"}`),
		ValidatorNames:           []string{"v1", "v2", "v3", "v4"},
		MinWindowSec:             60,
		MaxWindowSec:             900,
		SettlementSafetySec:      900,
		BidToConsensusLatencySec: 15,
		MinDurationSec:           20,
		MaxDurationSec:           259200,
		MaxProofs:                64,
		Threshold:                3,
		Validators: []ValidatorKey{
			{Pubkey: hx("a1", 32), Name: "v1", Index: 1},
			{Pubkey: hx("b2", 32), Name: "v2", Index: 2},
			{Pubkey: hx("c3", 32), Name: "v3", Index: 3},
			{Pubkey: hx("d4", 32), Name: "v4", Index: 4},
		},
	}
}

func genesisStateNoCohorts() *State {
	s := newState()
	s.Params = genesisParamsNoCohorts()
	return s
}

// fixtureBidWithPubkeysTag builds a Bid whose committed Proofs[0].Secret is a
// canonical NUT-10 P2PK condition carrying the committee key in its `pubkeys`
// tag, exactly as sigall.go pins it (tags[1][0] == "pubkeys").
func fixtureBidWithPubkeysTag(groupKey string) *Bid {
	wallet := "02" + strings.Repeat("55", 32)
	tags := [][]string{
		{"locktime", "1000"},
		{"pubkeys", groupKey},
		{"n_sigs", "2"},
		{"refund", wallet},
		{"sigflag", "SIG_ALL"},
	}
	raw, err := json.Marshal([]any{"P2PK", sigAllLockCondition{Nonce: strings.Repeat("66", 32), Data: wallet, Tags: tags}})
	if err != nil {
		panic(err)
	}
	return &Bid{ID: "bid1", Proofs: []Proof{{Secret: string(raw)}}}
}

// ---------------------------------------------------------------------------
// Acceptance 1 — digest stability via State.canonical().

const (
	goldenCanonicalHex  = "7b22686569676874223a302c2274696d65223a302c22706172616d73223a7b226d696e7455726c223a2268747470733a2f2f6d696e742e6578616d706c652e74657374222c226b65797365744964223a2230303961316632393332353365343165222c226b657973223a7b2231223a22303231313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c2232223a22303232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c2234223a22303233333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333227d2c2267726f75704b6579223a22303261616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c2266726f73745075626c6963223a7b22766572696679696e675f6b6579223a22303261616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161227d2c2276616c696461746f724e616d6573223a5b227631222c227632222c227633222c227634225d2c226d696e57696e646f77536563223a36302c226d617857696e646f77536563223a3930302c22736574746c656d656e74536166657479536563223a3930302c22626964546f436f6e73656e7375734c6174656e6379536563223a31352c226d696e4475726174696f6e536563223a32302c226d61784475726174696f6e536563223a3235393230302c226d617850726f6f6673223a36342c227468726573686f6c64223a332c2276616c696461746f7273223a5b7b227075626b6579223a2261316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131222c226e616d65223a227631222c22696e646578223a317d2c7b227075626b6579223a2262326232623262326232623262326232623262326232623262326232623262326232623262326232623262326232623262326232623262326232623262326232222c226e616d65223a227632222c22696e646578223a327d2c7b227075626b6579223a2263336333633363336333633363336333633363336333633363336333633363336333633363336333633363336333633363336333633363336333633363336333222c226e616d65223a227633222c22696e646578223a337d2c7b227075626b6579223a2264346434643464346434643464346434643464346434643464346434643464346434643464346434643464346434643464346434643464346434643464346434222c226e616d65223a227634222c22696e646578223a347d5d7d2c2261756374696f6e73223a7b7d2c226f72646572223a5b5d2c2262696473223a7b7d2c227573656459223a7b7d2c2272656a656374696f6e73223a5b5d2c227478436f756e74223a307d"
	goldenParamsVersion = "7e7711c6a1053cb2a6eae1f6044e62c8bc14fef698beb51b9faf4b190d1d9f8b"
)

func TestAcc1GenesisDigestUnchanged(t *testing.T) {
	s := genesisStateNoCohorts()
	if s.Params.Cohorts != nil {
		t.Fatalf("a genesis-shaped Params must start with a nil Cohorts slice, got %#v", s.Params.Cohorts)
	}
	if got := hex.EncodeToString(s.canonical()); got != goldenCanonicalHex {
		t.Fatalf("canonical state changed:\n got %s\nwant %s", got, goldenCanonicalHex)
	}
	if got := paramsVersion(s.Params); got != goldenParamsVersion {
		t.Fatalf("paramsVersion changed: got %s want %s", got, goldenParamsVersion)
	}
	// A nil slice must not be emitted at all: the encoded state must not name
	// cohorts anywhere (snapshot.go refuses state that re-encodes differently).
	if bytes.Contains(s.canonical(), []byte("cohorts")) {
		t.Fatal("a nil Cohorts must be omitted from the canonical encoding")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 2 — two cohorts resolve; the current set from the top-level
// fields; both findable by group key, x-only.

func TestAcc2TwoCohortsResolveByGroupKey(t *testing.T) {
	p := genesisParamsNoCohorts()
	newKey := "02" + strings.Repeat("77", 32)
	p.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold, Max: len(p.Validators), GroupKey: p.GroupKey, FrostPublic: p.FrostPublic, CreatedH: 1},
		{ID: "cohort-2", Members: p.Validators[:2], Threshold: 2, Max: 2, GroupKey: newKey, CreatedH: 10},
	}

	// The current set is the top-level fields, and the legacy entry mirrors them.
	legacy, ok := p.CohortByGroupKey(p.GroupKey)
	if !ok || legacy.ID != legacyCohortID {
		t.Fatalf("the top-level key must resolve to the legacy cohort, got %+v ok=%v", legacy, ok)
	}
	if legacy.Threshold != p.Threshold || legacy.Max != len(p.Validators) || legacy.GroupKey != p.GroupKey {
		t.Fatalf("legacy entry does not mirror the top-level fields: %+v", legacy)
	}

	// Both are findable by group key.
	if c, ok := p.CohortByGroupKey(newKey); !ok || c.ID != "cohort-2" {
		t.Fatalf("cohort-2 not found by its group key: %+v ok=%v", c, ok)
	}

	// x-only: the 03-prefixed form of the same x coordinate matches too.
	if c, ok := p.CohortByGroupKey("03" + newKey[2:]); !ok || c.ID != "cohort-2" {
		t.Fatalf("x-only match failed for the 03 form: %+v ok=%v", c, ok)
	}
	if _, ok := p.CohortByGroupKey("02" + strings.Repeat("99", 32)); ok {
		t.Fatal("an absent key must not resolve")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 3 — legacy resolution via the `pubkeys`-tag scan, never by
// reading the current Params.GroupKey.

func TestAcc3LegacyResolvesViaPubkeysTagScan(t *testing.T) {
	// (a) materialised chain: the empty-cohort bid's tag selects the legacy
	// entry out of Cohorts by x-only group-key comparison.
	p := genesisParamsNoCohorts()
	p.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold, Max: len(p.Validators), GroupKey: p.GroupKey, FrostPublic: p.FrostPublic, CreatedH: 1},
		{ID: "cohort-2", Members: p.Validators[:2], Threshold: 2, Max: 2, GroupKey: "02" + strings.Repeat("77", 32), CreatedH: 10},
	}
	bid := fixtureBidWithPubkeysTag(p.GroupKey)
	got, err := p.ResolveBidCohort("", bid.Proofs)
	if err != nil {
		t.Fatalf("legacy bid must resolve, got %v", err)
	}
	if got.ID != legacyCohortID || got.GroupKey != p.GroupKey {
		t.Fatalf("legacy bid resolved to the wrong cohort: %+v", got)
	}

	// (b) the tag, not the current top-level key, is what selects: a bid whose
	// tag is the OLD key still resolves even though Params.GroupKey has since
	// been repointed to the new cohort.
	p2 := genesisParamsNoCohorts()
	oldKey := p2.GroupKey
	p2.GroupKey = "02" + strings.Repeat("77", 32) // repointed
	p2.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: p2.Validators, Threshold: p2.Threshold, Max: len(p2.Validators), GroupKey: oldKey, FrostPublic: p2.FrostPublic, CreatedH: 1},
	}
	oldBid := fixtureBidWithPubkeysTag(oldKey)
	got2, err := p2.ResolveBidCohort("", oldBid.Proofs)
	if err != nil {
		t.Fatalf("pre-fact bid must still resolve after a repoint, got %v", err)
	}
	if groupKeyX(got2.GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("pre-fact bid stranded on the new key: resolved %s, want the legacy key %s", got2.GroupKey, oldKey)
	}

	// (c) cohort-less chain: no entry matches, so the empty-cohort bid is the
	// legacy set the top-level fields still describe.
	p3 := genesisParamsNoCohorts()
	got3, err := p3.ResolveBidCohort("", fixtureBidWithPubkeysTag(p3.GroupKey).Proofs)
	if err != nil {
		t.Fatalf("cohort-less legacy bid must resolve, got %v", err)
	}
	if groupKeyX(got3.GroupKey) != groupKeyX(p3.GroupKey) || got3.Max != len(p3.Validators) {
		t.Fatalf("cohort-less legacy resolution wrong: %+v", got3)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 5 — a bid naming a non-empty, absent cohort is refused, named;
// and a recorded id beats the tag scan.

func TestAcc5UnknownCohortRefused(t *testing.T) {
	p := genesisParamsNoCohorts()
	p.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold, Max: len(p.Validators), GroupKey: p.GroupKey, CreatedH: 1},
	}
	if _, err := p.ResolveBidCohort("cohort-99", nil); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("absent cohort id must be refused with ErrMembershipUnknownCohort, got %v", err)
	}
}

func TestAcc5RecordedIdWinsOverTag(t *testing.T) {
	p := genesisParamsNoCohorts()
	newKey := "02" + strings.Repeat("77", 32)
	p.Cohorts = []Cohort{
		{ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold, Max: len(p.Validators), GroupKey: p.GroupKey, CreatedH: 1},
		{ID: "cohort-2", Members: p.Validators[:2], Threshold: 2, Max: 2, GroupKey: newKey, CreatedH: 10},
	}
	// The bid's tag names cohort-1, but its recorded id is cohort-2: the id WINS.
	bid := fixtureBidWithPubkeysTag(p.GroupKey)
	got, err := p.ResolveBidCohort("cohort-2", bid.Proofs)
	if err != nil {
		t.Fatalf("id-named cohort must resolve: %v", err)
	}
	if got.ID != "cohort-2" {
		t.Fatalf("the recorded id must win over the tag scan, got %+v", got)
	}
}

// ---------------------------------------------------------------------------
// Materialisation (rule 3): idempotent by key, validate-before-mutate.

func TestMaterialiseLegacyIdempotentByKey(t *testing.T) {
	s := genesisStateNoCohorts()
	id1, err := s.MaterialiseLegacyCohort(42)
	if err != nil {
		t.Fatalf("materialise: %v", err)
	}
	if id1 != legacyCohortID {
		t.Fatalf("legacy id = %q, want %q", id1, legacyCohortID)
	}
	if len(s.Params.Cohorts) != 1 {
		t.Fatalf("want exactly one materialised entry, got %d", len(s.Params.Cohorts))
	}
	got := s.Params.Cohorts[0]
	if got.Max != len(s.Params.Validators) || got.CreatedH != 42 || got.Threshold != s.Params.Threshold {
		t.Fatalf("materialised entry wrong: %+v", got)
	}
	if !bytes.Equal(got.FrostPublic, s.Params.FrostPublic) {
		t.Fatal("materialised entry must carry the top-level FrostPublic verbatim")
	}

	// Applying again (a second fact's anchor) must REUSE, not append.
	id2, err := s.MaterialiseLegacyCohort(99)
	if err != nil {
		t.Fatalf("second materialise: %v", err)
	}
	if id2 != id1 || len(s.Params.Cohorts) != 1 {
		t.Fatalf("materialisation is not idempotent: id=%q cohorts=%d", id2, len(s.Params.Cohorts))
	}

	// An entry that matches by KEY but carries a different id is reused, not
	// duplicated.
	s2 := genesisStateNoCohorts()
	s2.Params.Cohorts = []Cohort{{ID: "renamed-legacy", GroupKey: s2.Params.GroupKey, Max: 4, CreatedH: 7}}
	id3, err := s2.MaterialiseLegacyCohort(50)
	if err != nil {
		t.Fatalf("key-match materialise: %v", err)
	}
	if id3 != "renamed-legacy" || len(s2.Params.Cohorts) != 1 {
		t.Fatalf("a key match with a different id must be reused: id=%q cohorts=%d", id3, len(s2.Params.Cohorts))
	}
}

func TestMaterialiseRefusalLeavesCohortsUntouched(t *testing.T) {
	s := genesisStateNoCohorts()
	// A conflicting entry already owns the legacy id under a DIFFERENT key.
	s.Params.Cohorts = []Cohort{{ID: legacyCohortID, GroupKey: "02" + strings.Repeat("99", 32), Max: 4, CreatedH: 3}}
	before := append([]Cohort(nil), s.Params.Cohorts...)

	if _, err := s.MaterialiseLegacyCohort(11); err == nil {
		t.Fatal("want a refusal when the legacy id is taken by a different key")
	}
	if len(s.Params.Cohorts) != len(before) {
		t.Fatalf("a refused materialisation must not append: %d -> %d", len(before), len(s.Params.Cohorts))
	}
	for i := range before {
		if s.Params.Cohorts[i].ID != before[i].ID || s.Params.Cohorts[i].GroupKey != before[i].GroupKey {
			t.Fatalf("a refused materialisation mutated Cohorts[%d]: %+v", i, s.Params.Cohorts[i])
		}
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4 — after the first fact the pre-change set is a durable entry and
// a pre-fact bid still resolves AND still settles. NOT writable at Item 1.

func TestAcc4MaterialisedLegacyBidStillSettles(t *testing.T) {
	// WAS a stub that skipped as "blocked by Item 2 ... and Item 3 ...". Both are
	// merged, so the block is gone — and the property is now verified end-to-end
	// by a named test rather than by a weaker assertion here:
	//
	//   TestItem4Acc1PreFactBidSignsUnderItsOwnCohortKey  (cohort_item4_test.go)
	//
	// which admits a pre-fact bid, applies the fact (cohort-1 materialised,
	// cohort-2 appended, the top level repointed), settles it, and asserts the
	// release verifies under the MATERIALISED LEGACY cohort's key and NOT under
	// the repointed top-level key — on real state, with real FROST.
	//
	// Implementing a second copy here would duplicate a 200-line rig and could
	// drift from it. This test therefore asserts the covering test is present and
	// un-skipped, so that if it is ever removed or re-skipped the acceptance does
	// not quietly go unverified.
	src, err := os.ReadFile("cohort_item4_test.go")
	if err != nil {
		t.Fatalf("cannot read the covering test file: %v", err)
	}
	if !strings.Contains(string(src), "func TestItem4Acc1PreFactBidSignsUnderItsOwnCohortKey(") {
		t.Fatalf("Item 1 acceptance 4 is unverified: TestItem4Acc1PreFactBidSignsUnderItsOwnCohortKey is gone from cohort_item4_test.go")
	}
	if strings.Contains(string(src), "t.Skip(") && strings.Contains(string(src), "TestItem4Acc1") {
		t.Fatalf("the covering test appears to be skipped")
	}
}

// ---------------------------------------------------------------------------
// A genesis chain is born with an explicit cohort-1 entry, so applying the
// first fact's materialisation is a no-op (the stated reason for writing it).

func TestGenesisCohortMakesMaterialisationNoOp(t *testing.T) {
	// The entry arena init writes, verbatim (CreatedH 0, Max == len(roster)).
	for _, h := range []int64{0, 7, 12345} {
		s := genesisStateNoCohorts()
		s.Params.Cohorts = []Cohort{{
			ID:          legacyCohortID,
			Members:     s.Params.Validators,
			Threshold:   s.Params.Threshold,
			Max:         len(s.Params.Validators),
			GroupKey:    s.Params.GroupKey,
			FrostPublic: s.Params.FrostPublic,
			CreatedH:    0,
		}}
		id, err := s.MaterialiseLegacyCohort(h)
		if err != nil {
			t.Fatalf("h=%d: %v", h, err)
		}
		if id != legacyCohortID {
			t.Fatalf("h=%d: id = %q, want %q", h, id, legacyCohortID)
		}
		if len(s.Params.Cohorts) != 1 {
			t.Fatalf("h=%d: materialisation appended on a genesis chain: %d entries", h, len(s.Params.Cohorts))
		}
		if s.Params.Cohorts[0].CreatedH != 0 {
			t.Fatalf("h=%d: reusing the genesis entry must not rewrite createdH, got %d", h, s.Params.Cohorts[0].CreatedH)
		}
	}
}

// ---------------------------------------------------------------------------
// Binary-level test: `arena init` must write a genesis app_state whose Params
// carries exactly the explicit cohort-1 entry.

func TestItem1BinaryGenesisWritesLegacyCohort(t *testing.T) {
	frost := os.Getenv("ARENA_FROST")
	if frost == "" {
		t.Skip("ARENA_FROST is not set, so `arena init` cannot run its key ceremony")
	}

	// A fake NUT-10/NUT-11 mint so `arena init` can pin a keyset.
	hx := strings.Repeat("ab", 32)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"nuts":{"10":{},"11":{}}}`))
	})
	mux.HandleFunc("/v1/keysets", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keysets":[{"id":"00fake","unit":"sat","active":true}]}`))
	})
	mux.HandleFunc("/v1/keys/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keysets":[{"id":"00fake","keys":{"1":"02` + hx + `"},"input_fee_ppk":0}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	bin := filepath.Join(t.TempDir(), "arena-item1")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, ".")
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	root := t.TempDir()
	run := exec.Command(bin, "init", "-root", root, "-mint", srv.URL, "-validators", "2", "-threshold", "2")
	run.Env = append(os.Environ(), "ARENA_FROST="+frost)
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("arena init exited non-zero: %v\n%s", err, out)
	}

	gen := filepath.Join(root, "v1", "config", "genesis.json")
	raw, err := os.ReadFile(gen)
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	var doc struct {
		AppState json.RawMessage `json:"app_state"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("genesis is not valid JSON: %v", err)
	}
	if len(doc.AppState) == 0 {
		t.Fatal("genesis carries no app_state")
	}
	// Parse the real Params, not string containment: a malformed cohorts entry
	// must fail here rather than pass a substring check.
	var p Params
	if err := json.Unmarshal(doc.AppState, &p); err != nil {
		t.Fatalf("genesis app_state is not a Params: %v\n%s", err, doc.AppState)
	}
	if p.GroupKey == "" || len(p.Validators) != 2 || p.Threshold != 2 {
		t.Fatalf("genesis params look wrong: groupKey=%q validators=%d threshold=%d", p.GroupKey, len(p.Validators), p.Threshold)
	}
	if len(p.Cohorts) != 1 {
		t.Fatalf("a fresh genesis must carry exactly one cohort entry, got %d", len(p.Cohorts))
	}
	c := p.Cohorts[0]
	if c.ID != legacyCohortID {
		t.Fatalf("genesis cohort id = %q, want %q", c.ID, legacyCohortID)
	}
	if c.Max != 2 || c.Threshold != 2 || c.CreatedH != 0 || len(c.Members) != 2 {
		t.Fatalf("genesis cohort-1 entry wrong: max=%d threshold=%d createdH=%d members=%d", c.Max, c.Threshold, c.CreatedH, len(c.Members))
	}
	if groupKeyX(c.GroupKey) != groupKeyX(p.GroupKey) {
		t.Fatalf("genesis cohort groupKey %s != top-level groupKey %s", c.GroupKey, p.GroupKey)
	}
	// D1: the genesis cohort also FREEZES the mint bundle, so every bid of
	// cohort-1 resolves its escrow mint through the cohort and never through the
	// top-level fields (which a later rotation repoints).
	if c.Mint == nil {
		t.Fatal("genesis cohort-1 must carry the mint bundle")
	}
	if c.Mint.MintURL != p.MintURL || c.Mint.KeysetID != p.KeysetID || c.Mint.InputFeePpk != p.InputFeePpk {
		t.Fatalf("genesis cohort mint = %+v, want the top-level mintUrl %q keysetId %q fee %d",
			*c.Mint, p.MintURL, p.KeysetID, p.InputFeePpk)
	}
	if len(c.Mint.Keys) != len(p.Keys) || len(c.Mint.Keys) == 0 {
		t.Fatalf("genesis cohort keyset carries %d keys, want the top-level %d", len(c.Mint.Keys), len(p.Keys))
	}
	for amt, key := range p.Keys {
		if c.Mint.Keys[amt] != key {
			t.Fatalf("genesis cohort key for amount %s = %q, want %q", amt, c.Mint.Keys[amt], key)
		}
	}
	// The two copies come from the same pkp but CometBFT's SaveAs re-indents
	// each RawMessage at its own nesting depth, so compare whitespace-normalised
	// JSON rather than bytes.
	var cFp, tFp bytes.Buffer
	if err := json.Compact(&cFp, c.FrostPublic); err != nil {
		t.Fatalf("genesis cohort frostPublic is not valid JSON: %v", err)
	}
	if err := json.Compact(&tFp, p.FrostPublic); err != nil {
		t.Fatalf("genesis top-level frostPublic is not valid JSON: %v", err)
	}
	if !bytes.Equal(cFp.Bytes(), tFp.Bytes()) {
		t.Fatal("genesis cohort frostPublic must be the top-level frostPublic")
	}
	if len(c.Members) != len(p.Validators) {
		t.Fatalf("genesis cohort members must mirror the top-level validators: %d vs %d", len(c.Members), len(p.Validators))
	}
	for i := range c.Members {
		if c.Members[i] != p.Validators[i] {
			t.Fatalf("genesis cohort member %d = %+v, want top-level %+v", i, c.Members[i], p.Validators[i])
		}
	}
}

// Acceptance 5 (extended) -- a bid whose key names NO cohort, on a chain that
// HAS cohorts, is REFUSED. This is the case the first version of this item got
// wrong: it fell back to rendering the legacy set from the top-level fields,
// which after a repoint describe the NEW cohort, so an unknown-key bid was
// silently misattributed to the newest group and labelled "cohort-1".
func TestAcc5UnmatchedKeyOnCohortBearingChainRefused(t *testing.T) {
	p := genesisParamsNoCohorts()
	oldKey := p.GroupKey
	p.GroupKey = "02" + strings.Repeat("77", 32) // repointed: top level is the NEW set
	p.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold,
		Max: len(p.Validators), GroupKey: oldKey, FrostPublic: p.FrostPublic, CreatedH: 1,
	}}

	// A key that is in NO cohort and is not the legacy key.
	unknown := fixtureBidWithPubkeysTag("03" + strings.Repeat("11", 32))
	if _, err := p.ResolveBidCohort("", unknown.Proofs); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("an unmatched key on a cohort-bearing chain must be refused with ErrMembershipUnknownCohort, got %v", err)
	}

	// The legacy key itself is still found by the scan (it is an entry now).
	legacyBid := fixtureBidWithPubkeysTag(oldKey)
	got, err := p.ResolveBidCohort("", legacyBid.Proofs)
	if err != nil {
		t.Fatalf("the legacy key must still resolve once materialised, got %v", err)
	}
	if got.ID != legacyCohortID || groupKeyX(got.GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("legacy key resolved to the wrong entry: %+v", got)
	}
}

// A bid that carries NO usable `pubkeys` tag is the same class as one naming an
// unknown key: on a cohort-bearing chain it cannot be attributed either, so it
// is refused rather than resolved from the top-level fields (which, after a
// repoint, are the NEW set). A cohort-less chain must still resolve it.
func TestAcc5UntaggedKeyOnCohortBearingChainRefused(t *testing.T) {
	p := genesisParamsNoCohorts()
	oldKey := p.GroupKey
	p.GroupKey = "02" + strings.Repeat("77", 32) // repointed
	p.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: p.Validators, Threshold: p.Threshold,
		Max: len(p.Validators), GroupKey: oldKey, FrostPublic: p.FrostPublic, CreatedH: 1,
	}}

	untagged := []Proof{{Secret: `["nonce",{"tags":[["locktime","1000"]]}]`}}
	if _, err := p.ResolveBidCohort("", untagged); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("an untagged bid on a cohort-bearing chain must be refused with ErrMembershipUnknownCohort, got %v", err)
	}
	if _, err := p.ResolveBidCohort("", nil); !errors.Is(err, ErrMembershipUnknownCohort) {
		t.Fatalf("a bid with no proofs on a cohort-bearing chain must be refused, got %v", err)
	}

	// The same bid on a chain with no cohorts at all IS the legacy set.
	p2 := genesisParamsNoCohorts()
	if _, err := p2.ResolveBidCohort("", nil); err != nil {
		t.Fatalf("a cohort-less chain must still resolve the legacy set, got %v", err)
	}
}
