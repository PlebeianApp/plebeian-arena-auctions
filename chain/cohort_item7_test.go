package main

// Item 7 (chain side): lineage for the app's auto-follow. The four edits under
// test are (1) Params.PrevParamsVersion, appended with omitempty, (2) it is set
// at the repoint to the digest of the Params being SUPERSEDED, (3) it rides in
// the kind-1448 params event, and (4) it is empty on genesis, because there is
// no predecessor.
//
// These tests name the new field and the new ParamsContent field, so the file
// does not compile until the change lands: that is the fails-before evidence.
// Two of them are mutation probes as much as tests -- B (omitempty, append)
// and C (predecessor, not successor) fail if the field is encoded like the
// other committed terms or if the digest is taken after the top-level fields
// (or after materialisation) have already moved.

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestItem7A_EncodingStableWhenEmptyAndAppendedWhenSet is edit 1: the field is
// APPENDED (so a state that sets it encodes it last) and omitted when empty (so
// every pre-Item-7 snapshot and every genesis params re-encodes byte for byte).
// snapshot.go:208-210 refuses a state that re-encodes differently, which is why
// both halves are load-bearing rather than stylistic.
func TestItem7A_EncodingStableWhenEmptyAndAppendedWhenSet(t *testing.T) {
	p := genesisParamsNoCohorts()

	// Empty: no key at all, and the pinned pre-change digest still holds.
	emptyEnc, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(emptyEnc, []byte("prevParamsVersion")) {
		t.Fatalf("an empty PrevParamsVersion must be OMITTED from the encoding, got %s", emptyEnc)
	}
	if got := paramsVersion(p); got != goldenParamsVersion {
		t.Fatalf("paramsVersion of a genesis-shaped Params moved: got %s want %s -- the field must encode byte-identically when empty", got, goldenParamsVersion)
	}

	// Set: it must be the LAST field in declaration order, so appending the
	// field never reorders the encoding of any Params that already exists.
	p.PrevParamsVersion = strings.Repeat("ab", 32)
	enc, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	suffix := `,"prevParamsVersion":"` + p.PrevParamsVersion + `"}`
	if !bytes.HasSuffix(enc, []byte(suffix)) {
		t.Fatalf("PrevParamsVersion is not the appended-last field; encoding tail = %s", tail(enc, 120))
	}

	// Round trip, so the field survives the snapshot load path.
	var back Params
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	if back.PrevParamsVersion != p.PrevParamsVersion {
		t.Fatalf("PrevParamsVersion did not round trip: got %q want %q", back.PrevParamsVersion, p.PrevParamsVersion)
	}
	re, err := json.Marshal(back)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, re) {
		t.Fatalf("a set PrevParamsVersion does not re-encode identically:\n got %s\nwant %s", re, enc)
	}
}

func tail(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return "..." + string(b[len(b)-n:])
}

// TestItem7B_GenesisCarriesNoPredecessor is edit 4: on the first generation
// the field is EMPTY -- there is no predecessor to name -- and the kind-1448
// content says so explicitly (the key is present as "", not absent: a reader
// must be able to tell "no predecessor" from "a publisher that predates this
// field").
func TestItem7B_GenesisCarriesNoPredecessor(t *testing.T) {
	s := genesisStateNoCohorts()
	if s.Params.PrevParamsVersion != "" {
		t.Fatalf("genesis PrevParamsVersion = %q, want empty (no predecessor)", s.Params.PrevParamsVersion)
	}
	if bytes.Contains(s.canonical(), []byte("prevParamsVersion")) {
		t.Fatalf("a genesis state must not encode prevParamsVersion at all: %s", s.canonical())
	}

	sk := testVerifierKey(t)
	ev, err := BuildParamsEvent(sk, s.Params, 11, strings.Repeat("cd", 32), "", tNow)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(ev.Content), &raw); err != nil {
		t.Fatal(err)
	}
	got, ok := raw["prev_params_version"]
	if !ok {
		t.Fatalf("the genesis params event must CARRY prev_params_version as empty, not omit it: %s", ev.Content)
	}
	var asString string
	if err := json.Unmarshal(got, &asString); err != nil {
		t.Fatalf("prev_params_version is not a JSON string: %s", got)
	}
	if asString != "" {
		t.Fatalf("genesis prev_params_version = %q, want empty", asString)
	}
	c, err := ParseParamsEvent(ev, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.PrevParamsVersion != "" {
		t.Fatalf("parsed genesis PrevParamsVersion = %q, want empty", c.PrevParamsVersion)
	}
}

// TestItem7C_RepointNamesThePredecessor is edit 2 and the single most likely
// thing to be coded backwards. The value must be paramsVersion() of the Params
// as they stood BEFORE the transition -- before materialisation and before the
// top-level fields move -- and must not be the digest of the successor.
func TestItem7C_RepointNamesThePredecessor(t *testing.T) {
	f := newMembershipFixture(t)
	before := paramsVersion(f.state.Params)
	ev, _ := f.fact(t, nil)

	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("the fact must apply: %v", err)
	}

	got := f.state.Params.PrevParamsVersion
	if got != before {
		t.Fatalf("PrevParamsVersion = %s, want the PREDECESSOR digest %s", got, before)
	}
	after := paramsVersion(f.state.Params)
	if after == before {
		t.Fatalf("the repoint did not change the params digest (still %s); the test proves nothing", after)
	}
	if got == after {
		t.Fatalf("PrevParamsVersion = %s is the SUCCESSOR's digest: the lineage must be the predecessor's", got)
	}
	// The group key really moved in this same transition.
	if f.state.Params.GroupKey != f.nextKey {
		t.Fatalf("the transition did not repoint GroupKey: got %q want %q", f.state.Params.GroupKey, f.nextKey)
	}
}

// TestItem7D_ParamsEventCarriesTheLineage is edit 3: the kind-1448 content
// carries the field alongside params_version, so a relay-only client sees the
// link. The digest itself must still be paramsVersion of the post-repoint
// Params (the successor's identity), while the lineage names its parent.
func TestItem7D_ParamsEventCarriesTheLineage(t *testing.T) {
	f := newMembershipFixture(t)
	before := paramsVersion(f.state.Params)
	ev, _ := f.fact(t, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("the fact must apply: %v", err)
	}

	sk := f.keys[f.roster[0].Pubkey]
	pev, err := BuildParamsEvent(sk, f.state.Params, f.anchor+1, strings.Repeat("ef", 32), "", tNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseParamsEvent(pev, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.PrevParamsVersion != before {
		t.Fatalf("1448 prev_params_version = %q, want the predecessor %q", c.PrevParamsVersion, before)
	}
	if c.ParamsVersion != paramsVersion(f.state.Params) {
		t.Fatalf("1448 params_version = %q, want the successor digest %q", c.ParamsVersion, paramsVersion(f.state.Params))
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(pev.Content), &raw); err != nil {
		t.Fatal(err)
	}
	var wire string
	if err := json.Unmarshal(raw["prev_params_version"], &wire); err != nil {
		t.Fatalf("the wire field prev_params_version is missing or not a string: %s", pev.Content)
	}
	if wire != before {
		t.Fatalf("wire prev_params_version = %q, want %q", wire, before)
	}
}

// TestItem7E_RepointEmitsExactlyOneNewParamsEvent is acceptance 4: the
// publisher already republishes 1448 when the digest changes
// (verdictpublish.go:238-241), so the repoint must produce exactly ONE new
// params event, carrying the lineage -- no publish-path change, no duplicate.
func TestItem7E_RepointEmitsExactlyOneNewParamsEvent(t *testing.T) {
	a, _, _ := liveApp(t)
	// liveApp has no roster; the repoint transition needs one to materialise.
	a.st.Params.Threshold = 2
	a.st.Params.Validators = []ValidatorKey{
		{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1},
		{Pubkey: strings.Repeat("b2", 32), Name: "v2", Index: 2},
	}
	a.st.Params.ValidatorNames = []string{"v1", "v2"}

	finalize(t, a, 11, tNow+1)
	rec := &recordingRelay{}
	now := tNow + 2
	pub := newTestPublisher(t, a, rec, StateCommitEvery, time.Hour, func() int64 { return now })
	ctx := context.Background()
	pub.Step(ctx)
	if got := countRecords(pub, "params"); got != 1 {
		t.Fatalf("first pass must publish one params event, got %d: %v", got, pub.Records())
	}
	first, err := ParseParamsEvent(eventsOfKind(rec, KindParams)[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.PrevParamsVersion != "" {
		t.Fatalf("the pre-repoint generation's prev_params_version = %q, want empty", first.PrevParamsVersion)
	}

	before := paramsVersion(a.st.Params)
	newKey := newPoint(t)
	if err := a.st.applyMembership(&MembershipFactContent{
		Schema:   MembershipFactSchema,
		CohortID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1},
			{Pubkey: strings.Repeat("c3", 32), Name: "v3", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: newKey, FrostPublic: pkpFor(t, newKey, 2),
		Height: 12,
	}); err != nil {
		t.Fatalf("repoint: %v", err)
	}
	finalize(t, a, 12, tNow+2)
	now++
	pub.Step(ctx)

	if got := countRecords(pub, "params"); got != 2 {
		t.Fatalf("the repoint must emit EXACTLY one new params event (2 total), got %d: %v", got, pub.Records())
	}
	all := eventsOfKind(rec, KindParams)
	if len(all) != 2 {
		t.Fatalf("relay saw %d params events, want 2", len(all))
	}
	second, err := ParseParamsEvent(all[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.PrevParamsVersion != before {
		t.Fatalf("the republished params event carries prev_params_version %q, want %q", second.PrevParamsVersion, before)
	}
	if second.ParamsVersion == first.ParamsVersion {
		t.Fatalf("the republished params event has the same params_version (%q); a repoint must change it", second.ParamsVersion)
	}
	// This is the app's adoption rule, stated on the chain side: the generation
	// the client holds (what the first event published as its identity) is
	// exactly what the new one names as its predecessor.
	if second.PrevParamsVersion != first.ParamsVersion {
		t.Fatalf("new generation's prev_params_version = %q, want the HELD generation %q",
			second.PrevParamsVersion, first.ParamsVersion)
	}
}

// TestItem7F_LineageChainsToTheImmediatePredecessor proves the digest is the
// generation being superseded, not the chain's genesis: a second repoint names
// the state left by the first, which itself carries the first lineage value.
func TestItem7F_LineageChainsToTheImmediatePredecessor(t *testing.T) {
	f := newMembershipFixture(t)
	withSeam(t, f.lookup())

	ev1, _ := f.fact(t, nil)
	if err := f.state.applyMembershipFact(ev1, f.env()); err != nil {
		t.Fatalf("first fact: %v", err)
	}
	afterFirst := paramsVersion(f.state.Params)

	newKey := newPoint(t)
	c2 := MembershipFactContent{
		Schema:   MembershipFactSchema,
		CohortID: "cohort-3",
		Members: []ValidatorKey{
			{Pubkey: f.roster[1].Pubkey, Name: "v2", Index: 1},
			{Pubkey: f.joiner, Name: "v3", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: newKey, FrostPublic: pkpFor(t, newKey, 2),
		RequestID: strings.Repeat("8d", 32), Height: f.anchor, BlockHash: f.hash,
	}
	// The pre-change roster is the cohort the FIRST fact installed, not the
	// genesis one: approvals come from roster[0] and the joiner.
	c2.Approvals = f.approvalsFor(t, &c2,
		ValidatorKey{Pubkey: f.roster[0].Pubkey, Name: "v1", Index: 1},
		ValidatorKey{Pubkey: f.joiner, Name: "v3", Index: 2})
	ev2, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], c2, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev2, f.env()); err != nil {
		t.Fatalf("second fact: %v", err)
	}
	if got := f.state.Params.PrevParamsVersion; got != afterFirst {
		t.Fatalf("second repoint's PrevParamsVersion = %s, want the first repoint's digest %s", got, afterFirst)
	}
}
