package main

// D2 acceptance tests: rotating the committed mint under an all-members-signed
// membership fact.
//
// A fact may carry an OPTIONAL mint bundle (`MembershipFactContent.Mint`). nil
// means "the mint is UNCHANGED" and is the only encoding of that statement, so a
// roster-only fact can never move the mint; non-nil is an explicit ROTATION that
// moves the committed mint for NEW cohorts only -- every committed escrow keeps
// the mint its own cohort names (D1).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Fixtures

// testRotationBundle is a well-formed rotation bundle. It returns a FRESH value
// each call (a fresh Keys map), so a test that mutates one cannot leak into
// another.
func testRotationBundle(t *testing.T) *MintBundle {
	t.Helper()
	return &MintBundle{
		MintURL:  "https://mint-rotated.example.test",
		KeysetID: "00rotatedkeyset",
		Keys: map[string]string{
			"1": realPub(t, 22),
			"2": realPub(t, 23),
		},
		InputFeePpk: 100,
	}
}

// rotateFact builds a fact that carries the bundle, RE-RUNNING the approval
// round over the content that names it (the approvals cover the mint, so a
// mutate-after-approve fact would not be the round a real roster runs).
func rotateFact(t *testing.T, f *membershipFixture, mutate func(*MembershipFactContent)) (*Event, MembershipFactContent) {
	t.Helper()
	return f.factWith(t, f.keys[f.roster[0].Pubkey], func(c *MembershipFactContent) {
		if mutate != nil {
			mutate(c)
		}
		if c.Mint == nil {
			c.Mint = testRotationBundle(t)
		}
		c.Approvals = f.approvalsFor(t, c, f.roster...)
	})
}

// rotatedLiveApp is a live (cohort-less) chain with a committed bid at mint A,
// then a ROTATION to a second fake mint B applied through the applier (the
// fact-parsing half is covered by the tests above, and this half needs a real
// test mint to sign proofs with).
func rotatedLiveApp(t *testing.T) (a *App, mintA, mintB *testMint, id string, oldMintURL string) {
	t.Helper()
	a, mintA, id = liveApp(t)
	a.st.Params.Validators = []ValidatorKey{{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1}}
	a.st.Params.Threshold = 1
	oldMintURL = a.st.Params.MintURL

	bob := newBidder(t)
	_, tx := mintA.bidTx(t, a, bob, id, 200, "a1")
	if res := finalize(t, a, 11, tNow+1, tx); res.TxResults[0].Code != 0 {
		t.Fatalf("fixture bid refused: %s", res.TxResults[0].Log)
	}

	mintB = newTestMint(t)
	mintB.id = "00rotatedkeyset"
	rotated := *bundleForTestMint(mintB, "https://mint-rotated.example.test")
	groupKey := "02" + strings.Repeat("88", 32)
	if err := a.st.applyMembership(&MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-2",
		Members: a.st.Params.Validators, Threshold: a.st.Params.Threshold, Max: len(a.st.Params.Validators),
		GroupKey: groupKey, FrostPublic: json.RawMessage(`{"verifying_key":"` + groupKey + `"}`),
		Height: a.st.Height + 1, Mint: &rotated,
	}); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if a.st.Params.MintURL != rotated.MintURL {
		t.Fatalf("the rotation must repoint the top-level mint, got %q", a.st.Params.MintURL)
	}
	return a, mintA, mintB, id, oldMintURL
}

// ---------------------------------------------------------------------------
// 1. A rotation repoints the top level and stamps the NEW cohort.

func TestMintRotationFactRepointsTopLevelMint(t *testing.T) {
	f := newMembershipFixture(t)
	oldURL := f.state.Params.MintURL
	rotated := testRotationBundle(t)
	ev, _ := rotateFact(t, f, func(c *MembershipFactContent) { c.Mint = rotated })
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("a valid rotation must apply: %v", err)
	}
	p := f.state.Params
	if p.MintURL != rotated.MintURL || p.KeysetID != rotated.KeysetID || p.InputFeePpk != rotated.InputFeePpk {
		t.Fatalf("the top-level mint must be the rotated one: %q/%q/%d", p.MintURL, p.KeysetID, p.InputFeePpk)
	}
	if len(p.Keys) != len(rotated.Keys) {
		t.Fatalf("the top-level keyset carries %d keys, want %d", len(p.Keys), len(rotated.Keys))
	}
	for amt, key := range rotated.Keys {
		if p.Keys[amt] != key {
			t.Fatalf("top-level key for amount %s = %q, want %q", amt, p.Keys[amt], key)
		}
	}
	if len(p.Cohorts) != 2 {
		t.Fatalf("want cohort-1 plus the rotated cohort, got %d", len(p.Cohorts))
	}
	if p.Cohorts[0].Mint == nil || p.Cohorts[0].Mint.MintURL != oldURL {
		t.Fatalf("cohort-1 must keep the PRE-rotation mint %q, got %+v", oldURL, p.Cohorts[0].Mint)
	}
	last := p.Cohorts[1]
	if last.Mint == nil || last.Mint.MintURL != rotated.MintURL || last.Mint.KeysetID != rotated.KeysetID || last.Mint.InputFeePpk != rotated.InputFeePpk {
		t.Fatalf("the appended cohort must carry the rotation, got %+v", last.Mint)
	}
}

// ---------------------------------------------------------------------------
// 2. The digest covers the mint fields AND their presence.

func TestMintRotationDigestCoversMintFields(t *testing.T) {
	f := newMembershipFixture(t)
	roster := f.state.Params.Roster()
	approved := func() *MembershipFactContent {
		c := f.defaultFactContent(t)
		c.Mint = testRotationBundle(t)
		c.Approvals = f.approvalsFor(t, &c, f.roster...)
		return &c
	}
	for name, mutate := range map[string]func(*MintBundle){
		"mintUrl":     func(m *MintBundle) { m.MintURL = "https://mint-other.example.test" },
		"keysetId":    func(m *MintBundle) { m.KeysetID = "00otherkeyset" },
		"keys":        func(m *MintBundle) { m.Keys = map[string]string{"1": realPub(t, 44)} },
		"inputFeePpk": func(m *MintBundle) { m.InputFeePpk = 1 },
	} {
		c := approved()
		mutate(c.Mint)
		if err := c.checkApprovals(roster); !errors.Is(err, ErrMembershipApprovalIncomplete) {
			t.Fatalf("%s: a mint field swapped after the approvals was accepted: %v", name, err)
		}
	}
	// PRESENCE is covered: adding the whole pointer after the approvals...
	c := f.defaultFactContent(t)
	c.Mint = testRotationBundle(t)
	if err := c.checkApprovals(roster); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("adding a mint to an approved non-rotation fact was accepted: %v", err)
	}
	// ...and stripping it out of an approved rotation.
	c2 := approved()
	c2.Mint = nil
	if err := c2.checkApprovals(roster); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("stripping the mint out of an approved rotation was accepted: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 3/3b. The digest bytes are PINNED, so the coverage and the domain tags cannot
// drift silently.

// fixedRotationPayload is a DETERMINISTIC payload (unlike the fixture, whose
// keys are random), so its digests can be pinned by value.
func fixedRotationPayload(t *testing.T) *MembershipFactContent {
	t.Helper()
	return &MembershipFactContent{
		Schema:   MembershipFactSchema,
		CohortID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1},
			{Pubkey: strings.Repeat("b2", 32), Name: "v2", Index: 2},
		},
		Threshold:   2,
		Max:         2,
		GroupKey:    "02" + strings.Repeat("aa", 32),
		FrostPublic: json.RawMessage(`{"verifying_key":"02` + strings.Repeat("aa", 32) + `"}`),
		RequestID:   strings.Repeat("7e", 32),
		Mint: &MintBundle{
			MintURL:     "https://mint-rotated.example.test",
			KeysetID:    "00rotatedkeyset",
			Keys:        map[string]string{"1": realPub(t, 22), "2": realPub(t, 23)},
			InputFeePpk: 100,
		},
	}
}

// Pinned by value: a change here is a PROTOCOL change, not a refactor.
const (
	goldenRotationDigestV3 = "791a14fd2aff9ad4ed8564c5eb1810f48b52ddc57f59749e1011ec5cac3d148b"
	goldenLegacyDigestV2   = "7e703b9d756e21ab8c37d8d20b21c6a0b2c331ae9d9f75d584071c48889bfbb4"
	goldenLegacyDigestV1   = "8a45e8fdd774cfb2952d896981cec56eebc3dc6bdd61389daf941aee884aeb8e"
)

func TestMintRotationDigestGoldenV3(t *testing.T) {
	if membershipApprovalDomain != "arena.membership.approval.v3" {
		t.Fatalf("membershipApprovalDomain = %q, want arena.membership.approval.v3", membershipApprovalDomain)
	}
	d, err := fixedRotationPayload(t).admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(d); got != goldenRotationDigestV3 {
		t.Fatalf("admissionDigest moved:\n got %s\nwant %s", got, goldenRotationDigestV3)
	}
}

func TestLegacyDigestGoldenV1AndV2(t *testing.T) {
	c := fixedRotationPayload(t)
	if legacyV2MembershipApprovalDomain != "arena.membership.approval.v2" || legacyMembershipApprovalDomain != "arena.membership.approval.v1" {
		t.Fatalf("legacy domain tags moved: %q / %q", legacyV2MembershipApprovalDomain, legacyMembershipApprovalDomain)
	}
	v2, err := c.legacyV2AdmissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(v2); got != goldenLegacyDigestV2 {
		t.Fatalf("legacyV2AdmissionDigest moved:\n got %s\nwant %s", got, goldenLegacyDigestV2)
	}
	v1, err := c.legacyAdmissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(v1); got != goldenLegacyDigestV1 {
		t.Fatalf("legacyAdmissionDigest moved:\n got %s\nwant %s", got, goldenLegacyDigestV1)
	}
	// The two older coverages are NOT the same digest, so naming one cannot be
	// confused with naming the other.
	if bytes.Equal(v1, v2) {
		t.Fatal("the v1 and v2 legacy digests must differ")
	}
}

// ---------------------------------------------------------------------------
// 5. Malformed rotations are refused by name; a nil bundle is not a rotation.

func TestMintRotationRejectsMalformedMintFields(t *testing.T) {
	f := newMembershipFixture(t)
	base := func() *MembershipFactContent {
		c := f.defaultFactContent(t)
		c.Mint = testRotationBundle(t)
		return &c
	}
	for name, mutate := range map[string]func(*MintBundle){
		"empty mintUrl":   func(m *MintBundle) { m.MintURL = "" },
		"trailing slash":  func(m *MintBundle) { m.MintURL = m.MintURL + "/" },
		"non-http scheme": func(m *MintBundle) { m.MintURL = "ftp://mint.example.test" },
		"no host":         func(m *MintBundle) { m.MintURL = "https://" },
		"empty keysetId":  func(m *MintBundle) { m.KeysetID = "  " },
		"empty keys":      func(m *MintBundle) { m.Keys = nil },
		"non-numeric key": func(m *MintBundle) { m.Keys = map[string]string{"x": realPub(t, 22)} },
		"zero amount key": func(m *MintBundle) { m.Keys = map[string]string{"0": realPub(t, 22)} },
		"non-point value": func(m *MintBundle) { m.Keys = map[string]string{"1": "02notapoint"} },
		"negative fee":    func(m *MintBundle) { m.InputFeePpk = -1 },
	} {
		c := base()
		mutate(c.Mint)
		if err := c.checkMint(); !errors.Is(err, ErrMembershipBadMint) {
			t.Fatalf("%s: err = %v, want ErrMembershipBadMint", name, err)
		}
	}
	// A 16-hex keyset id is ACCEPTED: the fact's rule is exactly genesis's
	// (a non-empty trimmed id plus a non-empty key set), and the repo's own
	// fixtures carry one.
	c := base()
	c.Mint.KeysetID = "009a1f293253e41e"
	if err := c.checkMint(); err != nil {
		t.Fatalf("a 16-hex keyset id must be accepted (it matches genesis): %v", err)
	}
	// A nil bundle is not a rotation at all.
	if err := (&MembershipFactContent{}).checkMint(); err != nil {
		t.Fatalf("a fact that says nothing about the mint must pass checkMint: %v", err)
	}
	// And the refusal reaches the chain through the parser, before the approvals.
	ev, _ := rotateFact(t, f, func(c *MembershipFactContent) {
		c.Mint = testRotationBundle(t)
		c.Mint.MintURL = c.Mint.MintURL + "/"
	})
	if _, err := ParseMembershipFact(ev, f.state.Params.Roster()); !errors.Is(err, ErrMembershipBadMint) {
		t.Fatalf("a malformed rotation fact = %v, want ErrMembershipBadMint", err)
	}
}

// ---------------------------------------------------------------------------
// 6. A rotation still needs a NEW cohort id and a NEW group key.

func TestMintRotationRequiresNewCohortAndKey(t *testing.T) {
	// Reusing the CURRENT top-level group key.
	f := newMembershipFixture(t)
	ev, _ := rotateFact(t, f, func(c *MembershipFactContent) {
		c.GroupKey = f.state.Params.GroupKey
		c.FrostPublic = f.state.Params.FrostPublic
	})
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); !errors.Is(err, ErrMembershipKeyCollision) {
		t.Fatalf("a rotation reusing the current key = %v, want ErrMembershipKeyCollision", err)
	}

	// Reusing an EXISTING cohort's id.
	f2 := newMembershipFixture(t)
	ev2, _ := rotateFact(t, f2, func(c *MembershipFactContent) { c.CohortID = legacyCohortID })
	withSeam(t, f2.lookup())
	if err := f2.state.applyMembershipFact(ev2, f2.env()); !errors.Is(err, ErrMembershipDuplicateCohort) {
		t.Fatalf("a rotation reusing an existing cohort id = %v, want ErrMembershipDuplicateCohort", err)
	}

	// Reusing an EXISTING cohort's group key.
	f3 := newMembershipFixture(t)
	taken := realPub(t, 21)
	f3.state.Params.Cohorts = []Cohort{{ID: "cohort-1", GroupKey: taken, Mint: mintBundleOf(f3.state.Params)}}
	ev3, _ := rotateFact(t, f3, func(c *MembershipFactContent) {
		c.GroupKey = taken
		c.FrostPublic = pkpFor(t, taken, 2)
	})
	withSeam(t, f3.lookup())
	if err := f3.state.applyMembershipFact(ev3, f3.env()); !errors.Is(err, ErrMembershipKeyCollision) {
		t.Fatalf("a rotation reusing an existing cohort key = %v, want ErrMembershipKeyCollision", err)
	}
}

// ---------------------------------------------------------------------------
// 7. A refused rotation leaves Params byte-identical.

func TestMintRotationRefusedFactLeavesParamsByteIdentical(t *testing.T) {
	f := newMembershipFixture(t)
	before := f.state.canonical()
	beforeParams, err := json.Marshal(f.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := rotateFact(t, f, func(c *MembershipFactContent) {
		c.Mint = testRotationBundle(t)
		c.Mint.MintURL = c.Mint.MintURL + "/" // non-canonical
	})
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); !errors.Is(err, ErrMembershipBadMint) {
		t.Fatalf("a malformed rotation = %v, want ErrMembershipBadMint", err)
	}
	if after := f.state.canonical(); !bytes.Equal(before, after) {
		t.Fatalf("a refused rotation mutated the state:\n before %s\n after  %s", before, after)
	}
	afterParams, err := json.Marshal(f.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeParams, afterParams) {
		t.Fatalf("a refused rotation mutated Params:\n before %s\n after  %s", beforeParams, afterParams)
	}
}

// ---------------------------------------------------------------------------
// 8. A committed escrow is untouched by a later rotation.

func TestMintRotationDoesNotAffectCommittedEscrow(t *testing.T) {
	a, _, mintB, id, oldMintURL := rotatedLiveApp(t)
	// The pre-rotation bid is the one committed on the fixture lot before the
	// rotation.
	var pre *Bid
	for _, b := range a.st.Bids {
		if b.Auction == id {
			pre = b
			break
		}
	}
	if pre == nil {
		t.Fatal("the fixture bid was not committed")
	}
	mb, err := a.st.Params.bidMint(pre)
	if err != nil {
		t.Fatalf("the committed bid must still resolve: %v", err)
	}
	if normalizeMint(mb.MintURL) != normalizeMint(oldMintURL) {
		t.Fatalf("the committed bid resolved mint %q, want the pre-rotation %q", mb.MintURL, oldMintURL)
	}
	if _, _, err := a.st.settlementOutputs(pre, "refund"); err != nil {
		t.Fatalf("the committed template must still settle under cohort-1: %v", err)
	}
	if _, err := committedMint(a.st, pre); err != nil {
		t.Fatalf("committedMint on the pre-rotation bid: %v", err)
	}

	// A FRESH bid is stamped with the NEW cohort and resolves the NEW mint.
	bob2 := newBidder(t)
	ev2, tx2 := mintB.bidTx(t, a, bob2, id, 300, "b1")
	if res := finalize(t, a, 12, tNow+2, tx2); res.TxResults[0].Code != 0 {
		t.Fatalf("a bid at the rotated mint must be admitted: %s", res.TxResults[0].Log)
	}
	fresh := a.st.Bids[ev2.ID]
	if fresh.Cohort != "cohort-2" {
		t.Fatalf("a fresh bid is stamped %q, want cohort-2", fresh.Cohort)
	}
	mb2, err := a.st.Params.bidMint(fresh)
	if err != nil || mb2.KeysetID != mintB.id {
		t.Fatalf("a fresh bid resolved %+v, %v; want the rotated keyset %q", mb2, err, mintB.id)
	}
}

// ---------------------------------------------------------------------------
// 9. On an OPEN lot, only bids escrowed at the new mint are accepted.

func TestMintRotationOpenAuctionAcceptsOnlyNewMintBids(t *testing.T) {
	a, mintA, mintB, id, _ := rotatedLiveApp(t)
	if au := a.st.Auctions[id]; au == nil || au.Status != "open" {
		t.Fatalf("the fixture lot must still be open: %+v", a.st.Auctions[id])
	}
	// A bid escrowed at the OLD mint's keyset is refused by name.
	carol := newBidder(t)
	_, txOld := mintA.bidTx(t, a, carol, id, 300, "b2")
	res := finalize(t, a, 12, tNow+2, txOld)
	if res.TxResults[0].Code == 0 || !strings.Contains(res.TxResults[0].Log, "proof from unpinned keyset") {
		t.Fatalf("an old-mint bid must be refused by name, got %q", res.TxResults[0].Log)
	}
	// One at the NEW mint's keyset is accepted.
	dave := newBidder(t)
	ev, txNew := mintB.bidTx(t, a, dave, id, 400, "b3")
	if res := finalize(t, a, 13, tNow+3, txNew); res.TxResults[0].Code != 0 {
		t.Fatalf("a new-mint bid must be admitted: %s", res.TxResults[0].Log)
	}
	if got := a.st.Bids[ev.ID].Cohort; got != "cohort-2" {
		t.Fatalf("the new-mint bid is stamped %q, want cohort-2", got)
	}
}

// ---------------------------------------------------------------------------
// 10. A create after a rotation must name the NEW mint.

func TestMintRotationCreateAfterRotationMustNameNewMint(t *testing.T) {
	a, _, _, _, oldMintURL := rotatedLiveApp(t)
	seller := newBidder(t)
	mk := func(mintURL string) *Event {
		c := CreateContent{Title: "post-rotation lot", StartPrice: 100, MinIncrement: 10,
			DurationSec: 100, SellerWallet: seller.wallet, Mode: "fixed", MintURL: mintURL}
		b, _ := json.Marshal(c)
		return signEventTags(t, seller.sk, KindCreate, string(b), tNow, [][]string{{"d", "post-rot"}})
	}
	err := a.st.applyCreate(mk(oldMintURL), tNow, 12, true)
	if err == nil || !strings.Contains(err.Error(), "create names an untrusted mint") {
		t.Fatalf("a create naming the OLD mint = %v, want the untrusted-mint refusal", err)
	}
	if err := a.st.applyCreate(mk(a.st.Params.MintURL), tNow, 12, true); err != nil {
		t.Fatalf("a create naming the NEW mint must be accepted: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 11. The rotation moves paramsVersion and carries the lineage.

func TestMintRotationParamsVersionMovesAndCarriesLineage(t *testing.T) {
	f := newMembershipFixture(t)
	before := paramsVersion(f.state.Params)
	ev, _ := rotateFact(t, f, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	after := paramsVersion(f.state.Params)
	if after == before {
		t.Fatal("a mint rotation must move paramsVersion")
	}
	if got := f.state.Params.PrevParamsVersion; got != before {
		t.Fatalf("the lineage must name the pre-rotation digest %q, got %q", before, got)
	}
}

// ---------------------------------------------------------------------------
// 12. Two rotations from the same roster BOTH land (accepted, not refused), and
// a stale approval set is still refused.

func TestMintRotationSecondSameRosterRotationLands(t *testing.T) {
	f := newMembershipFixture(t)
	first := testRotationBundle(t)
	ev1, _ := rotateFact(t, f, func(c *MembershipFactContent) { c.Mint = first })
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev1, f.env()); err != nil {
		t.Fatalf("the first rotation must land: %v", err)
	}
	afterFirst := paramsVersion(f.state.Params)

	// The second fact: same ROSTER (a pure mint rotation changes no member),
	// new cohort id, new group key, its own bundle, its own approvals.
	second := &MintBundle{MintURL: "https://mint-second.example.test", KeysetID: "00secondkeyset",
		Keys: map[string]string{"1": realPub(t, 25)}, InputFeePpk: 7}
	postRoster := f.state.Params.Validators
	key2 := newPoint(t)
	c2 := MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-3",
		Members: postRoster, Threshold: f.state.Params.Threshold, Max: len(postRoster),
		GroupKey: key2, FrostPublic: pkpFor(t, key2, len(postRoster)),
		RequestID: strings.Repeat("6d", 32), Height: f.anchor, BlockHash: f.hash,
		Mint: second,
	}
	c2.Approvals = f.approvalsFor(t, &c2, postRoster...)
	ev2, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], c2, tNow)
	if err != nil {
		t.Fatalf("build the second rotation: %v", err)
	}
	if err := f.state.applyMembershipFact(ev2, f.env()); err != nil {
		t.Fatalf("the second rotation from the same roster must land, got %v", err)
	}
	if got := f.state.Params.MintURL; got != second.MintURL {
		t.Fatalf("the final top-level mint = %q, want the second rotation's %q", got, second.MintURL)
	}
	if got := f.state.Params.PrevParamsVersion; got != afterFirst {
		t.Fatalf("the second rotation's lineage must name the post-first digest %q, got %q", afterFirst, got)
	}

	// FAIL-CLOSED HALF: a fact that changes the member set, carrying only the
	// ORIGINAL roster's approvals, is refused.
	key3 := newPoint(t)
	third := MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-4",
		Members:   append([]ValidatorKey{{Pubkey: f.roster[1].Pubkey, Name: "v2", Index: 3}}, postRoster...),
		Threshold: 2, Max: 3,
		GroupKey: key3, FrostPublic: pkpFor(t, key3, 3),
		RequestID: strings.Repeat("5c", 32), Height: f.anchor, BlockHash: f.hash,
		Mint: second,
	}
	// Indices must be dense 1..3.
	third.Members[0].Index = 1
	for i := range third.Members[1:] {
		third.Members[i+1].Index = i + 2
	}
	third.Approvals = f.approvalsFor(t, &third, f.roster...) // the ORIGINAL roster
	ev3, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], third, tNow)
	if err != nil {
		t.Fatalf("build the stale-approval fact: %v", err)
	}
	if err := f.state.applyMembershipFact(ev3, f.env()); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("a fact carrying only the old roster's approvals = %v, want ErrMembershipApprovalIncomplete", err)
	}
}

// ---------------------------------------------------------------------------
// 13. A cohort that carries no mint refuses settlement, never falling back.

func TestMintRotationCohortWithoutMintRefused(t *testing.T) {
	a, _, _, id, _ := rotatedLiveApp(t)
	// A hand-written cohort with NO bundle, and a valid top-level mint the
	// resolution must NOT fall back to.
	a.st.Params.Cohorts = append(a.st.Params.Cohorts, Cohort{ID: "cohort-broken", GroupKey: "02" + strings.Repeat("dd", 32)})
	var pre *Bid
	for _, b := range a.st.Bids {
		if b.Auction == id {
			pre = b
			break
		}
	}
	if pre == nil {
		t.Fatal("the fixture bid was not committed")
	}
	pre.Cohort = "cohort-broken"
	if _, err := committedMint(a.st, pre); !errors.Is(err, ErrCohortNoMint) {
		t.Fatalf("a mintless cohort = %v, want ErrCohortNoMint", err)
	}
	if _, _, err := a.st.settlementOutputs(pre, "refund"); !errors.Is(err, ErrCohortNoMint) {
		t.Fatalf("settlementOutputs on a mintless cohort = %v, want ErrCohortNoMint", err)
	}
}

// ---------------------------------------------------------------------------
// 14. A roster-only fact INHERITS the mint and cannot move it.

func TestRosterOnlyFactInheritsAndCannotMoveTheMint(t *testing.T) {
	f := newMembershipFixture(t)
	pre, err := f.state.Params.currentMintBundle()
	if err != nil {
		t.Fatalf("the fixture's committed mint must resolve: %v", err)
	}
	mintFields := func(p Params) []byte {
		b, _ := json.Marshal([]any{p.MintURL, p.KeysetID, p.Keys, p.InputFeePpk})
		return b
	}
	beforeFields := mintFields(f.state.Params)
	ev, _ := f.fact(t, nil) // Mint == nil: a roster-only fact
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("a roster-only fact must apply: %v", err)
	}
	p := f.state.Params
	if p.MintURL != pre.MintURL || p.KeysetID != pre.KeysetID || p.InputFeePpk != pre.InputFeePpk {
		t.Fatalf("a roster-only fact moved the top-level mint: %q/%q/%d", p.MintURL, p.KeysetID, p.InputFeePpk)
	}
	if len(p.Keys) != len(pre.Keys) {
		t.Fatalf("a roster-only fact moved the top-level keyset: %d keys", len(p.Keys))
	}
	last := p.Cohorts[len(p.Cohorts)-1]
	if last.Mint == nil || last.Mint.MintURL != pre.MintURL || last.Mint.KeysetID != pre.KeysetID {
		t.Fatalf("the appended cohort must INHERIT the pre-change bundle, got %+v", last.Mint)
	}
	// The four mint fields are byte-identical: the only thing that moved is the
	// roster and the cohort list.
	if after := mintFields(p); !bytes.Equal(beforeFields, after) {
		t.Fatalf("a roster-only fact moved a top-level mint field:\n before %s\n after  %s", beforeFields, after)
	}

	// And the SAME mint spelled with a trailing slash is refused by name.
	f2 := newMembershipFixture(t)
	ev2, _ := rotateFact(t, f2, func(c *MembershipFactContent) {
		c.Mint = &MintBundle{MintURL: f2.state.Params.MintURL + "/", KeysetID: "00same", Keys: testKeysetKeys()}
	})
	withSeam(t, f2.lookup())
	if err := f2.state.applyMembershipFact(ev2, f2.env()); !errors.Is(err, ErrMembershipBadMint) {
		t.Fatalf("a non-canonical spelling of the current mint = %v, want ErrMembershipBadMint", err)
	}
}

// ---------------------------------------------------------------------------
// 15. A roster-only fact on a chain whose committed mint is empty is refused.

func TestNonRotationFactOnAMintlessChainRefused(t *testing.T) {
	f := newMembershipFixture(t)
	f.state.Params.MintURL = ""
	f.state.Params.KeysetID = ""
	f.state.Params.Keys = nil
	f.state.Params.InputFeePpk = 0
	before := f.state.canonical()
	ev, _ := f.fact(t, nil)
	withSeam(t, f.lookup())
	err := f.state.applyMembershipFact(ev, f.env())
	if !errors.Is(err, ErrCohortNoMint) {
		t.Fatalf("a roster-only fact on a mintless chain = %v, want ErrCohortNoMint", err)
	}
	if after := f.state.canonical(); !bytes.Equal(before, after) {
		t.Fatalf("a refused fact mutated the state:\n before %s\n after  %s", before, after)
	}
}
