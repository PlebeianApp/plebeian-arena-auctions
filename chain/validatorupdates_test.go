package main

// STAGE F tests: the CometBFT consensus set must CHANGE when a validator joins.
//
// WRITTEN BEFORE consensus.go / app.go / membershipfact.go carry the change, so
// the first run of this file FAILS TO COMPILE (undefined: ErrConsensusSetMismatch,
// ErrConsensusKeyChanged, consensusSetFromRoster). That is stated plainly in the
// report and is NOT behavioural evidence. The behavioural evidence is the run
// after the implementation, where each test below is seen to pass -- and, for
// the refusal cases, the pre-change run of the SAME assertion against an app
// that emits no update.
//
// WHAT THESE TESTS EXIST TO CATCH:
//  1. a joiner that gains a FROST share but no vote -- the exact defect the
//     owner ruled against ("no such thing as a co-signer"). FinalizeBlock must
//     return an abci.ValidatorUpdate, with the ed25519 consensus key carried in
//     the membership fact, on the block that commits the fact.
//  2. a genesis whose app_state roster and whose CometBFT validator set name
//     different keys -- the app must refuse at InitChain rather than let the
//     two surfaces drift; and it must NOT return a validator list that
//     contradicts the genesis set.
//  3. an update list that is a function of node-local memory rather than of
//     committed state: two independent apps replaying the same block must
//     return the SAME updates (else the two nodes' consensus sets diverge while
//     their app hashes agree -- the consensus split LESSONS §2 describes).
//  4. additivity: the old cohort's key must still be committed, still resolve
//     for a pre-fact escrow, and still produce a valid threshold signature
//     after the repoint. This is the requirement most likely to be hand-waved.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
)

// stageFConsensusKey returns 64 lowercase hex: one fresh ed25519 public key,
// the shape the pairing wire's consensus_pubkey carries and the shape
// InitChainRequest.Validators carries.
func stageFConsensusKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(pub)
}

// stageFFixture is the Item 2 fixture with the chain's consensus binding
// present: every roster member names the ed25519 key its CometBFT validator
// entry is keyed on, exactly as `arena init` and the joint genesis now write it.
type stageFFixture struct {
	*membershipFixture
	consensus map[string]string // roster pubkey -> consensus pubkey
	joinerKey string            // the joiner's consensus pubkey
}

func newStageFFixture(t *testing.T) *stageFFixture {
	t.Helper()
	f := newMembershipFixture(t)
	consensus := map[string]string{}
	for i := range f.roster {
		key := stageFConsensusKey(t)
		f.roster[i].ConsensusPubkey = key
		consensus[f.roster[i].Pubkey] = key
	}
	f.state.Params.Validators = f.roster
	// The AdmitLegacy materialisation copies Params.Validators, so the legacy
	// cohort the fact will create carries the same binding.
	return &stageFFixture{membershipFixture: f, consensus: consensus, joinerKey: stageFConsensusKey(t)}
}

// fact is a VALID 3-member fact: both pre-change members keep their seats and
// their consensus keys, and the joiner arrives with a consensus key of its own.
// Every pre-change roster member approves the ADMISSION digest, which covers
// the member list *including* the consensus keys (membershipAdmission embeds
// []ValidatorKey).
func (f *stageFFixture) fact(t *testing.T, mutate func(c *MembershipFactContent)) (*Event, MembershipFactContent) {
	t.Helper()
	c := MembershipFactContent{
		Schema:   MembershipFactSchema,
		CohortID: "cohort-2",
		Members: []ValidatorKey{
			f.roster[0], f.roster[1],
			{Pubkey: f.joiner, Name: "v3", Index: 3, ConsensusPubkey: f.joinerKey},
		},
		Threshold:   2,
		Max:         3,
		GroupKey:    f.nextKey,
		FrostPublic: pkpFor(t, f.nextKey, 3),
		RequestID:   f.request,
		Height:      f.anchor,
		BlockHash:   f.hash,
	}
	if mutate != nil {
		mutate(&c)
	}
	c.Approvals = f.approvalsFor(t, &c, f.roster...)
	ev, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], c, tNow)
	if err != nil {
		t.Fatalf("build membership fact: %v", err)
	}
	return ev, c
}

// applyFact drives one block carrying the fact through FinalizeBlock, the only
// app-driven moment a CometBFT validator set can change.
func (f *stageFFixture) applyFact(t *testing.T, ev *Event, app *App) *abci.FinalizeBlockResponse {
	t.Helper()
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	res, err := app.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatalf("FinalizeBlock: %v", err)
	}
	if len(res.TxResults) != 1 || res.TxResults[0].Code != 0 {
		t.Fatalf("delivery refused a valid fact: %+v", res.TxResults)
	}
	return res
}

func stageFInitRequest(t *testing.T, p Params, consensus []string) *abci.InitChainRequest {
	t.Helper()
	ab, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	req := &abci.InitChainRequest{AppStateBytes: ab}
	for _, key := range consensus {
		raw, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		req.Validators = append(req.Validators, abci.ValidatorUpdate{
			Power: consensusPower, PubKeyBytes: raw, PubKeyType: cmted25519.KeyType,
		})
	}
	return req
}

// ---------------------------------------------------------------------------
// 2. InitChain: the app and the genesis set must agree, and the app must not
// contradict the genesis set it was handed.

func TestStageFInitChainKeepsGenesisAndRosterConsistent(t *testing.T) {
	f := newStageFFixture(t)
	keys := []string{f.consensus[f.roster[0].Pubkey], f.consensus[f.roster[1].Pubkey]}
	a := NewApp()
	res, err := a.InitChain(context.Background(), stageFInitRequest(t, f.state.Params, keys))
	if err != nil {
		t.Fatalf("InitChain refused a genesis whose roster names exactly its validator set: %v", err)
	}
	// NOT CONTRADICTING THE GENESIS SET: the genesis set is already the set
	// every peer starts from, so the app returns no replacement list. A
	// non-empty list here would let the app silently override it.
	if len(res.Validators) != 0 {
		t.Fatalf("InitChain returned %d validator updates; the genesis set must stand: %+v", len(res.Validators), res.Validators)
	}
	got, err := consensusSetFromRoster(a.st.Params.Validators)
	if err != nil {
		t.Fatalf("the committed roster lost its consensus binding: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("committed consensus set = %v, want both roster keys", got)
	}
	for _, key := range keys {
		if got[key] != consensusPower {
			t.Fatalf("committed set %v does not carry %s at power %d", got, key, consensusPower)
		}
	}
}

func TestStageFInitChainRefusesASetTheRosterDoesNotName(t *testing.T) {
	f := newStageFFixture(t)
	// (a) a genesis validator the roster cannot identify: a silent block
	// producer, which is precisely the inconsistency this stage exists to
	// remove.
	a := NewApp()
	_, err := a.InitChain(context.Background(), stageFInitRequest(t, f.state.Params,
		[]string{f.consensus[f.roster[0].Pubkey], f.consensus[f.roster[1].Pubkey], stageFConsensusKey(t)}))
	if err == nil || !strings.Contains(err.Error(), ErrConsensusSetMismatch.Error()) {
		t.Fatalf("an extra genesis validator was accepted (err=%v), want %s", err, ErrConsensusSetMismatch)
	}
	// (b) a roster member missing from the genesis set: the roster says it is a
	// validator, the consensus set says it is not.
	a = NewApp()
	_, err = a.InitChain(context.Background(), stageFInitRequest(t, f.state.Params,
		[]string{f.consensus[f.roster[0].Pubkey]}))
	if err == nil || !strings.Contains(err.Error(), ErrConsensusSetMismatch.Error()) {
		t.Fatalf("a roster member absent from the genesis set was accepted (err=%v), want %s", err, ErrConsensusSetMismatch)
	}
}

// A genesis written before this field existed (app_state with no
// consensusPubkey on any member) must still START: it has nothing to contradict.
// The app cannot bind identities it was never given, and says so by leaving the
// roster alone. A later addition on such a chain must then bind EVERY member
// (see TestStageFFactMustBindEveryMemberOnceTheChainBindsThem).
func TestStageFInitChainAcceptsALegacyGenesisWithoutConsensusBinding(t *testing.T) {
	f := newMembershipFixture(t) // roster with NO ConsensusPubkey
	a := NewApp()
	keys := []string{stageFConsensusKey(t), stageFConsensusKey(t)}
	if _, err := a.InitChain(context.Background(), stageFInitRequest(t, f.state.Params, keys)); err != nil {
		t.Fatalf("a legacy genesis (no consensus binding) must still start: %v", err)
	}
	if got, err := consensusSetFromRoster(a.st.Params.Validators); err != nil || len(got) != 0 {
		t.Fatalf("a legacy genesis must bind nothing: set=%v err=%v", got, err)
	}
}

// ---------------------------------------------------------------------------
// 1. FinalizeBlock: the joiner becomes a block producer on the block that
// commits the fact, and only on that block.

func TestStageFFinalizeBlockEmitsTheJoinersValidatorUpdate(t *testing.T) {
	f := newStageFFixture(t)
	ev, c := f.fact(t, nil)
	a := appWithFixture(f.membershipFixture, 0)
	res := f.applyFact(t, ev, a)

	if len(res.ValidatorUpdates) != 1 {
		t.Fatalf("ValidatorUpdates = %+v, want exactly the joiner's one update", res.ValidatorUpdates)
	}
	up := res.ValidatorUpdates[0]
	if up.Power != consensusPower {
		t.Fatalf("joiner power = %d, want %d (equal power to the genesis validators)", up.Power, consensusPower)
	}
	if up.PubKeyType != cmted25519.KeyType {
		t.Fatalf("joiner pubkey type = %q, want %q", up.PubKeyType, cmted25519.KeyType)
	}
	if got := hex.EncodeToString(up.PubKeyBytes); got != f.joinerKey {
		t.Fatalf("update names consensus key %s, want the one carried in the fact (%s)", got, f.joinerKey)
	}
	// The roster and the consensus set are now the same three identities.
	if len(a.st.Params.Validators) != 3 {
		t.Fatalf("roster = %d members, want 3", len(a.st.Params.Validators))
	}
	set, err := consensusSetFromRoster(a.st.Params.Validators)
	if err != nil {
		t.Fatalf("committed roster is not consensus-consistent: %v", err)
	}
	if len(set) != 3 || set[f.joinerKey] != consensusPower {
		t.Fatalf("consensus set = %v, want the three roster keys including %s", set, f.joinerKey)
	}
	// The FROST half is untouched by the consensus change: the new cohort is
	// the one the fact carried, with the fact's key and package.
	if groupKeyX(a.st.Params.GroupKey) != groupKeyX(c.GroupKey) {
		t.Fatalf("the app did not repoint the signing key at the fact's cohort")
	}
	if a.st.Params.Threshold != c.Threshold {
		t.Fatalf("the FROST threshold is %d, the fact committed %d", a.st.Params.Threshold, c.Threshold)
	}
}

func TestStageFFinalizeBlockEmitsNothingWithoutAMembershipCommit(t *testing.T) {
	f := newStageFFixture(t)
	a := appWithFixture(f.membershipFixture, 0)
	// A block with no transactions: no fact, no update. An app that re-emitted
	// the whole set every block would be relying on CometBFT to treat it as a
	// no-op -- and a re-emit is a consensus-set change in the block's event log.
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ValidatorUpdates) != 0 {
		t.Fatalf("a block with no membership fact returned validator updates: %+v", res.ValidatorUpdates)
	}
}

// ---------------------------------------------------------------------------
// 3. Determinism: the update list must be a pure function of committed facts.

func TestStageFConsensusUpdateIsIdenticalOnEveryNode(t *testing.T) {
	f := newStageFFixture(t)
	ev, _ := f.fact(t, nil)
	// A second, INDEPENDENT app from the SAME pre-change state, before the first
	// one mutates it (appWithFixture shares the fixture's *State by design).
	a2 := newAppOnState(t, f.state.Params)
	a1 := appWithFixture(f.membershipFixture, 0)
	res1 := f.applyFact(t, ev, a1)
	// Replay the same block on the independent app: it must derive the same
	// updates and the same app hash.
	res2 := f.applyFact(t, ev, a2)
	if len(res1.ValidatorUpdates) != len(res2.ValidatorUpdates) {
		t.Fatalf("two nodes derived %d and %d validator updates", len(res1.ValidatorUpdates), len(res2.ValidatorUpdates))
	}
	for i := range res1.ValidatorUpdates {
		u1, u2 := res1.ValidatorUpdates[i], res2.ValidatorUpdates[i]
		if u1.Power != u2.Power || u1.PubKeyType != u2.PubKeyType || hex.EncodeToString(u1.PubKeyBytes) != hex.EncodeToString(u2.PubKeyBytes) {
			t.Fatalf("update %d differs between nodes: %+v vs %+v", i, u1, u2)
		}
	}
	if hex.EncodeToString(res1.AppHash) != hex.EncodeToString(res2.AppHash) {
		t.Fatalf("app hashes differ across nodes: %x vs %x", res1.AppHash, res2.AppHash)
	}
}

// newAppOnState is an app whose committed state is the given Params, with an
// independent copy of everything else.
func newAppOnState(t *testing.T, p Params) *App {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var cp Params
	if err := json.Unmarshal(raw, &cp); err != nil {
		t.Fatal(err)
	}
	s := newState()
	s.Params = cp
	a := NewApp()
	a.st = s
	return a
}

// ---------------------------------------------------------------------------
// 4. The refusals that keep the two surfaces consistent.

func TestStageFFactMustBindEveryMemberOnceTheChainBindsThem(t *testing.T) {
	f := newStageFFixture(t)
	// The joiner arrives with no consensus key. Applying it would give it a
	// FROST seat and no vote -- the co-signer shape the owner ruled out.
	ev, _ := f.fact(t, func(c *MembershipFactContent) {
		c.Members[2].ConsensusPubkey = ""
	})
	a := appWithFixture(f.membershipFixture, 0)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	before, _ := json.Marshal(a.st.Params)
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.TxResults) != 1 || res.TxResults[0].Code == 0 {
		t.Fatalf("a joiner with no consensus key was admitted: %+v", res.TxResults)
	}
	if !strings.Contains(res.TxResults[0].Log, ErrConsensusSetMismatch.Error()) {
		t.Fatalf("refusal log = %q, want %s", res.TxResults[0].Log, ErrConsensusSetMismatch)
	}
	after, _ := json.Marshal(a.st.Params)
	if string(before) != string(after) {
		t.Fatalf("a refused fact mutated Params:\n before %s\n after  %s", before, after)
	}
	if len(res.ValidatorUpdates) != 0 {
		t.Fatalf("a refused fact emitted validator updates: %+v", res.ValidatorUpdates)
	}
}

func TestStageFFactCannotRekeyAnExistingMember(t *testing.T) {
	f := newStageFFixture(t)
	ev, _ := f.fact(t, func(c *MembershipFactContent) {
		c.Members[0].ConsensusPubkey = stageFConsensusKey(t)
	})
	a := appWithFixture(f.membershipFixture, 0)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	before, _ := json.Marshal(a.st.Params)
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.TxResults) != 1 || res.TxResults[0].Code == 0 {
		t.Fatalf("a fact that re-keyed an existing block producer was admitted: %+v", res.TxResults)
	}
	if !strings.Contains(res.TxResults[0].Log, ErrConsensusKeyChanged.Error()) {
		t.Fatalf("refusal log = %q, want %s", res.TxResults[0].Log, ErrConsensusKeyChanged)
	}
	after, _ := json.Marshal(a.st.Params)
	if string(before) != string(after) {
		t.Fatalf("a refused re-key mutated Params")
	}
}

func TestStageFConsensusKeyMustBeEd25519HexAndUnique(t *testing.T) {
	f := newStageFFixture(t)
	for _, c := range []struct {
		name   string
		mutate func(c *MembershipFactContent)
	}{
		{"not 64 hex", func(c *MembershipFactContent) { c.Members[2].ConsensusPubkey = "not-a-key" }},
		{"duplicate of an existing producer", func(c *MembershipFactContent) { c.Members[2].ConsensusPubkey = c.Members[0].ConsensusPubkey }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev, _ := f.fact(t, c.mutate)
			a := appWithFixture(f.membershipFixture, 0)
			tx, err := EventTransaction(*ev)
			if err != nil {
				t.Fatal(err)
			}
			withSeam(t, f.lookup())
			before, _ := json.Marshal(a.st.Params)
			res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
				Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.TxResults) != 1 || res.TxResults[0].Code == 0 {
				t.Fatalf("%s was admitted: %+v", c.name, res.TxResults)
			}
			after, _ := json.Marshal(a.st.Params)
			if string(before) != string(after) {
				t.Fatalf("%s mutated Params on refusal", c.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// The joiner's STARTUP half. A validator admitted to a later cohort has no share
// in the cohort the chain was on when it first booted -- and must not need one:
// it has to run (and block-sync) BEFORE the fact that admits it can be replayed.

func TestStageFStartupShareIsRequiredOnlyForAMemberOfTheCurrentCohort(t *testing.T) {
	home := t.TempDir()
	member := ValidatorKey{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1}
	joiner := ValidatorKey{Pubkey: strings.Repeat("b2", 32), Name: "v3", Index: 1}
	c := Cohort{ID: "cohort-1", Members: []ValidatorKey{member}, Threshold: 1, Max: 1,
		GroupKey: "02" + strings.Repeat("11", 32)}
	// The joining node is NOT in this cohort: no share is required, and no error
	// is raised for its absence.
	if _, _, required, err := startupShare(home, c, joiner.Pubkey, 0); err != nil || required {
		t.Fatalf("a node outside the current cohort was made to hold its share: required=%v err=%v", required, err)
	}
	// A member without a share is still a hard failure: it is meant to sign.
	if _, _, required, err := startupShare(home, c, member.Pubkey, 0); !required || err == nil {
		t.Fatalf("a member of the current cohort with no share was allowed to start: required=%v err=%v", required, err)
	}
}

// 🔐 NO PRIVATE KEY ON THE WIRE: every published event is a public shape. The
// membership fact carries roster identities and consensus PUBLIC keys; the
// approvals are signatures. The signer's private scalar must not appear in any
// serialisation of the event.
func TestStageFMembershipFactCarriesNoPrivateKey(t *testing.T) {
	f := newStageFFixture(t)
	ev, _ := f.fact(t, nil)
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range f.keys {
		secret := hex.EncodeToString(sk.Serialize())
		if strings.Contains(string(raw), secret) {
			t.Fatalf("a private key leaked into the membership fact: %s", secret)
		}
	}
	for _, field := range []string{"secret", "key_package", "signing_share", "nonces"} {
		if strings.Contains(string(raw), `"`+field+`"`) {
			t.Fatalf("the membership fact carries a private field %q: %s", field, raw)
		}
	}
}

// A share file placed in the WRONG home must be refused by name, not loaded
// silently: the roster derives the index, and the file's own label is the only
// way that mismatch is visible before a partial signature fails.
func TestStageFShareLabelledForAnotherParticipantIsRefused(t *testing.T) {
	home := t.TempDir()
	group := "02" + strings.Repeat("11", 32)
	roster := []ValidatorKey{
		{Pubkey: strings.Repeat("a1", 32), Name: "v1", Index: 1},
		{Pubkey: strings.Repeat("b2", 32), Name: "v2", Index: 2},
		{Pubkey: strings.Repeat("c3", 32), Name: "v3", Index: 3},
	}
	dir := filepath.Join(home, "config", "cohorts", "cohort-2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(frostKeyFile{Participant: 1, KeyPackage: json.RawMessage(`{}`), GroupKey: group})
	if err := os.WriteFile(filepath.Join(dir, "frost_key.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c := Cohort{ID: "cohort-2", Members: roster, Threshold: 2, Max: 3, GroupKey: group}
	if _, _, err := loadShareForCohort(home, c, roster[0].Pubkey, 0); err != nil {
		t.Fatalf("participant 1's own share was refused: %v", err)
	}
	if _, _, err := loadShareForCohort(home, c, roster[2].Pubkey, 2); err == nil {
		t.Fatal("a share labelled for participant 1 was served to participant 3")
	}
}

// EQUALITY IN EVERY WAY: after the addition the joiner is authorised on every
// path a founder uses. Each assertion names the code that decides it, so the
// claim is evidenced rather than asserted:
//   - Params.IsValidator (verdict.go) / isValidatorIdentity (factcheck.go:75):
//     membership in Params.Validators, no founding test.
//   - settlementRank (settlement_execute.go:101): sorts EVERY roster member by
//     pubkey and returns the rank; a joiner can be rank 0.
//   - the cohort rules (membershipfact.go checkMembers): Max == len(Members),
//     2 <= Threshold <= Max <= membershipMaxMembers, applied to all members.
func TestStageFJoinerIsEqualToFoundersOnEveryAuthorisationPath(t *testing.T) {
	f := newStageFFixture(t)
	ev, c := f.fact(t, nil)
	a := appWithFixture(f.membershipFixture, 0)
	f.applyFact(t, ev, a)
	p := a.st.Params
	if len(p.Validators) != 3 {
		t.Fatalf("roster = %d, want 3", len(p.Validators))
	}
	// Verdict authority: the joiner is a validator identity exactly as the
	// founders are, and the cohort's membership is the same set.
	for _, v := range p.Validators {
		if !p.IsValidator(v.Pubkey) {
			t.Fatalf("%s is in Params.Validators but IsValidator says no", v.Pubkey)
		}
		if !isValidatorIdentity(p, v.Pubkey) {
			t.Fatalf("%s is in Params.Validators but isValidatorIdentity says no", v.Pubkey)
		}
	}
	// Settlement election: every member is ranked, ranks are distinct 0..n-1,
	// and the joiner is one of them -- rank 0 included.
	ranks := map[int]string{}
	for _, v := range p.Validators {
		r := settlementRank(p.Validators, v.Pubkey)
		if r < 0 {
			t.Fatalf("%s is not electable (settlementRank -1)", v.Pubkey)
		}
		if prev, dup := ranks[r]; dup {
			t.Fatalf("rank %d is held by both %s and %s", r, prev, v.Pubkey)
		}
		ranks[r] = v.Pubkey
	}
	if _, ok := ranks[0]; !ok {
		t.Fatal("no rank 0: the election is empty")
	}
	// The committed cohort obeys the SAME shape rules for every member: the
	// fact's own checkMembers ran on the whole list, and Max covers all three.
	var cohort Cohort
	for _, co := range p.Cohorts {
		if co.ID == c.CohortID {
			cohort = co
		}
	}
	if cohort.ID == "" || cohort.Max != len(cohort.Members) || cohort.Max != 3 {
		t.Fatalf("the new cohort's shape is wrong: %+v", cohort)
	}
	if cohort.Threshold < membershipMinThreshold || cohort.Threshold > cohort.Max || cohort.Max > membershipMaxMembers {
		t.Fatalf("the new cohort's threshold/max is outside the rules every member is held to: %+v", cohort)
	}
}

// The operator-facing gate (`arena joindigest` / `arena joinsign`, which call
// checkPayload) must refuse a malformed consensus key BEFORE a validator signs
// it -- a signature over a payload the chain will refuse costs every operator a
// round.
func TestStageFPayloadCheckRefusesABadConsensusKey(t *testing.T) {
	f := newStageFFixture(t)
	_, c := f.fact(t, nil)
	c.Members[2].ConsensusPubkey = "not-a-consensus-key"
	if err := c.checkPayload(); err == nil {
		t.Fatal("checkPayload admitted a malformed consensusPubkey")
	}
	c.Members[2].ConsensusPubkey = f.joinerKey
	if err := c.checkPayload(); err != nil {
		t.Fatalf("checkPayload refused a valid payload: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Additivity and the signing half: the old cohort keeps its key, keeps
// resolving for a pre-fact escrow, and still produces a VALID signature after
// the repoint. The signatures are real FROST threshold signatures from the
// `arena-frost` binary, not blobs: two of three shares are enough, and the
// aggregate verifies under the cohort's group key.

func TestStageFOldCohortStillSignsAndStillResolvesAfterTheAddition(t *testing.T) {
	oldKeys, oldPKP, oldGroup, err := frostDKG(2, 2)
	if err != nil {
		t.Skipf("arena-frost unavailable: %v", err)
	}
	newKeys, newPKP, newGroup, err := frostDKG(3, 2)
	if err != nil {
		t.Fatalf("the candidate cohort's DKG failed: %v", err)
	}

	// The pre-fact chain is on the OLD cohort, with a bid already escrowed on it.
	f := newStageFFixture(t)
	f.state.Params.GroupKey = oldGroup
	f.state.Params.FrostPublic = oldPKP
	f.state.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: f.state.Params.Validators, Threshold: 2, Max: 2,
		GroupKey: oldGroup, FrostPublic: oldPKP, CreatedH: 0,
	}}
	f.state.Bids["pre-fact-bid"] = &Bid{ID: "pre-fact-bid", Status: "leading", Auction: "lot", Cohort: legacyCohortID}
	oldCohortBefore, _ := json.Marshal(f.state.Params.Cohorts[0])

	ev, c := f.fact(t, func(c *MembershipFactContent) {
		c.GroupKey = newGroup
		c.FrostPublic = newPKP
	})
	// The fixture's structurally-sound package is replaced by the REAL one, so
	// the chain commits the key the ceremony produced.
	a := appWithFixture(f.membershipFixture, 0)
	f.applyFact(t, ev, a)

	// (a) the old cohort entry is BYTE-IDENTICAL -- history is not rewritten.
	oldCohortAfter, _ := json.Marshal(a.st.Params.Cohorts[0])
	if string(oldCohortBefore) != string(oldCohortAfter) {
		t.Fatalf("the addition rewrote the old cohort:\n before %s\n after  %s", oldCohortBefore, oldCohortAfter)
	}
	// (b) a bid committed before the fact still resolves to the OLD cohort's key.
	key, err := committeeGroupKeyFor(a.st, "pre-fact-bid")
	if err != nil {
		t.Fatalf("a pre-fact escrow no longer resolves: %v", err)
	}
	if groupKeyX(key) != groupKeyX(oldGroup) {
		t.Fatalf("the pre-fact escrow resolves to %s, want the old cohort's %s", key, oldGroup)
	}
	// (c) the OLD shares still produce a valid threshold signature. The
	// ceremony signs a 32-byte hash, so hash the message first (as the node's
	// release path does) and verify against the same bytes.
	msg := sha256.Sum256([]byte("stage-f: a verdict signed after the repoint"))
	oldSig, err := stageFThresholdSign(t, oldKeys[:2], []int{1, 2}, oldPKP, msg[:])
	if err != nil {
		t.Fatalf("the old cohort can no longer sign: %v", err)
	}
	if !schnorrVerifyHash(msg[:], oldGroup, oldSig) {
		t.Fatal("the old cohort's aggregate does not verify under its own group key")
	}
	// (d) the NEW shares produce a valid threshold signature too -- two of the
	// three holders are enough (threshold 2, max 3), which is what "the new
	// cohort can sign" means.
	newSig, err := stageFThresholdSign(t, newKeys[:2], []int{1, 2}, newPKP, msg[:])
	if err != nil {
		t.Fatalf("the new cohort cannot sign: %v", err)
	}
	if !schnorrVerifyHash(msg[:], newGroup, newSig) {
		t.Fatal("the new cohort's aggregate does not verify under the committed group key")
	}
	if schnorrVerifyHash(msg[:], oldGroup, newSig) {
		t.Fatal("the new cohort's signature verifies under the OLD key, so the two cohorts are not distinct")
	}
	if groupKeyX(a.st.Params.GroupKey) != groupKeyX(newGroup) {
		t.Fatalf("the chain's group key is %s, want the new cohort's %s", a.st.Params.GroupKey, newGroup)
	}
	_ = c
}

// stageFThresholdSign runs the real ceremony's signing half: one commit per
// signer, one signing package, one share per signer, and the aggregate. The Go
// side never sees a group secret; each participant signs with its own share.
func stageFThresholdSign(t *testing.T, shares []json.RawMessage, ids []int, pkp json.RawMessage, msg []byte) (string, error) {
	t.Helper()
	if len(ids) != len(shares) {
		return "", fmt.Errorf("stageFThresholdSign: %d shares for %d ids", len(shares), len(ids))
	}
	commitments := map[string]json.RawMessage{}
	nonces := map[string]json.RawMessage{}
	for i, share := range shares {
		var c struct {
			Commitments json.RawMessage `json:"commitments"`
			Nonces      json.RawMessage `json:"nonces"`
		}
		if err := frostCall("commit", map[string]any{"key_package": share}, &c); err != nil {
			return "", fmt.Errorf("commit %d: %w", ids[i], err)
		}
		id := fmt.Sprintf("%d", ids[i])
		commitments[id], nonces[id] = c.Commitments, c.Nonces
	}
	var sp struct {
		SigningPackage json.RawMessage `json:"signing_package"`
	}
	if err := frostCall("package", map[string]any{"commitments": commitments, "message": hex.EncodeToString(msg)}, &sp); err != nil {
		return "", fmt.Errorf("package: %w", err)
	}
	signed := map[string]json.RawMessage{}
	for i, share := range shares {
		var s struct {
			Share json.RawMessage `json:"share"`
		}
		id := fmt.Sprintf("%d", ids[i])
		if err := frostCall("sign", map[string]any{
			"key_package": share, "nonces": nonces[id], "signing_package": sp.SigningPackage,
		}, &s); err != nil {
			return "", fmt.Errorf("sign %d: %w", ids[i], err)
		}
		signed[id] = s.Share
	}
	var agg struct {
		Signature string `json:"signature"`
		GroupKey  string `json:"group_key"`
	}
	if err := frostCall("aggregate", map[string]any{
		"signing_package": sp.SigningPackage, "shares": signed, "public_key_package": pkp,
	}, &agg); err != nil {
		return "", fmt.Errorf("aggregate: %w", err)
	}
	return agg.Signature, nil
}
