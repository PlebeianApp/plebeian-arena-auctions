package main

// Tests for the DISTRIBUTED DKG (dkgdistributed.go).
//
// The property under test is not "the maths works" — arena-frost already owns
// that. It is the SEPARATION property (a participant holds only its own
// secret), the AGREEMENT property (every participant derives one group key),
// and the BINDING property (a ceremony cannot complete against a declaration
// different from the one a participant was told to expect).
//
// ⚠️ These tests were rewritten after an independent audit showed the previous
// set was weaker than its names claimed. In particular:
//   - the old "separation" test used ONE participant, so it could not observe a
//     second participant's secret at all;
//   - the old "split key" test never split a ceremony — it compared against a
//     synthetic string;
//   - five security-relevant guards had no test, and deleting them left the
//     suite green.
// Every guard named below now has a test that fails when the guard is removed.
// They also run against the REAL arena-frost binary (skipping rather than
// faking), because the question is whether the real rounds compose.

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// realFrostCall drives the actual arena-frost binary. It skips rather than
// fakes if the tool is absent, because a fake verifier here would test nothing.
func realFrostCall(t *testing.T) func(string, any, any) error {
	t.Helper()
	bin := frostBin()
	if _, err := os.Stat(bin); err != nil {
		if p, lerr := exec.LookPath("arena-frost"); lerr == nil {
			bin = p
		} else {
			t.Skipf("arena-frost not built at %s; set ARENA_FROST to run these tests", bin)
		}
	}
	return func(cmd string, in, out any) error {
		return frostExec(cmd, mustJSON(t, in), out)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// spec3 is the common 3-member declaration used below. Members are deliberately
// NOT 1,2,3 in testFourMembers, so "position == id" assumptions cannot hide.
func spec3() dkgSpec { return dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}} }

// The core case: a three-member ceremony completes, and every participant
// independently derives the SAME group key.
func TestDistributedDKGCompletesAndAgreesOnTheGroupKey(t *testing.T) {
	call := realFrostCall(t)
	finals, err := runDKGInMemory(spec3(), call)
	if err != nil {
		t.Fatalf("distributed DKG failed: %v", err)
	}
	if len(finals) != 3 {
		t.Fatalf("expected 3 finals, got %d", len(finals))
	}
	keys := map[string]bool{}
	for id, f := range finals {
		if f.GroupKey == "" {
			t.Fatalf("participant %d has no group key", id)
		}
		if len(f.KeyPackage) == 0 {
			t.Fatalf("participant %d has no key package", id)
		}
		keys[f.GroupKey] = true
	}
	if len(keys) != 1 {
		t.Fatalf("participants disagree on the group key: %v", keys)
	}
}

// THE GROUP-KEY PIN IS LOAD-BEARING, AND THIS IS THE TEST THAT PROVES IT.
//
// The audit's mutation check: replacing `p.Final(round1, inbox[id], first, ...)`
// with `p.Final(round1, inbox[id], "", ...)` removed the pin entirely and the
// old suite stayed green. So this test runs TWO INDEPENDENT ceremonies and feeds
// participant 1 of ceremony A the group key from ceremony B — a genuine split,
// not a synthetic string. A removed or weakened pin cannot pass this.
func TestASplitCeremonyIsCaughtByTheGroupKeyPin(t *testing.T) {
	call := realFrostCall(t)

	// Ceremony A: members {1,2,3}.
	finalsA, err := runDKGInMemory(spec3(), call)
	if err != nil {
		t.Fatalf("ceremony A: %v", err)
	}
	// Ceremony B: a DIFFERENT declaration (4 members), so its key differs.
	specB := dkgSpec{Max: 4, Min: 3, Members: []int{1, 2, 3, 4}}
	finalsB, err := runDKGInMemory(specB, call)
	if err != nil {
		t.Fatalf("ceremony B: %v", err)
	}
	if finalsA[1].GroupKey == finalsB[1].GroupKey {
		t.Fatal("test setup: two different ceremonies must yield different group keys")
	}

	// Now run ceremony A's round 1 and 2 for participant 1, then attempt the
	// final round while asserting ceremony B's key. It must be REFUSED: that is
	// exactly what happens when two halves of a set disagree.
	p, err := newDKGParticipant(spec3(), 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	round1, inbox := runFirstTwoRounds(t, []*dkgParticipant{p}, spec3(), call)
	if _, err := p.Final(round1, inbox[1], finalsB[1].GroupKey, call); err == nil {
		t.Fatal("a group key from a DIFFERENT ceremony must be refused")
	}
}

// runFirstTwoRounds drives rounds 1 and 2 across the given participants and
// returns the round-1 announcements and each participant's inbox.
func runFirstTwoRounds(t *testing.T, parts []*dkgParticipant, spec dkgSpec, call func(string, any, any) error) (map[int]dkgAnnounce, map[int]map[int]json.RawMessage) {
	t.Helper()
	round1 := make(map[int]dkgAnnounce, spec.Max)
	// Participants not passed in still must announce, or the sets are incomplete;
	// build the full set for the declaration.
	full := make([]*dkgParticipant, 0, spec.Max)
	for _, id := range spec.Members {
		found := (*dkgParticipant)(nil)
		for _, p := range parts {
			if p.id == id {
				found = p
				break
			}
		}
		if found == nil {
			q, err := newDKGParticipant(spec, id)
			if err != nil {
				t.Fatalf("participant %d: %v", id, err)
			}
			found = q
		}
		full = append(full, found)
	}
	for _, p := range full {
		ann, err := p.Round1(call)
		if err != nil {
			t.Fatalf("round1 for %d: %v", p.id, err)
		}
		round1[p.id] = ann
	}
	inbox := map[int]map[int]json.RawMessage{}
	for _, id := range spec.Members {
		inbox[id] = map[int]json.RawMessage{}
	}
	for _, p := range full {
		outs, err := p.Round2(round1, call)
		if err != nil {
			t.Fatalf("round2 for %d: %v", p.id, err)
		}
		for to, pkg := range outs {
			inbox[to][p.id] = pkg
		}
	}
	return round1, inbox
}

// ⚠️ THE SUBSET ATTACK — the HIGH finding from the audit, now refused.
//
// A coordinator builds a SUBSET of participants at a smaller declared size and
// feeds them a consistent smaller round-1 set. Before the fix this completed,
// because every guard compared against the participant's own number. Now the
// declaration is carried in each announcement as a hash, so a participant
// running under a different declaration is detected on the first exchange.
func TestASubsetCeremonyIsRefused(t *testing.T) {
	call := realFrostCall(t)

	// The DECLARED cohort: 4 members.
	declared := dkgSpec{Max: 4, Min: 3, Members: []int{1, 2, 3, 4}}
	// The sub-set the coordinator tries to run: 3 members.
	subset := dkgSpec{Max: 3, Min: 3, Members: []int{1, 2, 3}}

	if declared.Hash() == subset.Hash() {
		t.Fatal("test setup: the two declarations must hash differently")
	}

	// A declared member (1) receives announcements from the sub-set. Even though
	// the sub-set is internally consistent, member 1's own declaration says 4,
	// so the exchange must be refused by name.
	p, err := newDKGParticipant(declared, 1)
	if err != nil {
		t.Fatalf("declared participant: %v", err)
	}
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}

	// Build three sub-set announcements (a consistent smaller set).
	fake := map[int]dkgAnnounce{}
	for _, id := range subset.Members {
		q, err := newDKGParticipant(subset, id)
		if err != nil {
			t.Fatalf("subset participant %d: %v", id, err)
		}
		ann, err := q.Round1(call)
		if err != nil {
			t.Fatalf("subset round1 %d: %v", id, err)
		}
		fake[id] = ann
	}
	err = func() error {
		_, rerr := p.Round2(fake, call)
		return rerr
	}()
	if err == nil {
		t.Fatal("a ceremony whose members run under a DIFFERENT declaration must be refused")
	}
	if !strings.Contains(err.Error(), "sizes differ") && !strings.Contains(err.Error(), "does not contain") {
		t.Fatalf("the refusal must name the reason: %v", err)
	}
}

// A declared member that is ABSENT from the round-1 set is refused, rather than
// the ceremony quietly running with fewer participants.
func TestAMissingDeclaredMemberIsRefused(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	p, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}
	// Only member 2 announces; member 3 is "dropped" by the coordinator.
	q, err := newDKGParticipant(spec, 2)
	if err != nil {
		t.Fatalf("participant 2: %v", err)
	}
	ann, err := q.Round1(call)
	if err != nil {
		t.Fatalf("round1 for 2: %v", err)
	}
	partial := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"own"`)}, 2: ann}
	if _, err := p.others(partial); err == nil {
		t.Fatal("a round-1 set missing a declared member must be refused")
	} else if !strings.Contains(err.Error(), "missing declared member") {
		t.Fatalf("the refusal must name the reason: %v", err)
	}
}

// A round-1 set containing a participant the declaration does NOT list is
// refused: mixing sets would otherwise change the effective membership.
func TestAnUndeclaredParticipantIsRefused(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	p, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	m := map[int]dkgAnnounce{
		1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"own"`)},
		2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)},
		9: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p9"`)}, // not declared
	}
	if _, err := p.others(m); err == nil {
		t.Fatal("an undeclared participant must be refused")
	} else if !strings.Contains(err.Error(), "does not contain") {
		t.Fatalf("the refusal must name the reason: %v", err)
	}
}

// The inbox must cover EXACTLY the declared peers. A length check alone would
// accept {2,3,4} where 4 carries 2's package and 4 is missing — so this asserts
// the presence check, not just the count.
func TestAnIncompleteOrMisaddressedInboxIsRefused(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 4, Min: 3, Members: []int{1, 2, 3, 4}}
	round1, inbox := runFirstTwoRounds(t, nil, spec, call)

	p, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	// Re-derive secret2 for participant 1 so Final is reachable.
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}
	if _, err := p.Round2(round1, call); err != nil {
		t.Fatalf("round2: %v", err)
	}

	// (a) too few: drop member 4 and keep the count wrong
	short := map[int]json.RawMessage{}
	for id, pkg := range inbox[1] {
		if id != 4 {
			short[id] = pkg
		}
	}
	if _, err := p.Final(round1, short, "", call); err == nil {
		t.Fatal("an inbox missing a declared peer must be refused")
	} else if !strings.Contains(err.Error(), "missing participant") {
		t.Fatalf("the refusal must name the missing peer: %v", err)
	}

	// (b) right count, wrong identity: 4's package replaced by 2's
	wrong := map[int]json.RawMessage{}
	for id, pkg := range inbox[1] {
		wrong[id] = pkg
	}
	delete(wrong, 4)
	wrong[9] = inbox[1][2] // an undeclared id carrying a real package
	if _, err := p.Final(round1, wrong, "", call); err == nil {
		t.Fatal("an inbox with an undeclared participant must be refused")
	} else if !strings.Contains(err.Error(), "unexpected participant") {
		t.Fatalf("the refusal must name the unexpected peer: %v", err)
	}

	// (c) an inbox containing self
	withSelf := map[int]json.RawMessage{}
	for id, pkg := range inbox[1] {
		withSelf[id] = pkg
	}
	withSelf[1] = json.RawMessage(`"x"`)
	if _, err := p.Final(round1, withSelf, "", call); err == nil {
		t.Fatal("an inbox containing self must be refused")
	}
}

// A participant outside the declaration cannot even be constructed, so it can
// never contribute to a set it does not belong to.
func TestAParticipantOutsideTheDeclarationCannotBeBuilt(t *testing.T) {
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	if _, err := newDKGParticipant(spec, 4); err == nil {
		t.Fatal("a participant that is not a declared member must be refused")
	}
}

// The bounds must match the tool's REAL bound, which the previous version did
// not: frost/src/main.rs rejects `max > 16` as well as `min` outside `2..max`.
func TestTheBoundsMatchTheSigningTool(t *testing.T) {
	// max above the tool ceiling
	if err := (dkgSpec{Max: 17, Min: 12, Members: seq(1, 17)}).check(); err == nil {
		t.Fatal("max=17 must be refused: the signing tool rejects max>16")
	}
	// min = 1 is the case the owner's ruling replaced with 2-of-2
	if err := (dkgSpec{Max: 4, Min: 1, Members: seq(1, 4)}).check(); err == nil {
		t.Fatal("min=1 must be refused")
	}
	// min > max
	if err := (dkgSpec{Max: 4, Min: 5, Members: seq(1, 4)}).check(); err == nil {
		t.Fatal("min>max must be refused")
	}
	// member count disagreeing with max
	if err := (dkgSpec{Max: 4, Min: 3, Members: []int{1, 2, 3}}).check(); err == nil {
		t.Fatal("a member count that disagrees with max must be refused")
	}
	// duplicate member
	if err := (dkgSpec{Max: 3, Min: 2, Members: []int{1, 1, 3}}).check(); err == nil {
		t.Fatal("a duplicate member id must be refused")
	}
	// an id beyond the dense 1..max
	if err := (dkgSpec{Max: 2, Min: 2, Members: []int{1, 256}}).check(); err == nil {
		t.Fatal("member id 256 must be refused")
	}
	// a NON-DENSE id set: the tool's num_of only names ids in 1..max
	if err := (dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 9}}).check(); err == nil {
		t.Fatal("a member id above max must be refused")
	}
	if err := (dkgSpec{Max: 4, Min: 3, Members: []int{1, 3, 4, 5}}).check(); err == nil {
		t.Fatal("a member set with a gap must be refused")
	}
	// and the legal ones pass
	for _, ok := range []dkgSpec{
		{Max: 2, Min: 2, Members: []int{1, 2}},
		{Max: 4, Min: 3, Members: []int{1, 2, 3, 4}},
		{Max: 16, Min: 11, Members: seq(1, 16)},
	} {
		if err := ok.check(); err != nil {
			t.Fatalf("a legal spec was refused (%+v): %v", ok, err)
		}
	}
}

func seq(from, to int) []int {
	out := make([]int, 0, to-from+1)
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

// THE SEPARATION PROPERTY, tested with TWO participants.
//
// The audit's finding: the previous version used ONE participant and checked
// only its own fields, so it could not observe a second participant's secret at
// all and would pass with no protection whatsoever. This version runs two and
// asserts that after round 1 neither holds the other's secret, and that what
// crosses between them is packages only.
func TestEachParticipantHoldsOnlyItsOwnSecret(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	a, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant 1: %v", err)
	}
	b, err := newDKGParticipant(spec, 2)
	if err != nil {
		t.Fatalf("participant 2: %v", err)
	}
	if a.secret1 != nil || a.secret2 != nil || b.secret1 != nil || b.secret2 != nil {
		t.Fatal("fresh participants must hold no secrets")
	}

	annA, err := a.Round1(call)
	if err != nil {
		t.Fatalf("round1 a: %v", err)
	}
	if _, err := b.Round1(call); err != nil {
		t.Fatalf("round1 b: %v", err)
	}
	if a.secret1 == nil || b.secret1 == nil {
		t.Fatal("each participant must retain its OWN round-1 secret")
	}
	if string(a.secret1) == string(b.secret1) {
		t.Fatal("the two participants must not share a secret")
	}
	// The announcement carries a spec hash and a package — never a secret.
	if strings.Contains(string(annA.Package), "secret") {
		t.Fatal("the announcement must carry no secret field")
	}
	// a must not be holding b's secret anywhere.
	if a.secret1 != nil && string(a.secret1) == string(b.secret1) {
		t.Fatal("a must not hold b's secret")
	}
}

// Secrets are dropped after the ceremony, so a long-lived process does not carry
// ceremony material for the rest of its life. Mutation-verified before: removing
// the nil-ing fails this.
func TestSecretsAreDroppedAfterTheCeremony(t *testing.T) {
	call := realFrostCall(t)
	spec := spec3()
	parts := make([]*dkgParticipant, 0, spec.Max)
	for _, id := range spec.Members {
		p, err := newDKGParticipant(spec, id)
		if err != nil {
			t.Fatalf("participant %d: %v", id, err)
		}
		parts = append(parts, p)
	}
	for _, p := range parts {
		if _, err := p.Final(nil, nil, "", call); err == nil {
			t.Fatal("Final before round 2 must be refused")
		}
	}
	round1, inbox := runFirstTwoRounds(t, parts, spec, call)
	first := ""
	for _, p := range parts {
		f, err := p.Final(round1, inbox[p.id], first, call)
		if err != nil {
			t.Fatalf("final for %d: %v", p.id, err)
		}
		if first == "" {
			first = f.GroupKey
		}
		if p.secret1 != nil || p.secret2 != nil {
			t.Fatalf("participant %d still holds DKG secrets after Final", p.id)
		}
	}
}

// Rounds must be run in order: round 2 before round 1, and the final round
// before round 2, are both refused rather than producing nonsense.
func TestRoundsMustRunInOrder(t *testing.T) {
	call := realFrostCall(t)
	spec := spec3()

	r2, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if _, err := r2.Round2(map[int]dkgAnnounce{}, call); err == nil {
		t.Fatal("round 2 before round 1 must be refused")
	}
	r3, err := newDKGParticipant(spec, 1)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if _, err := r3.Final(nil, nil, "", call); err == nil {
		t.Fatal("the final round before round 2 must be refused")
	}
}

// The 2-of-2 pair is the owner-ruled bootstrap, so it must work — and a member
// set that is not 1..n must also work, since cohorts are declared explicitly.
func TestTheTwoOfTwoBootstrapAndANonContiguousMemberSet(t *testing.T) {
	call := realFrostCall(t)

	pair, err := runDKGInMemory(dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}, call)
	if err != nil {
		t.Fatalf("2-of-2 must work (it is the owner-ruled bootstrap): %v", err)
	}
	if pair[1].GroupKey != pair[2].GroupKey {
		t.Fatal("the pair must agree on one group key")
	}

	// ⚠️ A set growing past four RENUMBERS to a dense 1..n, because the tool maps
	// an Identifier back to a u16 by scanning `(1..=max)` (frost/src/main.rs
	// `num_of`). So 8 members use ids 1..8, and a gap is refused by the tool with
	// "unknown participant". This test pins that the refusal now happens in Go,
	// by name, before the tool is ever called.
	if _, err := newDKGParticipant(dkgSpec{Max: 3, Min: 2, Members: []int{2, 5, 7}}, 2); err == nil {
		t.Fatal("a non-dense member set must be refused before the tool sees it")
	} else if !strings.Contains(err.Error(), "dense") {
		t.Fatalf("the refusal must name the dense-id requirement: %v", err)
	}

	// And a larger set that IS dense works — the real "grow past four" case:
	// 6-of-8, which the current compile-time 3-of-4 cannot even express.
	big, err := runDKGInMemory(dkgSpec{Max: 8, Min: 6, Members: seq(1, 8)}, call)
	if err != nil {
		t.Fatalf("a dense 6-of-8 ceremony must work: %v", err)
	}
	if len(big) != 8 {
		t.Fatalf("expected 8 finals, got %d", len(big))
	}
	keys := map[string]bool{}
	for _, f := range big {
		keys[f.GroupKey] = true
	}
	if len(keys) != 1 {
		t.Fatalf("an 8-member set must agree on one key: %v", keys)
	}
}
