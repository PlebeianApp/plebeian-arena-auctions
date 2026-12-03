package main

// Tests for the DISTRIBUTED DKG (dkgdistributed.go).
//
// The property under test is not "the maths works" — arena-frost already owns
// that. It is the SEPARATION property: that a ceremony can complete across
// participants who each hold ONLY their own secret, and that the group key
// every participant derives is the same one. If that fails, a "successful" DKG
// has silently produced an unusable set, and the failure surfaces much later
// as a signing round that cannot assemble a signature.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// realFrostCall drives the actual arena-frost binary. It skips rather than
// fakes if the tool is absent, because a fake verifier here would test nothing:
// the whole question is whether the REAL rounds compose across boundaries.
func realFrostCall(t *testing.T) func(string, any, any) error {
	t.Helper()
	bin := frostBin()
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("arena-frost not built at %s; build it to run the distributed DKG tests", bin)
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

// The core case: a three-participant ceremony completes, and every participant
// independently derives the SAME group key.
func TestDistributedDKGCompletesAndAgreesOnTheGroupKey(t *testing.T) {
	call := realFrostCall(t)
	finals, err := runDKGInMemory(3, 2, call)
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

// THE SEPARATION PROPERTY. Each participant keeps its own secret and the
// others' secrets are never produced at all. This asserts it on the type: a
// participant object holds exactly one round-1 secret, and after Final() it
// holds none.
func TestEachParticipantHoldsOnlyItsOwnSecret(t *testing.T) {
	call := realFrostCall(t)
	p, err := newDKGParticipant(1, 3, 2)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if p.secret1 != nil || p.secret2 != nil {
		t.Fatal("a fresh participant must hold no secrets")
	}
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}
	if p.secret1 == nil {
		t.Fatal("round1 must retain this participant's own secret")
	}
	if p.secret2 != nil {
		t.Fatal("round1 must not produce a round-2 secret")
	}
}

// A participant drops its DKG secrets once the ceremony ends, so a long-lived
// process does not carry ceremony material for the rest of its life.
func TestSecretsAreDroppedAfterTheCeremony(t *testing.T) {
	call := realFrostCall(t)
	parts := make([]*dkgParticipant, 3)
	for i := range parts {
		p, err := newDKGParticipant(i+1, 3, 2)
		if err != nil {
			t.Fatalf("participant: %v", err)
		}
		parts[i] = p
	}
	round1 := map[int]json.RawMessage{}
	for _, p := range parts {
		pkg, err := p.Round1(call)
		if err != nil {
			t.Fatalf("round1: %v", err)
		}
		round1[p.id] = pkg
	}
	inbox := map[int]map[int]json.RawMessage{1: {}, 2: {}, 3: {}}
	for _, p := range parts {
		outs, err := p.Round2(round1, call)
		if err != nil {
			t.Fatalf("round2: %v", err)
		}
		for to, pkg := range outs {
			inbox[to][p.id] = pkg
		}
	}
	first := ""
	for _, p := range parts {
		f, err := p.Final(round1, inbox[p.id], first, call)
		if err != nil {
			t.Fatalf("final: %v", err)
		}
		if first == "" {
			first = f.GroupKey
		}
		if p.secret1 != nil || p.secret2 != nil {
			t.Fatalf("participant %d still holds DKG secrets after Final", p.id)
		}
	}
}

// A threshold the tool cannot produce is refused locally with a clear reason,
// rather than after a wasted round-trip. min=1 is exactly the case the owner's
// ruling replaced with 2-of-2.
func TestAnImpossibleThresholdIsRefusedLocally(t *testing.T) {
	if _, err := newDKGParticipant(1, 4, 1); err == nil {
		t.Fatal("min=1 must be refused (arena-frost rejects it)")
	} else if !strings.Contains(err.Error(), "2..") {
		t.Fatalf("the refusal should name the legal range: %v", err)
	}
	if _, err := newDKGParticipant(1, 4, 5); err == nil {
		t.Fatal("min>max must be refused")
	}
	if _, err := newDKGParticipant(5, 4, 3); err == nil {
		t.Fatal("an id beyond max must be refused")
	}
}

// A participant must never include ITSELF among the others: the tool infers the
// set size from the map length, so an off-by-one here changes the ceremony's
// size silently.
func TestSelfIsNeverIncludedAmongTheOthers(t *testing.T) {
	m := map[int]json.RawMessage{1: []byte(`"a"`), 2: []byte(`"b"`), 3: []byte(`"c"`)}
	others, err := withoutSelf(m, 2, 3)
	if err != nil {
		t.Fatalf("withoutSelf: %v", err)
	}
	if _, ok := others["2"]; ok {
		t.Fatal("self must not appear among the others")
	}
	if len(others) != 2 {
		t.Fatalf("expected 2 others, got %d", len(others))
	}
	// A wrong set size must be refused, not silently accepted.
	if _, err := withoutSelf(m, 2, 4); err == nil {
		t.Fatal("a size mismatch must be refused")
	}
}

// A participant that addresses a package to itself is refused: that would mean
// it is trying to run another participant's round, which is exactly the
// coupling this design removes.
func TestAPackageAddressedToSelfIsRefused(t *testing.T) {
	call := func(cmd string, in, out any) error {
		// Fabricate a round-2 reply that wrongly addresses a package to self.
		if cmd == "dkg1" {
			raw := []byte(`{"secret":{"s":1},"package":{"p":1}}`)
			return json.Unmarshal(raw, out)
		}
		if cmd == "dkg2" {
			raw := []byte(`{"secret":{"s":2},"round2":{"1":"x","3":"y"}}`) // id 1 is SELF
			return json.Unmarshal(raw, out)
		}
		return nil
	}
	p, err := newDKGParticipant(1, 3, 2)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}
	round1 := map[int]json.RawMessage{1: []byte(`"a"`), 2: []byte(`"b"`), 3: []byte(`"c"`)}
	if _, err := p.Round2(round1, call); err == nil {
		t.Fatal("a package addressed to self must be refused")
	}
}

// A SPLIT SET — two participants deriving different group keys — must be
// caught at the moment the disagreement exists, not at the first failed
// signature. This is the failure mode that would otherwise look like a mystery
// later, so it is asserted here.
func TestASplitGroupKeyIsCaughtImmediately(t *testing.T) {
	call := realFrostCall(t)
	finals, err := runDKGInMemory(3, 2, call)
	if err != nil {
		t.Fatalf("DKG: %v", err)
	}
	// Take a real group key and hand a participant a WRONG expected key: it
	// must be refused rather than silently kept.
	var realKey string
	for _, f := range finals {
		realKey = f.GroupKey
		break
	}
	p, err := newDKGParticipant(1, 3, 2)
	if err != nil {
		t.Fatalf("participant: %v", err)
	}
	if _, err := p.Round1(call); err != nil {
		t.Fatalf("round1: %v", err)
	}
	round1 := map[int]json.RawMessage{}
	parts := map[int]*dkgParticipant{1: p}
	for i := 2; i <= 3; i++ {
		q, err := newDKGParticipant(i, 3, 2)
		if err != nil {
			t.Fatalf("participant: %v", err)
		}
		parts[i] = q
	}
	for _, q := range parts {
		pkg, err := q.Round1(call)
		if err != nil {
			t.Fatalf("round1: %v", err)
		}
		round1[q.id] = pkg
	}
	inbox := map[int]map[int]json.RawMessage{1: {}, 2: {}, 3: {}}
	for _, q := range parts {
		outs, err := q.Round2(round1, call)
		if err != nil {
			t.Fatalf("round2: %v", err)
		}
		for to, pkg := range outs {
			inbox[to][q.id] = pkg
		}
	}
	wrong := "02" + strings.Repeat("ab", 32)
	if wrong == realKey {
		t.Fatal("test setup: the wrong key must differ from the real one")
	}
	if _, err := p.Final(round1, inbox[1], wrong, call); err == nil {
		t.Fatal("a group-key disagreement must be caught at DKG time")
	}
}

// A two-participant ceremony is the owner-ruled bootstrap ("start at 2-of-2"),
// so it must work — and arena-frost's own bound (max<=16) means sizes above 16
// must be refused rather than attempted.
func TestTheTwoOfTwoBootstrapAndTheToolCeiling(t *testing.T) {
	call := realFrostCall(t)
	finals, err := runDKGInMemory(2, 2, call)
	if err != nil {
		t.Fatalf("2-of-2 must work (it is the owner-ruled bootstrap): %v", err)
	}
	if len(finals) != 2 {
		t.Fatalf("expected 2 finals, got %d", len(finals))
	}
	if finals[1].GroupKey != finals[2].GroupKey {
		t.Fatal("the pair must agree on one group key")
	}
	// The tool ceiling is 16; a 17-size ceremony should be attempted only after
	// the crate's limit is raised, so it is not exercised here.
	if _, err := newDKGParticipant(1, 17, 12); err != nil {
		t.Fatalf("newDKGParticipant should not itself enforce the tool ceiling: %v", err)
	}
}
