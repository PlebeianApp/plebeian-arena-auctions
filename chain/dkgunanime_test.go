package main

// Tests for DKG UNANIMITY (dkgunanime.go).
//
// The property: a distributed ceremony completes only when every participant
// INDEPENDENTLY derived the same group key and signed that claim itself. No
// leader, no trusted coordinator, and no single participant's word taken on
// faith.
//
// These tests use real signatures and a real ceremony, because the question is
// whether two machines that never shared a process end up provably agreeing —
// a fake receipt would prove only that the JSON parses.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func dkgTestKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return k
}

// Real ceremony, real receipts: all members agree, the tally succeeds, and the
// outcome names the key every participant independently derived.
func TestUnanimousReceiptsCompleteTheCeremony(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}

	// Run ONE ceremony across the declared members, keeping each participant's
	// own state, so every receipt attests the SAME real ceremony. (An earlier
	// draft built FRESH participants per member, which produced three different
	// keys — a genuine split, and the tally caught it. That is exactly why this
	// test now drives one shared ceremony, and it is a good sign the check bites.)
	parts := make([]*dkgParticipant, 0, spec.Max)
	for _, id := range spec.Members {
		p, err := newDKGParticipant(spec, id)
		if err != nil {
			t.Fatalf("participant %d: %v", id, err)
		}
		parts = append(parts, p)
	}
	round1, inbox := runFirstTwoRounds(t, parts, spec, call)

	var receipts []dkgReceipt
	transcript := dkgTranscript(round1)
	groupKeys := map[string]bool{}
	for _, p := range parts {
		f, err := p.Final(round1, inbox[p.id], "", call)
		if err != nil {
			t.Fatalf("final %d: %v", p.id, err)
		}
		groupKeys[f.GroupKey] = true
		r, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, round1, p.id, f.GroupKey)
		if err != nil {
			t.Fatalf("receipt %d: %v", p.id, err)
		}
		if r.Transcript != transcript {
			t.Fatalf("participant %d committed to a different transcript", p.id)
		}
		receipts = append(receipts, r)
	}
	if len(groupKeys) != 1 {
		t.Fatalf("test setup: one ceremony should agree on one key: %v", groupKeys)
	}

	out, err := tallyDKGReceipts(receipts, dkgTally{RequireAll: true})
	if err != nil {
		t.Fatalf("unanimous receipts must complete: %v", err)
	}
	if out.GroupKey == "" || out.Transcript != transcript || out.Cohort != "cohort-1" {
		t.Fatalf("outcome is incomplete: %+v", out)
	}
	if len(out.Signers) != 3 {
		t.Fatalf("expected 3 signers, got %v", out.Signers)
	}
}

// ⚠️ THE SPLIT — the reason this file exists. Two participants sign DIFFERENT
// group keys. The tally must refuse, and it must name the disagreement rather
// than silently picking one.
func TestASplitIsRefusedByTheTally(t *testing.T) {
	call := realFrostCall(t)
	specA := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	specB := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}

	// Two REAL ceremonies, so the keys genuinely differ.
	finalsA, err := runDKGInMemory(specA, call)
	if err != nil {
		t.Fatalf("ceremony A: %v", err)
	}
	finalsB, err := runDKGInMemory(specB, call)
	if err != nil {
		t.Fatalf("ceremony B: %v", err)
	}
	if finalsA[1].GroupKey == finalsB[1].GroupKey {
		t.Fatal("test setup: the two ceremonies must yield different keys")
	}

	// Both receipts claim the SAME ceremony (same cohort, same spec, same
	// transcript) but attest DIFFERENT keys — exactly what a split looks like.
	shared := map[int]dkgAnnounce{
		1: {SpecHash: specA.Hash(), Package: json.RawMessage(`"p1"`)},
		2: {SpecHash: specA.Hash(), Package: json.RawMessage(`"p2"`)},
	}
	r1, err := signDKGReceipt(dkgTestKey(t), "cohort-1", specA, shared, 1, finalsA[1].GroupKey)
	if err != nil {
		t.Fatalf("receipt 1: %v", err)
	}
	r2, err := signDKGReceipt(dkgTestKey(t), "cohort-1", specA, shared, 2, finalsB[1].GroupKey)
	if err != nil {
		t.Fatalf("receipt 2: %v", err)
	}
	_, err = tallyDKGReceipts([]dkgReceipt{r1, r2}, dkgTally{RequireAll: true})
	if err == nil {
		t.Fatal("two participants reporting DIFFERENT group keys must be refused")
	}
	if !strings.Contains(err.Error(), "DIFFERENT group keys") {
		t.Fatalf("the refusal must name the split: %v", err)
	}
}

// Receipts that describe DIFFERENT ceremonies are refused — a coordinator cannot
// staple together halves of two different runs.
func TestMixedCeremonyReceiptsAreRefused(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	tA := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"a1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"a2"`)}}
	tB := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"b1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"b2"`)}}

	r1, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, tA, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt 1: %v", err)
	}
	r2, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, tB, 2, "02aa")
	if err != nil {
		t.Fatalf("receipt 2: %v", err)
	}
	if _, err := tallyDKGReceipts([]dkgReceipt{r1, r2}, dkgTally{RequireAll: true}); err == nil {
		t.Fatal("receipts committing to different round-1 sets must be refused")
	} else if !strings.Contains(err.Error(), "different round-1 sets") {
		t.Fatalf("the refusal must name the transcript mismatch: %v", err)
	}

	// And a cohort mismatch is refused too.
	r3, err := signDKGReceipt(dkgTestKey(t), "cohort-2", spec, tA, 2, "02aa")
	if err != nil {
		t.Fatalf("receipt 3: %v", err)
	}
	if _, err := tallyDKGReceipts([]dkgReceipt{r1, r3}, dkgTally{RequireAll: true}); err == nil {
		t.Fatal("receipts naming different cohorts must be refused")
	}
}

// A forged or tampered receipt is refused: the attestation is signed, so a
// claim about a key that was never derived cannot be invented.
func TestATamperedReceiptIsRefused(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	round1 := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}}
	r, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, round1, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	// Swap the attested key while keeping the signature.
	forged := r
	forged.GroupKey = "02bb"
	if _, err := tallyDKGReceipts([]dkgReceipt{forged}, dkgTally{Min: 1}); err == nil {
		t.Fatal("a receipt whose group key was changed after signing must be refused")
	}
	// And an honest one still verifies on its own.
	if err := verifyDKGReceipt(r); err != nil {
		t.Fatalf("an untampered receipt must verify: %v", err)
	}
}

// The count rule is explicit: a pair in which only ONE member attested is not a
// 2-of-2, and must be refused under RequireAll.
func TestAPairNeedsBothReceipts(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	round1 := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}}
	r, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, round1, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	if _, err := tallyDKGReceipts([]dkgReceipt{r}, dkgTally{RequireAll: true}); err == nil {
		t.Fatal("RequireAll must refuse a single receipt for a two-member set")
	}
	// And with an explicit minimum it is allowed — a named decision, not an accident.
	if _, err := tallyDKGReceipts([]dkgReceipt{r}, dkgTally{Min: 1}); err != nil {
		t.Fatalf("an explicit Min=1 should be honoured: %v", err)
	}
}

// A participant signing twice is refused: a duplicate could otherwise pad a
// count toward a quorum that does not exist.
func TestDuplicateSignersAreRefused(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	round1 := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}}
	sk := dkgTestKey(t)
	r, err := signDKGReceipt(sk, "cohort-1", spec, round1, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	again, err := signDKGReceipt(sk, "cohort-1", spec, round1, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt again: %v", err)
	}
	if _, err := tallyDKGReceipts([]dkgReceipt{r, again}, dkgTally{Min: 2}); err == nil {
		t.Fatal("the same participant signing twice must be refused")
	}
}

// The transcript commitment is order-independent and changes when any package
// changes — otherwise a swapped package could hide behind map iteration order.
func TestTheTranscriptIsOrderIndependentAndSensitive(t *testing.T) {
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	a := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}, 3: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p3"`)}}
	b := map[int]dkgAnnounce{3: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p3"`)}, 1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}}
	if dkgTranscript(a) != dkgTranscript(b) {
		t.Fatal("the transcript must not depend on map iteration order")
	}
	c := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"SWAPPED"`)}, 3: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p3"`)}}
	if dkgTranscript(a) == dkgTranscript(c) {
		t.Fatal("a changed package must change the transcript")
	}
	// And a different declaration changes it too.
	spec2 := dkgSpec{Max: 3, Min: 3, Members: []int{1, 2, 3}}
	d := map[int]dkgAnnounce{1: {SpecHash: spec2.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec2.Hash(), Package: json.RawMessage(`"p2"`)}, 3: {SpecHash: spec2.Hash(), Package: json.RawMessage(`"p3"`)}}
	if dkgTranscript(a) == dkgTranscript(d) {
		t.Fatal("a different declaration must change the transcript")
	}
}

// Receipts survive the wire: what one machine prints is what the other verifies.
func TestAReceiptSurvivesTheWire(t *testing.T) {
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	round1 := map[int]dkgAnnounce{1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)}, 2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)}}
	r, err := signDKGReceipt(dkgTestKey(t), "cohort-1", spec, round1, 1, "02aa")
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	raw, err := encodeReceipt(r)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	back, err := decodeReceipt(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if back != r {
		t.Fatal("a receipt must round-trip unchanged")
	}
	if err := verifyDKGReceipt(back); err != nil {
		t.Fatalf("a round-tripped receipt must verify: %v", err)
	}
}
