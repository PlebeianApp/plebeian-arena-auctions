package main

// FIX 2 — the receipt-exchaNge rendezvous, at THREE participants.
//
// `ReceiptServed` was "ANY peer fetched our receipt", but `arena dkg` reads it
// as "the peer fetched ours". With two participants those are the same fact;
// with three they are not, and the first participant to finish waited the full
// deadline and exited non-zero DESPITE having a correct, unanimous share.
//
// The predicate must cover EVERY declared peer id: all of them have fetched is
// the only state in which it is safe to close the listener. A peer that never
// fetches must still fail the ceremony — that is not weakened, it is what the
// second half of each test asserts.

import (
	"encoding/json"
	"strings"
	"testing"
)

// dkgServedFixture stands up a three-participant service set, gives participant
// 1 a signed receipt to serve, and returns the set.
func dkgServedFixture(t *testing.T) ([]*dkgTestPeer, dkgSpec) {
	t.Helper()
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	peers, _ := newTestPeers(t, spec, realFrostCall(t))
	round1 := map[int]dkgAnnounce{
		1: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p1"`)},
		2: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p2"`)},
		3: {SpecHash: spec.Hash(), Package: json.RawMessage(`"p3"`)},
	}
	// A 32-byte hex group key; the handler serves the receipt, it does not
	// verify it, so this only needs the shape signDKGReceipt requires.
	groupKey := strings.Repeat("ab", 32)
	r, err := signDKGReceipt(peers[0].sk, "cohort-3", spec, round1, 1, groupKey)
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	peers[0].svc.receipt = &r
	return peers, spec
}

// One peer fetched and one has not: the ceremony must NOT be reported served.
// This is the false failure the three-participant run produced.
func TestReceiptServedRequiresEveryDeclaredPeerAtThreeParticipants(t *testing.T) {
	peers, _ := dkgServedFixture(t)
	declared := []int{2, 3}

	code, out := callPeer(t, peers[0], "/dkg/receipt", 2, peers[1].sk,
		map[string]any{"from": 2, "cohort": "cohort-3"})
	if code != 200 {
		t.Fatalf("peer 2 fetched participant 1's receipt: %d %v", code, out)
	}
	if peers[0].svc.ReceiptServedBy(declared) {
		t.Fatal("the exchange believes EVERY declared peer fetched after only peer 2 did — " +
			"a finisher will close its listener while peer 3 is still trying to fetch, and a correct unanimous share is reported as a failure")
	}
	if got := peers[0].svc.ReceiptUnserved(declared); len(got) != 1 || got[0] != 3 {
		t.Fatalf("unserved peers = %v, want [3] — the operator must be told WHICH peer is missing", got)
	}
}

// Every declared peer fetched: now, and only now, the predicate is true.
func TestReceiptServedCompletesWhenEveryDeclaredPeerFetched(t *testing.T) {
	peers, _ := dkgServedFixture(t)
	declared := []int{2, 3}

	for _, id := range declared {
		code, out := callPeer(t, peers[0], "/dkg/receipt", id, peers[id-1].sk,
			map[string]any{"from": id, "cohort": "cohort-3"})
		if code != 200 {
			t.Fatalf("peer %d fetched participant 1's receipt: %d %v", id, code, out)
		}
	}
	if !peers[0].svc.ReceiptServedBy(declared) {
		t.Fatal("every declared peer fetched, but the exchange does not report complete")
	}
	if got := peers[0].svc.ReceiptUnserved(declared); len(got) != 0 {
		t.Fatalf("unserved peers = %v, want none", got)
	}
}

// Duplicate fetches by one peer do not stand in for another: the old counter
// went true on the second fetch from the same participant, which is exactly the
// false success a numeric rendezvous cannot tell from a real one.
func TestReceiptServedCountsPeersNotFetches(t *testing.T) {
	peers, _ := dkgServedFixture(t)
	declared := []int{2, 3}

	for i := 0; i < 3; i++ {
		code, out := callPeer(t, peers[0], "/dkg/receipt", 2, peers[1].sk,
			map[string]any{"from": 2, "cohort": "cohort-3"})
		if code != 200 {
			t.Fatalf("peer 2 fetch %d: %d %v", i, code, out)
		}
	}
	if peers[0].svc.ReceiptServedBy(declared) {
		t.Fatal("three fetches from peer 2 were counted as peer 3 fetching; a peer that never fetched must still fail")
	}
}
