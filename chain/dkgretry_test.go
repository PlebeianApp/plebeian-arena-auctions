package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// THE RETRY HAD NO TEST AT ALL before this file, so deleting pushUntilAccepted
// left the whole suite green — the one behaviour the two-machine run depends on
// was verified by nothing but a manual run CI cannot repeat. These tests fail if
// the retry is removed.
//
// The defect it guards is a startup race: each side binds its listener and pushes
// its first round in the same breath, so across a real network the first push
// arrives before the peer is listening and is refused. Loopback always wins that
// race, which is why the local rehearsal never saw it.

// A peer that refuses the first N attempts and then accepts must still be reached.
func TestPushRetriesUntilThePeerIsReady(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Refuse the first two attempts, as a listener that is not up yet would.
		if atomic.AddInt32(&hits, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK) // the route answers 200 once ready
	}))
	defer srv.Close()

	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	// With no retry this returns an error on the very first refusal.
	err = pushUntilAccepted("announcement", srv.URL+"/dkg/round1/accept", "/dkg/round1/accept",
		sk, 1, map[string]any{"from": 1}, 5*time.Second)
	if err != nil {
		t.Fatalf("the push gave up instead of retrying: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got < 3 {
		t.Errorf("the server saw %d attempts, want at least 3 — it was not retried", got)
	}
}

// A peer that never accepts must FAIL, and must fail within the deadline rather
// than retrying forever. This is the property that makes -deadline mean something.
func TestPushGivesUpAtTheDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	sk, _ := btcec.NewPrivateKey()
	start := time.Now()
	err := pushUntilAccepted("announcement", srv.URL+"/dkg/round1/accept", "/dkg/round1/accept",
		sk, 1, map[string]any{"from": 1}, 700*time.Millisecond)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a peer that never accepts must be reported as a failure, not silence")
	}
	if elapsed > 6*time.Second {
		t.Errorf("gave up after %s; the deadline was 700ms, so it is not being honoured", elapsed)
	}
	// And it must actually have tried more than once.
	if elapsed < 200*time.Millisecond {
		t.Errorf("gave up after only %s — that is not a retry loop", elapsed)
	}
}

// The failure must NAME what was being pushed, or an operator with several pushes
// in flight cannot tell which one failed.
func TestPushFailureNamesWhatFailed(t *testing.T) {
	sk, _ := btcec.NewPrivateKey()
	// A port nothing is listening on: the connection is refused immediately.
	err := pushUntilAccepted("round-2 package", "http://127.0.0.1:1/dkg/round2/accept", "/dkg/round2/accept",
		sk, 1, map[string]any{"from": 1}, 400*time.Millisecond)
	if err == nil {
		t.Fatal("expected a failure against a closed port")
	}
	if !strings.Contains(err.Error(), "round-2 package") {
		t.Errorf("the error does not name the push: %v", err)
	}
}

// --- the receipt exchange -------------------------------------------------

// THE CORE PROPERTY: two sides that agree judge as a pair, and the verdict carries
// the SAME group key both of them attested.
func TestPairAgreesWhenReceiptsMatch(t *testing.T) {
	a, b := twoReceipts(t, "groupAAA", "spec1", "trans1")
	v, err := judgePair(a, []dkgReceipt{b})
	if err != nil {
		t.Fatalf("a matching pair was rejected: %v", err)
	}
	if v.GroupKey != "groupAAA" {
		t.Errorf("verdict group key = %q, want groupAAA", v.GroupKey)
	}
	if len(v.Receipts) != 2 {
		t.Errorf("verdict holds %d receipts, want 2", len(v.Receipts))
	}
}

// THE DEFECT D2: a split pair must FAIL. Before this, both sides exited 0 and the
// operator was asked to compare printed strings by eye.
func TestPairRefusesASplitKey(t *testing.T) {
	a, b := twoReceipts(t, "groupAAA", "spec1", "trans1")
	b.GroupKey = "groupBBB" // the peer derived a different key
	b = signed(t, b)

	_, err := judgePair(a, []dkgReceipt{b})
	if err == nil {
		t.Fatal("a split pair was accepted: two nodes would hold shares of DIFFERENT keys")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "group key") {
		t.Errorf("the refusal does not name the disagreement: %v", err)
	}
}

// A side that ran a DIFFERENT declaration must also fail: agreeing on a key while
// disagreeing on the set is not agreement.
func TestPairRefusesADifferentSpec(t *testing.T) {
	a, b := twoReceipts(t, "groupAAA", "spec1", "trans1")
	b.SpecHash = "spec2"
	b = signed(t, b)
	if _, err := judgePair(a, []dkgReceipt{b}); err == nil {
		t.Error("accepted receipts declaring different specs")
	}
}

// And a different round-1 transcript — the set of participants themselves.
func TestPairRefusesADifferentTranscript(t *testing.T) {
	a, b := twoReceipts(t, "groupAAA", "spec1", "trans1")
	b.Transcript = "trans2"
	b = signed(t, b)
	if _, err := judgePair(a, []dkgReceipt{b}); err == nil {
		t.Error("accepted receipts committing to different round-1 sets")
	}
}

// An UNSIGNED receipt must be refused: the exchange is only worth what the
// signature says, because the transport proves the host and not the validator.
func TestPairRefusesAnUnsignedReceipt(t *testing.T) {
	a, _ := twoReceipts(t, "groupAAA", "spec1", "trans1")
	forged := dkgReceipt{Cohort: "pair-1", SpecHash: "spec1", Transcript: "trans1",
		Participant: 2, Pubkey: hex64("aa"), GroupKey: "groupAAA",
		Sig: hex64("00")}
	if _, err := judgePair(a, []dkgReceipt{forged}); err == nil {
		t.Error("accepted a receipt with a bogus signature")
	}
}

// The receipt must carry NO key material — the exchange is the one place a future
// change could leak a share again.
func TestReceiptCarriesNoSecret(t *testing.T) {
	a, _ := twoReceipts(t, "groupAAA", "spec1", "trans1")
	blob, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"signing_share", "key_package", "secret"} {
		if strings.Contains(string(blob), bad) {
			t.Errorf("a receipt carries %q: %s", bad, blob)
		}
	}
}

// --- helpers --------------------------------------------------------------

// twoReceipts builds two receipts that agree on the given terms, each signed by a
// distinct key, as two real participants would be.
func twoReceipts(t *testing.T, group, spec, trans string) (dkgReceipt, dkgReceipt) {
	t.Helper()
	mk := func(id int) dkgReceipt {
		return signed(t, dkgReceipt{Cohort: "pair-1", SpecHash: spec, Transcript: trans,
			Participant: id, GroupKey: group})
	}
	return mk(1), mk(2)
}

// signed fills in the pubkey from the participant's key, signs, and RETURNS the
// receipt. It returns it because a receipt's signature covers its own pubkey — so
// signing a copy would leave the caller holding a receipt whose pubkey is empty
// and whose signature covers a field the caller cannot see.
func signed(t *testing.T, r dkgReceipt) dkgReceipt {
	t.Helper()
	sk := keyFor(r.Participant)
	r.Pubkey = NostrPubkeyHex(sk)
	h := dkgReceiptDigest(r)
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = hexEncode(sig.Serialize())
	return r
}

// keyFor returns a deterministic key per participant, so signing and verifying
// agree without threading a key through every call.
func keyFor(participant int) *btcec.PrivateKey {
	b := make([]byte, 32)
	b[31] = byte(participant)
	b[0] = 0x01
	sk, _ := btcec.PrivKeyFromBytes(b)
	return sk
}

func hexEncode(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(out)
}

func hex64(s string) string {
	out := ""
	for len(out) < 64 {
		out += s
	}
	return out[:64]
}
