package main

// Tests for the settlement-facilitator increment (contract §2, §3, §6).
//
// The chain no longer touches the mint.  These tests pin the replacement:
//   - a due outcome is signed with zero HTTP to /api/settle;
//   - a restart mid-round does not publish a duplicate aggregate;
//   - the published kind-1451 verifies against the committed digest and
//     destinations.

import (
	"context"
	"strings"
	"testing"
)

type fakeCommitteeSigner struct {
	code  int
	res   releaseResult
	err   error
	calls int
}

func (f *fakeCommitteeSigner) Release(req SignReq) (int, releaseResult) {
	f.calls++
	return f.code, f.res
}

// dueRefundApp sets up liveApp plus an outbid bid whose refund is due now.
func dueRefundApp(t *testing.T) (*App, *testMint, string, *Event) {
	t.Helper()
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 150, "aa")
	_, tx2 := m.bidTx(t, a, bob, id, 200, "bb")
	finalize(t, a, 11, tNow+1, tx1, tx2)
	if a.st.Bids[ev1.ID].Status != "outbid" {
		t.Fatalf("setup: bid status = %q, want outbid", a.st.Bids[ev1.ID].Status)
	}
	return a, m, id, ev1
}

// TestDueOutcomeSignsWithZeroHTTPToApiSettle: the signing pass lives in the
// node and makes no HTTP call to a settlement endpoint.  It reaches only the
// fake in-process signer; no listener is started and no /api/settle route
// exists anywhere in the deployed surface.
func TestDueOutcomeSignsWithZeroHTTPToApiSettle(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	myKey := newBidder(t).pub
	validators := []ValidatorKey{{Pubkey: myKey}}
	// The roster must be COMMITTED: the pass resolves the election from committed
	// state and a cohort with no member list is refused, not back-filled from a
	// startup-captured side channel (review FIX C).
	commitRoster(t, a, validators)
	// The pass refuses an aggregate that does not cover this node's committed
	// digest, so the fake signer returns a real group signature over it.
	bid := a.st.Bids[ev1.ID]
	_, outs, err := a.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: groupSign(t, sigAllMessage(bid.Proofs, outs))}}
	state := newSignerState()
	settlementTick(a, pub, signer, validators, myKey, state)

	if signer.calls != 1 {
		t.Fatalf("signer calls = %d, want 1", signer.calls)
	}
	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 1 {
		t.Fatalf("published committee-signature events = %d, want 1", got)
	}
	if !state.signed[ev1.ID+"|refund"] {
		t.Fatal("the (bid, outcome) must be recorded as signed")
	}
}

// TestCommitteeSignatureNormalisesTheStoreCase is the live-run regression: the CometBFT block
// store prints hex UPPER case and the FROST binary returns an upper-case aggregate, while the
// fact's own schema (and the app's parser) demand lower-case hex. Publishing must normalise
// rather than refuse — refusing is what left the deployed root with no kind-1451 at all.
func TestCommitteeSignatureNormalisesTheStoreCase(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	bid := a.st.Bids[ev1.ID]
	_, outs, err := a.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	inputs := make([]CommitteeSignatureInput, len(bid.Proofs))
	for i, p := range bid.Proofs {
		inputs[i] = CommitteeSignatureInput{Secret: p.Secret, C: p.C}
	}
	outputs := make([]CommitteeSignatureOutput, len(outs))
	for i, o := range outs {
		outputs[i] = CommitteeSignatureOutput{Amount: o.Amount, B: o.B}
	}
	rec := &recordingRelay{}
	pub, err := NewPublisher(PublisherConfig{
		Key: testVerifierKey(t), Relay: rec, App: a, Every: StateCommitEvery,
		// Exactly what the real BlockStore returns.
		BlockHash: func(height int64) (string, bool) { return strings.ToUpper(testBlockHash(height)), true },
		Now:       func() int64 { return tNow + 2 },
	})
	if err != nil {
		t.Fatal(err)
	}
	content := CommitteeSignatureContent{
		Schema: CommitteeSignatureSchema, Bid: bid.ID, Auction: bid.Auction, Outcome: "refund",
		Height: 11, AppHash: testBlockHash(99),
		Digest: committeeSignatureDigest(inputs, outputs), Signature: strings.ToUpper(groupSign(t, sigAllMessage(bid.Proofs, outs))),
		Inputs: inputs, Outputs: outputs,
	}
	if err := pub.PublishCommitteeSignature(context.Background(), content); err != nil {
		t.Fatalf("an upper-case store hash and aggregate must publish, not refuse: %v", err)
	}
	evs := eventsOfKind(rec, KindCommitteeSignature)
	if len(evs) != 1 {
		t.Fatalf("committee-signature events = %d, want 1", len(evs))
	}
	// The published fact is lower-case throughout, so the app's strict parser accepts it.
	ck, err := committeeGroupKeyFor(a.st, bid.ID)
	if err != nil {
		t.Fatalf("resolve the committee key: %v", err)
	}
	if _, err := ParseCommitteeSignature(evs[0], map[string]ValidatorKey{evs[0].Pubkey: {Pubkey: evs[0].Pubkey}}, ck); err != nil {
		t.Fatalf("the published fact must parse back: %v", err)
	}
}

// TestARefusedOutcomeIsBackedOff pins the retry shape: a move the round keeps refusing must
// NOT be retried on every tick, or a permanently unsettleable legacy escrow logs once a
// second for the life of the process.
func TestARefusedOutcomeIsBackedOff(t *testing.T) {
	a, _, _, _ := dueRefundApp(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	myKey := newBidder(t).pub
	validators := []ValidatorKey{{Pubkey: myKey}}
	// The roster must be COMMITTED: the pass resolves the election from committed
	// state and a cohort with no member list is refused, not back-filled from a
	// startup-captured side channel (review FIX C).
	commitRoster(t, a, validators)
	state := newSignerState()
	fail := &fakeCommitteeSigner{code: 409, res: releaseResult{Error: "refused"}}

	settlementTick(a, pub, fail, validators, myKey, state)
	if fail.calls != 1 {
		t.Fatalf("signer calls = %d, want 1", fail.calls)
	}
	// A second tick inside the backoff window must not reach the round again.
	settlementTick(a, pub, fail, validators, myKey, state)
	if fail.calls != 1 {
		t.Fatalf("a backed-off move was retried immediately: calls = %d", fail.calls)
	}
	if got := signerRetryInSec(1); got != 5 {
		t.Fatalf("first retry = %ds, want 5", got)
	}
	if got := signerRetryInSec(20); got != 300 {
		t.Fatalf("retry after many failures = %ds, want the 300s cap", got)
	}
}

// TestAggregateForAnotherDigestIsNotPublished: a round that aggregates a
// message other than this node's committed digest must not produce a 1451 —
// the fact would carry a digest its own signature does not cover.
func TestAggregateForAnotherDigestIsNotPublished(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	myKey := newBidder(t).pub
	validators := []ValidatorKey{{Pubkey: myKey}}
	// The roster must be COMMITTED: the pass resolves the election from committed
	// state and a cohort with no member list is refused, not back-filled from a
	// startup-captured side channel (review FIX C).
	commitRoster(t, a, validators)
	state := newSignerState()

	// A valid group signature, but over a different message.
	bad := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: groupSign(t, "another message entirely")}}
	settlementTick(a, pub, bad, validators, myKey, state)

	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 0 {
		t.Fatalf("an aggregate over another digest published %d events, want 0", got)
	}
	if state.signed[ev1.ID+"|refund"] {
		t.Fatal("an inconsistent aggregate must not mark the outcome signed")
	}
}

// TestRestartMidRoundDoesNotRepublishAggregate: the first round is interrupted
// before an aggregate is published (the signer refuses).  A restart runs the
// pass again and publishes exactly one aggregate; a further tick does not
// republish it for the same digest.
func TestRestartMidRoundDoesNotRepublishAggregate(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	myKey := newBidder(t).pub
	validators := []ValidatorKey{{Pubkey: myKey}}
	// The roster must be COMMITTED: the pass resolves the election from committed
	// state and a cohort with no member list is refused, not back-filled from a
	// startup-captured side channel (review FIX C).
	commitRoster(t, a, validators)
	state := newSignerState()
	bid := a.st.Bids[ev1.ID]
	_, outs, err := a.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}

	fail := &fakeCommitteeSigner{code: 500, res: releaseResult{Error: "mesh down"}}
	settlementTick(a, pub, fail, validators, myKey, state)
	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 0 {
		t.Fatalf("a failed round published %d events, want 0", got)
	}
	if state.signed[ev1.ID+"|refund"] {
		t.Fatal("a failed round must not mark the outcome signed")
	}

	ok := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: groupSign(t, sigAllMessage(bid.Proofs, outs))}}
	// A restart is a NEW process: the in-memory signed/backoff maps are gone, so the
	// pass runs the round again even though the previous one failed (and was backed off).
	restarted := newSignerState()
	settlementTick(a, pub, ok, validators, myKey, restarted)
	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 1 {
		t.Fatalf("after restart published %d events, want 1", got)
	}
	settlementTick(a, pub, ok, validators, myKey, restarted)
	if got := len(eventsOfKind(rec, KindCommitteeSignature)); got != 1 {
		t.Fatalf("a second tick republished: %d events, want 1", got)
	}
}

// TestPublished1451VerifiesAgainstCommittedDigestAndDestinations builds the
// 1451 from committed state, publishes it through the Publisher (so the anchor
// is the block store's hash), and parses it back: the digest must cover the
// committed escrow inputs and template outputs, and the outputs must name the
// committed destinations.
func TestPublished1451VerifiesAgainstCommittedDigestAndDestinations(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	bid := a.st.Bids[ev1.ID]
	template, outs, err := a.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	inputs := make([]CommitteeSignatureInput, len(bid.Proofs))
	for i, p := range bid.Proofs {
		inputs[i] = CommitteeSignatureInput{Secret: p.Secret, C: p.C}
	}
	outputs := make([]CommitteeSignatureOutput, len(outs))
	for i, o := range outs {
		outputs[i] = CommitteeSignatureOutput{Amount: o.Amount, B: o.B}
	}
	digest := committeeSignatureDigest(inputs, outputs)
	sig := groupSign(t, sigAllMessage(bid.Proofs, outs))
	myKey := newBidder(t)
	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	content := CommitteeSignatureContent{
		Schema: CommitteeSignatureSchema, Bid: bid.ID, Auction: bid.Auction, Outcome: "refund",
		Height: 11, BlockHash: testBlockHash(11), AppHash: testBlockHash(99),
		Digest: digest, Signature: sig, Inputs: inputs, Outputs: outputs,
	}
	if err := pub.PublishCommitteeSignature(context.Background(), content); err != nil {
		t.Fatal(err)
	}
	evs := eventsOfKind(rec, KindCommitteeSignature)
	if len(evs) != 1 {
		t.Fatalf("committee-signature events = %d, want 1", len(evs))
	}
	// The parser is handed the COHORT's key, resolved from the bid it names --
	// never the chain-level top-level key (which names the NEW cohort after a
	// repoint).
	ck, err := committeeGroupKeyFor(a.st, bid.ID)
	if err != nil {
		t.Fatalf("resolve the committee key: %v", err)
	}
	c, err := ParseCommitteeSignature(evs[0], map[string]ValidatorKey{evs[0].Pubkey: {Pubkey: evs[0].Pubkey}}, ck)
	if err != nil {
		t.Fatal(err)
	}
	if c.Digest != digest {
		t.Fatalf("digest = %s, want %s", c.Digest, digest)
	}
	if len(c.Outputs) != len(outs) {
		t.Fatalf("committee-signature outputs = %d, want %d", len(c.Outputs), len(outs))
	}
	for i := range outs {
		if c.Outputs[i].Amount != outs[i].Amount || c.Outputs[i].B != outs[i].B {
			t.Fatalf("output %d = %+v, want %+v", i, c.Outputs[i], outs[i])
		}
		if c.Outputs[i].B != outs[i].B {
			t.Fatalf("output %d B_ changed", i)
		}
	}
	// The outputs are the committed template's own, locked to the bidder's
	// wallet (the refund destination): prove the destination is recoverable.
	for i, dec := range template.Outputs {
		lock, err := parseP2PK(dec.Secret)
		if err != nil {
			t.Fatalf("output %d secret: %v", i, err)
		}
		if lock.Data != bid.Wallet {
			t.Fatalf("output %d destination = %q, want the committed wallet %q", i, lock.Data, bid.Wallet)
		}
	}
	_ = myKey
}
