package main

// A8 — "the free lot": a validator must not be able to bid on a lot it signs
// for.
//
// THE ATTACK.  A bidder wins a lot, the seller never ships, and the refund path
// releases the escrow back to the bidder.  A validator is one of the parties
// that must co-operate on that release, so a validator that bids, wins and then
// refunds itself pays nothing for the lot: it both takes delivery and returns
// its own money.  Before the fix, admission refused the SELLER's own bid
// (app.go, "seller cannot bid on own lot") but never looked at the bidder's
// identity, so a roster key could bid freely.
//
// WHAT THE FIX DOES NOT DO, and the tests below state it rather than imply it:
// it refuses a bid whose bidder key is in Params.Validators.  It does NOT try to
// detect a validator bidding under an unrelated key, because the chain cannot
// connect a key to a person and a rule that pretended to would be unenforceable.
// It also does NOT refuse a validator's payment PROOFS, which carry no spending
// destination and are indistinguishable from anyone else's.
//
// These tests drive the real admission path (CheckTx), like the seller-refusal
// test next door, so they prove the refusal happens where a bid is actually
// admitted and not merely in a helper.

import (
	"context"
	"strings"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
)

// TestAValidatorCannotBidOnALotItSignsFor is the core A8 case: a bid keyed to a
// committed validator identity is refused at admission, by name.
func TestAValidatorCannotBidOnALotItSignsFor(t *testing.T) {
	a, m, id := liveApp(t)

	// A bidder whose KEY IS a committed validator identity.  We hold its secret
	// here because the point is the identity the chain sees, not how it was
	// obtained: on a real chain the operator owns that key.
	v := newBidder(t)
	a.st.Params.Validators = append(a.st.Params.Validators,
		ValidatorKey{Pubkey: v.pub, Name: "Validator 1", Index: 1})

	_, tx := m.bidTx(t, a, v, id, 200, "aa")
	ck, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatalf("CheckTx: %v", err)
	}
	if ck.Code != 2 {
		t.Fatalf("a validator's bid must be REFUSED at admission, got code %d %q", ck.Code, ck.Log)
	}
	if ck.Log == "" {
		t.Fatal("the refusal must carry a reason, not a bare code")
	}
	// The refusal must NAME the rule, so an operator can tell it from the floor.
	if ck.Log != "a validator cannot bid on a lot it signs for" {
		t.Fatalf("the refusal must name the validator rule: %q", ck.Log)
	}
}

// THE REGRESSION THIS TEST EXISTS FOR. A8 originally set `late` and so rode the
// late-bid path. Once a late bid stopped being a mempool refusal and became an
// ADMITTED-then-VOIDED leg, that would have made a validator's bid COMMIT as a
// refundable void: Code 0, its proofs burned into UsedY, a kind-1450 reason
// published, and the validator's escrow refunded at once. A refusal and a void
// are opposite outcomes, and both are "the bid did not win", so only an explicit
// assertion on the committed state separates them.
func TestAValidatorBidIsRefusedAndNotCommittedAsAVoid(t *testing.T) {
	a, m, id := liveApp(t)
	v := newBidder(t)
	a.st.Params.Validators = append(a.st.Params.Validators,
		ValidatorKey{Pubkey: v.pub, Name: "Validator 1", Index: 1})

	ev, tx := m.bidTx(t, a, v, id, 200, "aa")
	ck, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatalf("CheckTx: %v", err)
	}
	// The verdict: a REFUSAL, not a void.
	if ck.Code != 2 {
		t.Fatalf("must refuse with code 2, not %d (a void would be code 0): %q", ck.Code, ck.Log)
	}
	if strings.HasPrefix(ck.Log, "void:") {
		t.Fatalf("a validator bid must NOT be voided-and-refunded: %q", ck.Log)
	}
	// And nothing was committed: no bid entry, no void entry, no used proof.
	if _, ok := a.st.Bids[ev.ID]; ok {
		t.Fatal("nothing may be committed for a refused validator bid, but a Bid exists")
	}
	au := a.st.Auctions[id]
	if au == nil {
		t.Fatal("test setup: the lot should exist")
	}
	for _, voidID := range au.Voids {
		if voidID == ev.ID {
			t.Fatal("the bid must not be recorded as a void")
		}
	}
	for y, owner := range a.st.UsedY {
		if owner == ev.ID {
			t.Fatalf("no proof may be burned for a refused bid, but UsedY[%s] names it", y)
		}
	}
}

// The control: an ordinary bidder still bids normally on the same live chain.
// Without this, the test above could pass because bids are broken generally.
func TestAnOrdinaryBidderIsUnaffectedByTheRosterRule(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)

	_, tx := m.bidTx(t, a, alice, id, 200, "aa")
	ck, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatalf("CheckTx: %v", err)
	}
	if ck.Code != 0 {
		t.Fatalf("an ordinary bidder must still be admitted: %d %q", ck.Code, ck.Log)
	}
}

// The predicate itself: it must be case-insensitive (a pubkey may be rendered
// either case on the wire) and must refuse to fire on an empty roster, so a
// chain without committed validators keeps working.
func TestValidatorIdentityPredicate(t *testing.T) {
	k := newBidder(t)
	stranger := newBidder(t)
	roster := Params{Validators: []ValidatorKey{{Pubkey: k.pub, Name: "v1", Index: 1}}}

	if !isValidatorIdentity(roster, k.pub) {
		t.Fatal("a roster member must be recognised")
	}
	// Uppercase is still the same key.
	if !isValidatorIdentity(roster, upperHex(k.pub)) {
		t.Fatal("the roster check must be case-insensitive")
	}
	// A stranger is not a roster member.
	if isValidatorIdentity(roster, stranger.pub) {
		t.Fatal("a key off the roster must not be recognised")
	}
	// An empty roster refuses nothing, so a solo/dev chain is not broken.
	if isValidatorIdentity(Params{}, k.pub) {
		t.Fatal("an empty roster must not classify anyone as a validator")
	}
	if isValidatorIdentity(roster, "") {
		t.Fatal("an empty pubkey must not match a roster entry")
	}
}

// The seller rule keeps its own name and its own PRECEDENCE over A8.
//
// This test was written against the pre-reconciliation behaviour, where the
// seller rule refused at CheckTx. It no longer does: a bid that loses on the
// ECONOMY is now ADMITTED at CheckTx and recorded as a refundable void at
// delivery, so the seller's own bid is `void: seller cannot bid on own lot`
// rather than a Code-2 refusal. That is a deliberate change on main, and this
// test now asserts the current contract rather than the old one.
//
// What must NOT change is the ORDER: the seller case is evaluated before the
// validator case, so a seller who is ALSO a validator is reported as the seller.
// Precedence is asserted through delivery, where the reason is now stated.
func TestTheSellerRuleStillTakesPrecedence(t *testing.T) {
	c, m, id, seller := liveAppSeller(t)
	// Make the seller ALSO a roster identity, so both cases match. The seller
	// case must win.
	c.st.Params.Validators = append(c.st.Params.Validators,
		ValidatorKey{Pubkey: seller.pub, Name: "Validator 1", Index: 1})

	ev, tx := m.bidTx(t, c, seller, id, 200, "cc")
	ck, err := c.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatalf("CheckTx: %v", err)
	}
	// The seller rule is now a delivery-time void, so admission is Code 0.
	if ck.Code != 0 {
		t.Fatalf("the seller rule is decided at delivery now, expected Code 0 got %d %q", ck.Code, ck.Log)
	}
	// Deliver it and read the reason: it must name the SELLER, not the validator.
	res := finalize(t, c, c.st.Height+1, tNow+1, tx)
	if len(res.TxResults) == 0 {
		t.Fatal("expected a tx result at delivery")
	}
	got := res.TxResults[0]
	if got.Log != "void: seller cannot bid on own lot" {
		t.Fatalf("the seller rule must win over the validator rule: %q", got.Log)
	}
	if strings.Contains(got.Log, "validator cannot bid") {
		t.Fatal("the validator rule overrode the seller rule: precedence is wrong")
	}
	// And nothing about the seller's bid became a live leg.
	if b, ok := c.st.Bids[ev.ID]; ok && b.Status == "leading" {
		t.Fatal("the seller's own bid must never become the leading leg")
	}
}

// upperHex renders a hex string in uppercase without changing its meaning.
func upperHex(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'f' {
			b[i] -= 32
		}
	}
	return string(b)
}
