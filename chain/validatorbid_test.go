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
		t.Fatalf("a validator's bid must be refused at admission, got code %d %q", ck.Code, ck.Log)
	}
	if ck.Log == "" {
		t.Fatal("the refusal must carry a reason, not a bare code")
	}
	// The refusal must NAME the rule, so an operator can tell it from the floor.
	if ck.Log != "a validator cannot bid on a lot it signs for" {
		t.Fatalf("the refusal must name the validator rule: %q", ck.Log)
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

// A seller who is ALSO a validator gets the seller rule, not the validator rule:
// the existing refusal must keep its name and its precedence, or an operator
// loses the distinction between the two.
func TestTheSellerRuleStillTakesPrecedence(t *testing.T) {
	c, m, id, seller := liveAppSeller(t)
	_, tx := m.bidTx(t, c, seller, id, 200, "cc")
	ck, err := c.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatalf("CheckTx: %v", err)
	}
	if ck.Code != 2 || ck.Log != "seller cannot bid on own lot" {
		t.Fatalf("the seller rule must keep its own name: %d %q", ck.Code, ck.Log)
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
