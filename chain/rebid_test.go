package main

// The additive rebid chain (R1-A, R2-A, R3, R4).
//
// A bid's Amount is a DELTA added to the bidder's POSITION; the floor compares
// the resulting position against top + the raise the top demands (2% of the
// top, rounded up, at least 1 sat); a leader raising their own position must
// also cover that raise (the old R2-A exemption is gone); the lead changing
// hands outbids EVERY leg of the defeated chain; close promotes every leading
// leg of the winner; settlement walks every won leg (one SIG_ALL swap per
// leg); a bid that is economically late on arrival is ADMITTED at CheckTx and
// committed as a refundable VOID at delivery, with a kind-1450 refusal fact
// naming the reason; and the chain publishes the per-bid ADMISSION fact with
// its resulting position (R4).
//
// The invariant these tests pin, in the chain's own words (ADR-0003 S4.9):
// after any accepted bid, HighAmount == Σ { bid.Amount : bid.Status ==
// "leading" }, and after close HighAmount == Σ { bid.Amount : bid.Status ==
// "won" }.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
)

// bidSum sums the amounts of the lot's accepted bids carrying the status.
func bidSum(s *State, id, status string) int64 {
	var sum int64
	for _, bid := range s.Auctions[id].Bids {
		if b := s.Bids[bid]; b != nil && b.Status == status {
			sum += b.Amount
		}
	}
	return sum
}

// mustBid commits one bid at height h and fails unless it is ACCEPTED.
func mustBid(t *testing.T, a *App, tx []byte, h, at int64) {
	t.Helper()
	if r := finalize(t, a, h, at, tx).TxResults[0]; r.Code != 0 {
		t.Fatalf("bid refused at height %d: %s", h, r.Log)
	}
}

// --- a leader may raise, but must cover the 2% raise ----------------------

// 1. The leader's own rebid is legal -- both legs stay leading and the position
// is the SUM of the deltas -- but the rebid must cover the 2% raise, which on a
// top of 500 is exactly the 10 sats bid here.
func TestLeaderRebidIsAccepted(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 500, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 10, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)

	au := a.st.Auctions[id]
	if au.HighBid != ev2.ID || au.HighAmount != 510 {
		t.Fatalf("high = %s/%d, want the newest leg %s and position 510", au.HighBid, au.HighAmount, ev2.ID)
	}
	if a.st.Bids[ev1.ID].Status != "leading" || a.st.Bids[ev2.ID].Status != "leading" {
		t.Fatalf("both legs of the leading chain must stay leading: %q/%q",
			a.st.Bids[ev1.ID].Status, a.st.Bids[ev2.ID].Status)
	}
	if a.st.Bids[ev2.ID].Amount != 10 {
		t.Fatalf("the leg's amount is its own delta: got %d, want 10", a.st.Bids[ev2.ID].Amount)
	}
	if got := bidSum(a.st, id, "leading"); got != au.HighAmount {
		t.Fatalf("HighAmount %d != Σ leading legs %d", au.HighAmount, got)
	}
	if due := a.st.dueMoves(tNow + 3); len(due) != 0 {
		t.Fatalf("no leg of the leading chain may be refundable: %+v", due)
	}
}

// 2. The minimum raise is now 2% of the top, not the ladder's static Next: on
// a top of 500 the raise is 10 sats, so a 1-sat SELF-raise is VOID at delivery
// (the old R2-A leader exemption is gone) while a raise of exactly 10 is
// accepted. Admission no longer refuses it: a below-floor bid is admitted and
// committed as a refundable void, so the bidder can learn the reason.
func TestLeaderRebidOfOneSatIsVoidAtDelivery(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	_, tx1 := m.bidTx(t, a, alice, id, 500, "aa")
	mustBid(t, a, tx1, 11, tNow+1)

	evShort, txShort := m.bidTx(t, a, alice, id, 1, "bb")
	if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: txShort}); ck.Code != 0 {
		t.Fatalf("a 1-sat self-raise must be ADMITTED for delivery: %d %q", ck.Code, ck.Log)
	}
	res := finalize(t, a, 12, tNow+2, txShort)
	if r := res.TxResults[0]; r.Code != 0 || !strings.HasPrefix(r.Log, "void: bid must add at least 10 sats") {
		t.Fatalf("the 1-sat self-raise must be void at delivery (the raise is 2%% of the top, 10 sats): %d %q", r.Code, r.Log)
	}
	if b := a.st.Bids[evShort.ID]; b == nil || b.Status != "void" {
		t.Fatalf("the void leg must be recorded: %+v", b)
	}

	_, txRaise := m.bidTx(t, a, alice, id, 10, "cc")
	mustBid(t, a, txRaise, 13, tNow+3)
	if au := a.st.Auctions[id]; au.HighAmount != 510 {
		t.Fatalf("position = %d, want 510", au.HighAmount)
	}
}

// 3. HighAmount is the POSITION on the wire (the client view), not the last
// delta: 300 then 200 leaves 500, not 200.
func TestHighAmountIsPositionNotDelta(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 300, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 200, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	if a.st.Auctions[id].HighAmount != 500 {
		t.Fatalf("chain HighAmount = %d, want 500", a.st.Auctions[id].HighAmount)
	}
	v := clientView(a.st, nil, 1)
	if v.Auctions[id].HighAmount != 500 || v.Auctions[id].HighBid != ev2.ID {
		t.Fatalf("client view high = %d/%s, want 500/%s", v.Auctions[id].HighAmount, v.Auctions[id].HighBid, ev2.ID)
	}
	if v.Bids[ev1.ID].Amount != 300 || v.Bids[ev2.ID].Amount != 200 {
		t.Fatalf("the view must carry each leg's own delta: %+v %+v", v.Bids[ev1.ID], v.Bids[ev2.ID])
	}
}

// 4. A challenger's position floor is the top plus the 2% raise: on a top of
// 1,000 that is 20, so a delta of 1,020 is admitted and takes the lead, while
// 1,019 is admitted for delivery and committed as a void (never a mempool
// refusal). The position is the delta, not a total.
func TestPositionFloorAdmitsReachingDelta(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 1000, "aa")
	mustBid(t, a, tx1, 11, tNow+1) // top 1,000: the raise is 20, the floor 1,020

	evShort, txShort := m.bidTx(t, a, bob, id, 1019, "bb")
	if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: txShort}); ck.Code != 0 {
		t.Fatalf("a challenger's 1,019 must be ADMITTED for delivery (the floor is 1,000 + 20): %d %q", ck.Code, ck.Log)
	}
	res := finalize(t, a, 12, tNow+2, txShort)
	if r := res.TxResults[0]; r.Code != 0 || !strings.HasPrefix(r.Log, "void: bid must add at least 1020 sats") {
		t.Fatalf("the 1,019 must be void at delivery: %d %q", r.Code, r.Log)
	}
	if b := a.st.Bids[evShort.ID]; b == nil || b.Status != "void" {
		t.Fatalf("the void leg must be recorded: %+v", b)
	}

	ev2, tx2 := m.bidTx(t, a, bob, id, 1020, "cc")
	mustBid(t, a, tx2, 13, tNow+3)

	au := a.st.Auctions[id]
	if au.HighBid != ev2.ID || au.HighAmount != 1020 {
		t.Fatalf("high = %s/%d, want %s/1020", au.HighBid, au.HighAmount, ev2.ID)
	}
	if a.st.Bids[ev2.ID].Status != "leading" || a.st.Bids[ev1.ID].Status != "outbid" {
		t.Fatalf("the challenger leads and the defeated leg is outbid: %q/%q",
			a.st.Bids[ev2.ID].Status, a.st.Bids[ev1.ID].Status)
	}
	if got := bidSum(a.st, id, "leading"); got != 1020 {
		t.Fatalf("Σ leading legs = %d, want just the challenger's 1020", got)
	}
}

// 4b. The raise is 2% of the top, ROUNDED UP: for a small top and a large top,
// inc-1 sats is ADMITTED at CheckTx and committed as a void at delivery (naming
// the required delta, the position it would reach, and the floor) while exactly
// inc sats is accepted.
func TestRaiseIsTwoPercentOfTopRoundedUp(t *testing.T) {
	cases := []struct {
		name string
		top  int64
		inc  int64 // ceil(top * 2 / 100)
	}{
		{"small top rounds up", 101, 3}, // 2.02% -> 3
		{"large top", 10_000, 200},      // exactly 2%
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, m, id := liveApp(t)
			alice := newBidder(t)
			_, tx := m.bidTx(t, a, alice, id, tc.top, "aa")
			mustBid(t, a, tx, 11, tNow+1)

			_, short := m.bidTx(t, a, alice, id, tc.inc-1, "bb")
			if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: short}); ck.Code != 0 {
				t.Fatalf("a raise of %d (one below the %d raise) must be ADMITTED for delivery, got code %d (%q)",
					tc.inc-1, tc.inc, ck.Code, ck.Log)
			}
			want := fmt.Sprintf("void: bid must add at least %d sats: your position would reach %d, the floor is %d",
				tc.inc, tc.top+tc.inc-1, tc.top+tc.inc)
			res := finalize(t, a, 12, tNow+2, short)
			if r := res.TxResults[0]; r.Code != 0 || r.Log != want {
				t.Fatalf("void = %q, want %q", r.Log, want)
			}

			_, exact := m.bidTx(t, a, alice, id, tc.inc, "cc")
			mustBid(t, a, exact, 13, tNow+3)
			if au := a.st.Auctions[id]; au.HighAmount != tc.top+tc.inc {
				t.Fatalf("position = %d, want %d", au.HighAmount, tc.top+tc.inc)
			}
		})
	}
}

// --- the lead changing hands ----------------------------------------------

// 5. A challenger's win outbids EVERY leg of the defeated chain, and every
// leg's escrow is due for its own refund.
func TestLeadChangeOutbidsEveryLeg(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 300, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 200, "bb")
	ev3, tx3 := m.bidTx(t, a, bob, id, 510, "cc")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	mustBid(t, a, tx3, 13, tNow+3)

	au := a.st.Auctions[id]
	if au.HighAmount != 510 || au.HighBid != ev3.ID {
		t.Fatalf("high = %d/%s, want 510/%s", au.HighAmount, au.HighBid, ev3.ID)
	}
	if a.st.Bids[ev1.ID].Status != "outbid" || a.st.Bids[ev2.ID].Status != "outbid" {
		t.Fatalf("every leg of the dethroned chain is outbid: %q/%q",
			a.st.Bids[ev1.ID].Status, a.st.Bids[ev2.ID].Status)
	}
	due := a.st.dueMoves(tNow + 4)
	refunds := 0
	for _, mv := range due {
		if mv.Outcome == "refund" && mv.To == alice.wallet {
			refunds++
		}
	}
	if refunds != 2 {
		t.Fatalf("both defeated legs must be refundable to Alice: %+v", due)
	}
}

// 6. A leader's raise keeps the whole chain leading (no refund is due for
// either leg), and a later challenger outbids BOTH of them.
func TestLeaderRaiseKeepsExistingLegsLeading(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 500, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 10, "bb")
	_, tx3 := m.bidTx(t, a, bob, id, 521, "cc") // top 510 + the 11-sat raise (2% of 510, rounded up)
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	if due := a.st.dueMoves(tNow + 3); len(due) != 0 {
		t.Fatalf("a raise must not make any leg refundable: %+v", due)
	}
	mustBid(t, a, tx3, 13, tNow+3)
	for _, ev := range []string{ev1.ID, ev2.ID} {
		if a.st.Bids[ev].Status != "outbid" {
			t.Fatalf("both raised legs must be outbid by the challenger: %s is %q", ev, a.st.Bids[ev].Status)
		}
	}
}

// --- close ----------------------------------------------------------------

// 7. Every leading leg of the winner becomes won; none becomes lost, and
// Winner is the leg that set the position.
func TestCloseMarksEveryWinningLegWon(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 300, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 200, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	finalize(t, a, 13, tNow+101) // the closing block

	au := a.st.Auctions[id]
	if au.Status != "closed" || au.Winner != au.HighBid || au.Winner != ev2.ID {
		t.Fatalf("winner = %s/%s, want HighBid %s", au.Winner, au.HighBid, ev2.ID)
	}
	if a.st.Bids[ev1.ID].Status != "won" || a.st.Bids[ev2.ID].Status != "won" {
		t.Fatalf("every leading leg must be won: %q/%q",
			a.st.Bids[ev1.ID].Status, a.st.Bids[ev2.ID].Status)
	}
	if au.HighAmount != 500 || bidSum(a.st, id, "won") != 500 {
		t.Fatalf("HighAmount %d != Σ won legs %d (want 500)", au.HighAmount, bidSum(a.st, id, "won"))
	}
	if lost := bidSum(a.st, id, "lost"); lost != 0 {
		t.Fatalf("no leg of the winner may be lost: %d", lost)
	}
}

// 8. An outbid leg is never promoted: close keys on the status, not the
// bidder, so a bidder's earlier outbid legs stay lost.
func TestCloseDoesNotPromoteOutbidLegs(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	evA, txA := m.bidTx(t, a, alice, id, 500, "aa")
	evB, txB := m.bidTx(t, a, bob, id, 520, "bb")
	mustBid(t, a, txA, 11, tNow+1)
	mustBid(t, a, txB, 12, tNow+2)
	// Alice's 500 is outbid and its refund is due before she re-enters below the
	// floor (Bob's 520 demands a 2% raise of ceil(520*2/100) = 11, so the floor
	// is 531).
	if due := a.st.dueMoves(tNow + 3); len(due) != 1 || due[0].Bid.ID != evA.ID || due[0].Outcome != "refund" {
		t.Fatalf("the outbid leg must be due for a refund: %+v", due)
	}
	evLate, txLate := m.bidTx(t, a, alice, id, 30, "cc")
	res := finalize(t, a, 14, tNow+4, txLate)
	if !strings.HasPrefix(res.TxResults[0].Log, "void: bid must add at least 531") {
		t.Fatalf("the below-floor re-entry must be void at delivery: %q", res.TxResults[0].Log)
	}
	finalize(t, a, 15, tNow+101) // close

	au := a.st.Auctions[id]
	if a.st.Bids[evA.ID].Status != "lost" {
		t.Fatalf("the outbid leg must stay lost: %+v", a.st.Bids[evA.ID])
	}
	if a.st.Bids[evB.ID].Status != "won" || a.st.Bids[evLate.ID].Status != "void" {
		t.Fatalf("only the leading leg wins; the void leg stays void: %q/%q",
			a.st.Bids[evB.ID].Status, a.st.Bids[evLate.ID].Status)
	}
	if bidSum(a.st, id, "won") != 520 || au.HighAmount != 520 {
		t.Fatalf("won %d, want exactly Bob's 520 (HighAmount %d)", bidSum(a.st, id, "won"), au.HighAmount)
	}
}

// --- settlement over every leg --------------------------------------------

// 9. A multi-leg winner makes EVERY won leg due to settle: one SIG_ALL swap per
// leg, each into its own committed template, and the template amounts sum to
// the position. A lost leg is never due and the signing policy refuses it.
func TestMultiLegWinnerEveryWonLegIsDue(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	_, tx1 := m.bidTx(t, a, alice, id, 300, "a1")
	_, tx2 := m.bidTx(t, a, alice, id, 200, "a2")
	evB, txB := m.bidTx(t, a, bob, id, 510, "bb")
	ev1, tx3 := m.bidTx(t, a, alice, id, 521, "a3") // 510 + the 11-sat raise (2% of 510, rounded up)
	ev2, tx4 := m.bidTx(t, a, alice, id, 20, "a4")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	mustBid(t, a, txB, 13, tNow+3)
	mustBid(t, a, tx3, 14, tNow+4)
	mustBid(t, a, tx4, 15, tNow+5)
	finalize(t, a, 16, tNow+101) // close

	au := a.st.Auctions[id]
	if au.HighAmount != 541 || bidSum(a.st, id, "won") != 541 {
		t.Fatalf("the winning position is 521+20=541: got HighAmount %d, Σ won %d",
			au.HighAmount, bidSum(a.st, id, "won"))
	}
	if a.st.Bids[evB.ID].Status != "lost" {
		t.Fatalf("the defeated challenger must be lost, got %q", a.st.Bids[evB.ID].Status)
	}

	due := a.st.dueMoves(tNow + 102)
	settle := map[string]bool{}
	for _, mv := range due {
		if mv.Outcome == "settle" {
			settle[mv.Bid.ID] = true
		}
	}
	if len(settle) != 2 || !settle[ev1.ID] || !settle[ev2.ID] {
		t.Fatalf("both won legs must be due to settle, got %+v", due)
	}

	var total int64
	for _, evID := range []string{ev1.ID, ev2.ID} {
		if _, code, err := releasePolicy(a, SignReq{Bid: evID, Outcome: "settle"}); code != 200 {
			t.Fatalf("won leg %s must be signable: %d %v", evID, code, err)
		}
		_, outs, err := a.st.settlementOutputs(a.st.Bids[evID], "settle")
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range outs {
			total += o.Amount
		}
	}
	if total != au.HighAmount {
		t.Fatalf("Σ signed leg amounts = %d, want the position %d", total, au.HighAmount)
	}
	// A LOST leg never pays.
	if _, code, _ := releasePolicy(a, SignReq{Bid: evB.ID, Outcome: "settle"}); code == 200 {
		t.Fatal("a lost leg must never be signable")
	}
	// The defeated legs are refundable, not payable.
	for _, mv := range a.st.dueMoves(tNow + 120) {
		if mv.Outcome == "settle" && mv.Bid.ID == evB.ID {
			t.Fatalf("a lost leg is settle-due: %+v", mv)
		}
	}
}

// 10. settle is due only for a WON leg: an open lot's leading bid, an outbid
// bid and a void bid all refuse it.
func TestSettleRequiresWonStatus(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	evLead, tx1 := m.bidTx(t, a, alice, id, 200, "aa")
	evOut, tx2 := m.bidTx(t, a, bob, id, 210, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)

	if _, err := a.st.outcomeDue(a.st.Bids[evLead.ID], "settle"); err == nil {
		t.Fatal("an open lot's leading bid must not be settle-able")
	}
	if _, err := a.st.outcomeDue(a.st.Bids[evOut.ID], "settle"); err == nil {
		t.Fatal("a leading bid of an open lot must not be settle-able")
	}
	finalize(t, a, 13, tNow+101) // close
	if _, err := a.st.outcomeDue(a.st.Bids[evLead.ID], "settle"); err == nil {
		t.Fatal("an outbid leg must not settle after close")
	}
	if _, code, _ := releasePolicy(a, SignReq{Bid: evLead.ID, Outcome: "settle"}); code == 200 {
		t.Fatal("the signing policy must refuse settling an outbid leg")
	}
	if _, code, err := releasePolicy(a, SignReq{Bid: evOut.ID, Outcome: "settle"}); code != 200 {
		t.Fatalf("the winning leg must be signable: %d %v", code, err)
	}
	// A void leg refuses settle too (only refund).
	evVoid, txV := m.bidTx(t, a, bob, id, 30, "cc")
	_ = finalize(t, a, 14, tNow+103, txV)
	if a.st.Bids[evVoid.ID].Status != "void" {
		t.Fatalf("setup: the bid must be void, got %q", a.st.Bids[evVoid.ID].Status)
	}
	if _, err := a.st.outcomeDue(a.st.Bids[evVoid.ID], "settle"); err == nil {
		t.Fatal("a void leg must not settle")
	}
	if _, code, err := releasePolicy(a, SignReq{Bid: evVoid.ID, Outcome: "refund"}); code != 200 {
		t.Fatalf("a void leg must still be refundable: %d %v", code, err)
	}
}

// --- V4V per leg ----------------------------------------------------------

// 12. With a committed split, each leg's settle template pays what THAT leg
// owes the split on the bidder's cumulative position; the seller takes each
// leg's remainder; the line items sum to the position. A leg whose cumulative
// position owes the row nothing more is ACCEPTED with the row omitted (R1/R4),
// not refused: its sats stay with the seller and keep accumulating.
func TestV4VMultiLegSigningOutputsSumToPosition(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 31), 2500)} // 25% to one recipient
	a, m, id, _ := v4vCreateApp(t, rows)
	recipient := a.st.Auctions[id].V4VSplit[0].RecipientPubkey
	alice := newBidder(t)
	ev1, _ := v4vBid(t, a, m, alice, id, 300, "aa", nil, nil)
	ev2, _ := v4vBid(t, a, m, alice, id, 200, "bb", nil, nil)
	// Every split line item of every leg must be a keys the fake mint signs.
	for _, amt := range []int64{75, 225, 50, 150} {
		a.st.Params.Keys[fmt.Sprint(amt)] = hex.EncodeToString(m.A.SerializeCompressed())
	}
	if err := a.st.applyBid(ev1, tNow, 11, true, true); err != nil {
		t.Fatalf("leg 1 refused: %v", err)
	}
	if err := a.st.applyBid(ev2, tNow, 12, true, true); err != nil {
		t.Fatalf("leg 2 refused: %v", err)
	}
	if a.st.Auctions[id].HighAmount != 500 {
		t.Fatalf("position = %d, want 500", a.st.Auctions[id].HighAmount)
	}
	// A third leg whose cumulative position (503) owes the row nothing more
	// (floor(503*2500/10000) = 125 = already paid) is ACCEPTED with the row
	// omitted: R1 defers it, the 3 sats stay with the seller. Pin the raise to
	// its 1-sat minimum so the 3-sat self-raise clears the floor.
	a.st.Params.MinIncrementBps = 1
	ev3, _ := v4vBid(t, a, m, alice, id, 3, "cc", nil, nil)
	if err := a.st.applyBid(ev3, tNow, 13, true, true); err != nil {
		t.Fatalf("a deferred leg must be accepted, not refused: %v", err)
	}
	finalize(t, a, 14, tNow+101) // close: every leg won
	if bidSum(a.st, id, "won") != 503 {
		t.Fatalf("Σ won legs = %d, want 503", bidSum(a.st, id, "won"))
	}

	var paid, toRecipient int64
	for _, evID := range []string{ev1.ID, ev2.ID, ev3.ID} {
		tpl, outs, err := a.st.settlementOutputs(a.st.Bids[evID], "settle")
		if err != nil {
			t.Fatalf("the winning leg must yield signing outputs: %v", err)
		}
		for i, o := range outs {
			paid += o.Amount
			if strictTemplateOutput(tpl.Outputs[i].Secret, recipient) == nil {
				toRecipient += o.Amount
			}
		}
	}
	if paid != 503 {
		t.Fatalf("Σ signed line items = %d, want the position 503", paid)
	}
	// floor(300*2500/10000) + floor(200*2500/10000) = 75 + 50 = 125, and the
	// 3-sat leg owes nothing more (floor(503*2500/10000) = 125 = already paid),
	// so the recipient still receives exactly 125 = floor(503*2500/10000).
	if toRecipient != 125 {
		t.Fatalf("the recipient receives %d, want 75+50=125", toRecipient)
	}
}

// --- the invariant --------------------------------------------------------

// 13. HighAmount is monotone and always equals the sum of the live legs.
func TestHighAmountMonotoneAndInvariant(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	seq := []struct {
		b      bidder
		amount int64
		nonce  string
	}{
		{alice, 300, "a1"}, {alice, 100, "a2"}, {bob, 410, "b1"},
		{bob, 10, "b2"}, {alice, 430, "a3"},
	}
	last := int64(0)
	for i, s := range seq {
		_, tx := m.bidTx(t, a, s.b, id, s.amount, s.nonce)
		mustBid(t, a, tx, int64(11+i), tNow+int64(1+i))
		au := a.st.Auctions[id]
		if au.HighAmount < last {
			t.Fatalf("step %d: HighAmount fell from %d to %d", i, last, au.HighAmount)
		}
		if got := bidSum(a.st, id, "leading"); got != au.HighAmount {
			t.Fatalf("step %d: HighAmount %d != Σ leading %d", i, au.HighAmount, got)
		}
		last = au.HighAmount
	}
	if last != 430 {
		t.Fatalf("final position = %d, want 430", last)
	}
	finalize(t, a, 20, tNow+101) // close
	au := a.st.Auctions[id]
	if won := bidSum(a.st, id, "won"); won != au.HighAmount || won != 430 {
		t.Fatalf("after close HighAmount %d != Σ won %d (want 430)", au.HighAmount, won)
	}
}

// 14. The overflow guard refuses by name instead of wrapping.
func TestOverflowPositionRefused(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 100, "aa")
	mustBid(t, a, tx1, 11, tNow+1)
	a.st.Auctions[id].HighAmount = math.MaxInt64 - 1 // the leader's position, one sat from the ceiling
	ev2, tx2 := m.bidTx(t, a, alice, id, 2, "bb")

	err := a.st.applyBid(ev2, tNow, 12, true, true)
	var late *lateBid
	if err == nil || errors.As(err, &late) || err.Error() != "position overflows" {
		t.Fatalf("want a named overflow refusal, got %v", err)
	}
	if a.st.Bids[ev2.ID] != nil {
		t.Fatal("a refused bid must leave no trace")
	}
	ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2})
	if ck.Code != 2 || ck.Log != "position overflows" {
		t.Fatalf("CheckTx: %d %q", ck.Code, ck.Log)
	}
	_ = ev1
}

// 15. A state with a multi-leg chain round-trips through a snapshot
// byte-identically, so a restart keeps the same app hash.
func TestSnapshotRoundTripAfterRebid(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	_, tx1 := m.bidTx(t, a, alice, id, 300, "aa")
	_, tx2 := m.bidTx(t, a, alice, id, 200, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	finalize(t, a, 13, tNow+101) // close: two won legs

	raw := a.st.canonical()
	dir := t.TempDir()
	s := &snapshotter{dir: dir, every: 1}
	if err := s.write(13, tNow+101, a.st.hash(), raw); err != nil {
		t.Fatal(err)
	}
	snap, err := loadSnapshot(dir, nil)
	if err != nil || snap == nil {
		t.Fatalf("load: %v %v", snap, err)
	}
	if !bytes.Equal(snap.state.canonical(), raw) {
		t.Fatal("the state must re-encode byte-identically")
	}
	au := snap.state.Auctions[id]
	if au.HighAmount != 500 || bidSum(snap.state, id, "won") != 500 {
		t.Fatalf("restored chain = %d/%d, want 500", au.HighAmount, bidSum(snap.state, id, "won"))
	}
	leading := 0
	for _, bid := range au.Bids {
		if snap.state.Bids[bid].Status == "won" {
			leading++
		}
	}
	if leading != 2 {
		t.Fatalf("restored won legs = %d, want 2", leading)
	}
}

// --- R3: a below-floor bid commits as a refundable void -------------------

// 16. A below-floor bid is ADMITTED at CheckTx (Code 0): a mempool refusal is
// invisible to the client and commits nothing, so the bidder could never learn
// the reason nor get their escrow back. Admission still writes nothing -- the
// escrow is verified but the decision is deferred to delivery. At delivery the
// bid is committed as a void: recorded in au.Voids with Status "void", its
// proofs marked used so the escrow is refundable, AND a Rejection appended
// carrying the bid's event id and the verbatim late reason (which the publisher
// turns into a kind-1450 fact). A delta that reaches the floor takes the lead.
func TestBelowFloorBidIsAdmittedThenVoidAtDelivery(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 200, "aa")
	mustBid(t, a, tx1, 11, tNow+1) // Alice leads with 200: the 2% raise is 4, so a challenger's floor is 204
	usedBefore := len(a.st.UsedY)

	ev2, tx2 := m.bidTx(t, a, bob, id, 150, "bb")
	ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2})
	if ck.Code != 0 {
		t.Fatalf("a below-floor bid must be ADMITTED for delivery, got code %d (%q)", ck.Code, ck.Log)
	}
	// Admission writes nothing: the bid, its proofs, and the void list are
	// untouched until the block decides.
	if a.st.Bids[ev2.ID] != nil || len(a.st.UsedY) != usedBefore || len(a.st.Auctions[id].Voids) != 0 {
		t.Fatal("CheckTx must not write the bid, its proofs, or the void list")
	}
	// The same tx is admitted again, still writing nothing.
	if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2}); ck.Code != 0 {
		t.Fatalf("CheckTx must stay a no-write preview, got %d", ck.Code)
	}

	res := finalize(t, a, 12, tNow+2, tx2)
	if r := res.TxResults[0]; r.Code != 0 || !strings.HasPrefix(r.Log, "void: bid must add at least 204") {
		t.Fatalf("the below-floor bid must be void at delivery: %d %q", r.Code, r.Log)
	}
	// Committed state: the void leg and its consumed escrow.
	au := a.st.Auctions[id]
	b := a.st.Bids[ev2.ID]
	if b == nil || b.Status != "void" || len(au.Voids) != 1 || au.Voids[0] != ev2.ID {
		t.Fatalf("the void leg must be recorded: bid=%+v voids=%v", b, au.Voids)
	}
	if au.HighBid != ev1.ID || au.HighAmount != 200 {
		t.Fatalf("the lot must keep Alice's lead: high=%s/%d", au.HighBid, au.HighAmount)
	}
	var bc BidContent
	if err := json.Unmarshal([]byte(ev2.Content), &bc); err != nil {
		t.Fatal(err)
	}
	for _, p := range bc.Proofs {
		y, _ := proofY(p.Secret)
		if a.st.UsedY[y] != ev2.ID {
			t.Fatal("a committed void's escrow must be pinned to it, so the bidder can be refunded")
		}
	}
	// The client-facing half: a Rejection naming the bid and the verbatim reason.
	var rej *Rejection
	for i := range a.st.Rejections {
		if a.st.Rejections[i].Event == ev2.ID {
			rej = &a.st.Rejections[i]
		}
	}
	if rej == nil {
		t.Fatal("a committed void must append a Rejection naming the bid")
	}
	if rej.Kind != KindBid || rej.Height != 12 || rej.Pubkey != ev2.Pubkey {
		t.Fatalf("rejection = %+v, want the bid kind at height 12 by the bidder", *rej)
	}
	if want := "bid must add at least 204 sats: your position would reach 150, the floor is 204"; rej.Reason != want {
		t.Fatalf("rejection reason = %q, want the verbatim late reason %q", rej.Reason, want)
	}

	// A delta that reaches the floor IS admitted, and the challenger takes the
	// lead with the position that delta creates.
	ev3, tx3 := m.bidTx(t, a, bob, id, 204, "cc")
	if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx3}); ck.Code != 0 {
		t.Fatalf("a reaching delta must be admitted: %d %q", ck.Code, ck.Log)
	}
	mustBid(t, a, tx3, 13, tNow+3)
	if au := a.st.Auctions[id]; au.HighBid != ev3.ID || au.HighAmount != 204 || au.HighBid != a.st.Bids[ev3.ID].ID {
		t.Fatalf("the challenger must lead with 204: %+v", au)
	}
}

// 17. The other economic outcomes are admitted and committed as voids too: a
// closed lot, a lot whose end has passed, and the seller's own bid are all
// ADMITTED at CheckTx (Code 0) and voided at delivery, each carrying its own
// reason in the committed state.
func TestClosedLotAndSellerBidsVoidAtDelivery(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev, tx := m.bidTx(t, a, alice, id, 200, "aa")
	finalize(t, a, 11, tNow+101) // close the lot
	if ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx}); ck.Code != 0 {
		t.Fatalf("a closed lot must be ADMITTED for delivery: %d %q", ck.Code, ck.Log)
	}
	res := finalize(t, a, 12, tNow+102, tx)
	if r := res.TxResults[0]; r.Code != 0 || r.Log != "void: auction closed" {
		t.Fatalf("a closed lot must be void at delivery: %d %q", r.Code, r.Log)
	}
	if b := a.st.Bids[ev.ID]; b == nil || b.Status != "void" {
		t.Fatalf("the closed-lot void must be recorded: %+v", b)
	}

	// A lot whose committed end has passed but which no block has closed yet:
	// delivery closes it first, so the bid is voided as "auction closed".
	b, m2, id2 := liveApp(t)
	b.st.Auctions[id2].EndAt = time.Now().Unix() - 5
	_, tx2 := m2.bidTx(t, b, alice, id2, 200, "bb")
	if ck, _ := b.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2}); ck.Code != 0 {
		t.Fatalf("a lot past its end must be ADMITTED for delivery: %d %q", ck.Code, ck.Log)
	}
	res2 := finalize(t, b, 11, time.Now().Unix(), tx2)
	if r := res2.TxResults[0]; r.Code != 0 || !strings.HasPrefix(r.Log, "void: auction closed") {
		t.Fatalf("a bid past the end must be void at delivery: %d %q", r.Code, r.Log)
	}

	// The seller's own bid names the seller rule, not the floor.
	c, m3, id3, seller := liveAppSeller(t)
	evS, sellerTx := m3.bidTx(t, c, seller, id3, 200, "cc")
	if ck, _ := c.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: sellerTx}); ck.Code != 0 {
		t.Fatalf("the seller's bid must be ADMITTED for delivery: %d %q", ck.Code, ck.Log)
	}
	res3 := finalize(t, c, 11, tNow+1, sellerTx)
	if r := res3.TxResults[0]; r.Code != 0 || r.Log != "void: seller cannot bid on own lot" {
		t.Fatalf("the seller's bid must be void at delivery: %d %q", r.Code, r.Log)
	}
	if bb := c.st.Bids[evS.ID]; bb == nil || bb.Status != "void" {
		t.Fatalf("the seller void must be recorded: %+v", bb)
	}
}

// --- R4: the admission fact is published ----------------------------------

// 18. The chain publishes a kind-1449 arena.bidadmit.v1 event per admitted bid,
// anchored at the bid's OWN committed height, carrying the leg's delta and the
// position it belongs to; a second pass publishes nothing new. A pure lot event
// is not an admission fact and vice versa.
func TestBidAdmissionFactIsPublished(t *testing.T) {
	a, m, id := liveApp(t)
	alice := newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 500, "aa")
	ev2, tx2 := m.bidTx(t, a, alice, id, 10, "bb")
	mustBid(t, a, tx1, 11, tNow+1)
	mustBid(t, a, tx2, 12, tNow+2)
	finalize(t, a, 13, tNow+3) // advance the pass height past the bids'

	rec := &recordingRelay{}
	pub := newTestPublisher(t, a, rec, StateCommitEvery, 0, func() int64 { return tNow + 4 })
	ctx := context.Background()
	pub.Step(ctx)

	got := map[string]*BidAdmitContent{}
	for _, ev := range eventsOfKind(rec, KindLot) {
		c, err := ParseBidAdmitEvent(ev, nil)
		if err != nil {
			continue
		}
		if c.Height != a.st.Bids[c.BidID].Height {
			t.Fatalf("admission for %s anchored at %d, want the bid's %d", c.BidID, c.Height, a.st.Bids[c.BidID].Height)
		}
		got[c.BidID] = c
	}
	if len(got) != 2 {
		t.Fatalf("admission events = %d, want one per admitted bid", len(got))
	}
	c1, c2 := got[ev1.ID], got[ev2.ID]
	if c1 == nil || c2 == nil {
		t.Fatalf("missing an admission fact: %v", got)
	}
	if c1.AuctionID != id || c1.Bidder != alice.pub || c1.Amount != 500 || c1.Position != 510 || c1.HighBid != ev2.ID {
		t.Fatalf("leg 1 admission = %+v", c1)
	}
	if c2.Amount != 10 || c2.Position != 510 || c2.HighBid != ev2.ID {
		t.Fatalf("leg 2 admission = %+v", c2)
	}
	if c1.Height != 11 || c1.BlockHash != testBlockHash(11) {
		t.Fatalf("leg 1 anchor = %d/%s, want 11/%s", c1.Height, c1.BlockHash, testBlockHash(11))
	}
	if c2.Height != 12 || c2.BlockHash != testBlockHash(12) {
		t.Fatalf("leg 2 anchor = %d/%s, want 12/%s", c2.Height, c2.BlockHash, testBlockHash(12))
	}
	if countRecords(pub, "bid_admit") != 2 {
		t.Fatalf("bid_admit records = %d, want 2", countRecords(pub, "bid_admit"))
	}

	// Idempotent: a second pass publishes nothing new.
	pub.Step(ctx)
	if n := countRecords(pub, "bid_admit"); n != 2 {
		t.Fatalf("bid_admit records after two passes = %d, want 2", n)
	}

	// The shapes of kind 1449 are told apart by the schema: an admission event
	// is refused by the lot parser and a lot event by the admission parser.
	var admitEv, lotEv *Event
	for _, ev := range eventsOfKind(rec, KindLot) {
		if _, err := ParseBidAdmitEvent(ev, nil); err == nil {
			admitEv = ev
		} else if _, err := ParseLotEvent(ev, nil); err == nil {
			lotEv = ev
		}
	}
	if admitEv == nil {
		t.Fatal("no admission event to cross-check")
	}
	if _, err := ParseLotEvent(admitEv, nil); !errors.Is(err, ErrLotBadSchema) {
		t.Fatalf("the lot parser must refuse an admission event by schema, got %v", err)
	}
	if lotEv != nil {
		if _, err := ParseBidAdmitEvent(lotEv, nil); !errors.Is(err, ErrBidAdmitBadSchema) {
			t.Fatalf("the admission parser must refuse a lot event by schema, got %v", err)
		}
	}
}

// 19. The admission event's own rules: schema, field rules, the MANDATORY
// anchor, tag/content agreement, and the roster.
func TestBidAdmitEventRefusals(t *testing.T) {
	sk := testVerifierKey(t)
	good := BidAdmitContent{Schema: BidAdmitSchema, AuctionID: "1440:aa:lot", BidID: strings.Repeat("ab", 32),
		Bidder: strings.Repeat("cd", 32), Amount: 10, Position: 510, HighBid: strings.Repeat("ef", 32),
		Height: 12, BlockHash: testBlockHash(12)}
	ev, err := BuildBidAdmitEvent(sk, good, tNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseBidAdmitEvent(ev, nil)
	if err != nil || c.Schema != BidAdmitSchema || c.BidID != good.BidID || c.Position != 510 {
		t.Fatalf("round trip: %+v %v", c, err)
	}

	// Field rules, refused by name.
	for name, mutate := range map[string]func(*BidAdmitContent){
		"no auction":  func(c *BidAdmitContent) { c.AuctionID = "" },
		"no bid":      func(c *BidAdmitContent) { c.BidID = "" },
		"no bidder":   func(c *BidAdmitContent) { c.Bidder = "" },
		"no amount":   func(c *BidAdmitContent) { c.Amount = 0 },
		"short":       func(c *BidAdmitContent) { c.Position = 5 },
		"no high bid": func(c *BidAdmitContent) { c.HighBid = "" },
		"unanchored":  func(c *BidAdmitContent) { c.BlockHash = "" },
	} {
		bad := good
		mutate(&bad)
		if _, err := BuildBidAdmitEvent(sk, bad, tNow); err == nil {
			t.Fatalf("%s: build must refuse", name)
		}
	}

	// A re-signed schema swap and a re-signed anchor swap are refused.
	body := func(c BidAdmitContent) string { b, _ := json.Marshal(c); return string(b) }
	other := good
	other.Schema = LotSchema
	if _, err := ParseBidAdmitEvent(resignContent(t, sk, ev, body(other)), nil); !errors.Is(err, ErrBidAdmitBadSchema) {
		t.Fatalf("schema swap: want %v", ErrBidAdmitBadSchema)
	}
	moved := good
	moved.Height = 13
	if _, err := ParseBidAdmitEvent(resignContent(t, sk, ev, body(moved)), nil); !errors.Is(err, ErrBidAdmitUnanchored) {
		t.Fatalf("anchor swap: want %v, got %v", ErrBidAdmitUnanchored, err)
	}
	// The e tag must name the bid the content names: re-signed so the ONLY
	// fault is the tag.
	retagged := signEventTags(t, sk, KindLot, ev.Content, tNow, [][]string{{"e", strings.Repeat("11", 32)},
		{"auction", good.AuctionID}, {"height", "12"}, {"hash", testBlockHash(12)}})
	if _, err := ParseBidAdmitEvent(retagged, nil); !errors.Is(err, ErrBidAdmitBadSchema) {
		t.Fatalf("e-tag mismatch: want %v, got %v", ErrBidAdmitBadSchema, err)
	}

	// An off-roster signer is named.
	roster := map[string]ValidatorKey{NostrPubkeyHex(testVerifierKey(t)): {Index: 1}}
	if _, err := ParseBidAdmitEvent(ev, roster); !errors.Is(err, ErrBidAdmitNotInRoster) {
		t.Fatalf("off roster: want %v", ErrBidAdmitNotInRoster)
	}
	if _, err := ParseBidAdmitEvent(ev, map[string]ValidatorKey{NostrPubkeyHex(sk): {Index: 1}}); err != nil {
		t.Fatalf("on roster: %v", err)
	}

	// A lot event is not an admission event.
	lot, err := BuildLotEvent(sk, LotContent{AuctionID: "1440:aa:lot", EndTime: 20,
		OriginalEndTime: 10, Height: 12, BlockHash: testBlockHash(12)}, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBidAdmitEvent(lot, nil); !errors.Is(err, ErrBidAdmitBadSchema) {
		t.Fatalf("a lot event: want %v", ErrBidAdmitBadSchema)
	}
}
