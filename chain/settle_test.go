package main

// v0.5.0 + 2-of-2 tests (ADR 0009, spec §4/§5): anti-snipe resets with no cap,
// fixed lots never move, settlement through the bidder's COMMITTED
// outcome templates (the committed template is the only author), the signing
// policy over committed outputs, and the coordinator's majority pick.

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// the liveApp group key is 7*G: a plain key stands in for the FROST group
// (the signature it makes is the same BIP-340 signature FROST produces)
func groupSign(t *testing.T, msg string) string {
	t.Helper()
	sk, _ := btcec.PrivKeyFromBytes(append(make([]byte, 31), 7))
	h := sha256Sum(msg)
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sig.Serialize())
}

func TestAntiSnipeResetsWithNoCap(t *testing.T) {
	a, m, id := liveApp(t)
	au := a.st.Auctions[id]
	au.Mode, au.WindowSec, au.EndAt = "antisnipe", 20, tNow+30
	at, amount := tNow+15, int64(100)
	for h := int64(11); h < 31; h++ {
		a.st.Time = at
		_, tx := m.bidTx(t, a, newBidder(t), id, amount, hex.EncodeToString([]byte{byte(h)}))
		if r := finalize(t, a, h, at, tx); r.TxResults[0].Code != 0 {
			t.Fatalf("bid at %d: %s", h, r.TxResults[0].Log)
		}
		if au.EndAt != at+20 {
			t.Fatalf("bid %d with < window left must reset the clock to the window: end %d, now %d", h, au.EndAt, at)
		}
		at, amount = at+15, amount+10
	}
	if au.Status != "open" || au.Extensions != 20 || au.EndAt <= tNow+300 {
		t.Fatalf("anti-snipe must keep resetting with no cap: %+v", au)
	}
	// a bid with more than the window left does not move the end
	a.st.Time = au.EndAt - 25
	au.EndAt += 10
	end := au.EndAt
	_, tx := m.bidTx(t, a, newBidder(t), id, amount, "ff")
	finalize(t, a, 40, a.st.Time, tx)
	if au.EndAt != end {
		t.Fatal("a bid with more than the window left must not move the end")
	}
	finalize(t, a, 41, end)
	if au.Status != "closed" || au.Winner == "" {
		t.Fatalf("the lot closes when the bidding stops: %+v", au)
	}
}

func TestFixedLotNeverExtends(t *testing.T) {
	a, m, id := liveApp(t)
	_, tx := m.bidTx(t, a, newBidder(t), id, 100, "aa")
	finalize(t, a, 11, tNow+99, tx)
	if au := a.st.Auctions[id]; au.EndAt != tNow+100 || au.Extensions != 0 {
		t.Fatalf("a fixed lot must end on time: %+v", au)
	}
	finalize(t, a, 12, tNow+100)
	if a.st.Auctions[id].Status != "closed" {
		t.Fatal("fixed lot must close at its end")
	}
}

// An anti-snipe lot whose leading escrow is far from its locktime is not
// closed early any more: there is no expiry and no no-sale path (spec §11).
func TestAntiSnipeHasNoExpiryPath(t *testing.T) {
	a, m, id := liveApp(t)
	au := a.st.Auctions[id]
	au.Mode, au.WindowSec, au.EndAt = "antisnipe", 20, tNow+1000
	ev, tx := m.bidTx(t, a, newBidder(t), id, 100, "aa")
	finalize(t, a, 11, tNow+1, tx)
	if c := a.checkClose(&closeTx{Auction: id, EndAt: au.EndAt}, tNow+24); c.Code == 0 {
		t.Fatal("no early close: a lot ends only when the bidding stops")
	}
	finalize(t, a, 12, tNow+24)
	if au.Status != "open" || a.st.Bids[ev.ID].Status != "leading" {
		t.Fatalf("an anti-snipe lot with a long lock must stay open: %+v", au)
	}
}

// The push signing policy signs the COMMITTED template's outputs and nothing
// else: a refund of a leading bid is refused, and an unknown outcome name is
// refused. There is no caller-supplied output any more (spec §4/§5).
func TestPushPolicySignsCommittedTemplate(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 150, "aa")
	ev2, tx2 := m.bidTx(t, a, bob, id, 200, "bb")
	finalize(t, a, 11, tNow+1, tx1, tx2)

	if _, code, err := releasePolicy(a, SignReq{Bid: ev1.ID, Outcome: "refund"}); code != 200 {
		t.Fatalf("valid refund refused: %d %v", code, err)
	}
	if _, code, _ := releasePolicy(a, SignReq{Bid: ev2.ID, Outcome: "refund"}); code == 200 {
		t.Fatal("refund of the leading bid accepted")
	}
	if _, code, _ := releasePolicy(a, SignReq{Bid: ev1.ID, Outcome: "payout"}); code == 200 {
		t.Fatal("an unknown outcome must be refused")
	}
	if _, code, _ := releasePolicy(a, SignReq{Bid: ev1.ID, Outcome: "nonsense"}); code == 200 {
		t.Fatal("a nonsense outcome must be refused")
	}
}

func TestPickSignersMajority(t *testing.T) {
	c := func(msg string) frostCommit { return frostCommit{Message: msg} }
	got, msg := pickSigners([]frostCommit{c("m"), c("x"), c("m"), c("m")}, 3)
	if msg != "m" || len(got) != 3 {
		t.Fatalf("majority: %q %d", msg, len(got))
	}
	if _, msg := pickSigners([]frostCommit{c("m"), c("m"), c("x"), c("y")}, 3); msg != "" {
		t.Fatal("no three agree: nothing to sign")
	}
	e := frostCommit{Message: "m", Error: "down"}
	if got, msg := pickSigners([]frostCommit{e, c("m"), c("m"), c("m")}, 3); msg != "m" || len(got) != 3 {
		t.Fatal("a refusing validator is skipped")
	}
}

func TestSplitAmount(t *testing.T) {
	keys := map[string]string{"1": "", "2": "", "4": "", "8": "", "16": "", "32": "", "64": "", "128": ""}
	got := splitAmount(150, keys)
	var sum int64
	for _, v := range got {
		sum += v
	}
	if sum != 150 || len(got) != 4 {
		t.Fatalf("split: %v", got)
	}
	if splitAmount(256, keys) != nil {
		t.Fatal("missing denomination must fail")
	}
}
