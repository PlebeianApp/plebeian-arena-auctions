package main

// Tests for V4V payout splits (spec §6): strict validation and named refusals at
// create, immutability of the committed split, the bidder's pre-signed SETTLE
// template having to reproduce the committed split exactly, bidder-only refunds,
// the floor/remainder rounding rule, and no regression on a split-less auction.
//
// These use the base's own test fixtures (liveApp, newBidder, newTestMint,
// signEvent, lockForSigAll, p2pkOut, must). No real mint is needed here: the
// chain's admission rule is what is under test. The 2-of-2 mint-level acceptance
// is covered separately by sigall_mint_test.go.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// splitRow builds a create-payload split row with a canonical integer bps.
func splitRow(role, pub string, bps int64) SplitRow {
	return SplitRow{Role: role, RecipientPubkey: pub, AllocationBps: json.Number(strconv.FormatInt(bps, 10))}
}

// createWithD signs a 1440 create carrying the `d` tag every create now needs:
// an auction's identity is (seller, d) and a create without a valid d is
// refused. These tests do not care which d it is.
func createWithD(t *testing.T, sk *btcec.PrivateKey, content string, createdAt int64) *Event {
	t.Helper()
	return createWithTags(t, sk, content, createdAt, nil)
}

// createWithTags adds extra tags to the `d` tag — used for a supersession,
// which must carry e = the auction root (spec §8).
func createWithTags(t *testing.T, sk *btcec.PrivateKey, content string, createdAt int64, extra [][]string) *Event {
	t.Helper()
	tags := [][]string{{"d", "v4v-lot"}}
	return signEventTags(t, sk, KindCreate, content, createdAt, append(tags, extra...))
}

// --- create-time validation -------------------------------------------------

// v4vCreateApp is liveApp plus a committed V4V split on the lot. The lot's
// auction id is the create event id in this base, so the split is attached
// directly to the fixture auction (exactly as applyCreate would).
func v4vCreateApp(t *testing.T, rows []SplitRow) (*App, *testMint, string, *Auction) {
	t.Helper()
	a, m, id := liveApp(t)
	split, err := validateV4VSplit(rows)
	if err != nil {
		t.Fatalf("fixture split invalid: %v", err)
	}
	a.st.Auctions[id].V4VSplit = split
	return a, m, id, a.st.Auctions[id]
}

func TestV4VSplitAcceptedAtCreate(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MinWindowSec: 60, MaxWindowSec: 900, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	validatorX, v4vY := realPub(t, 21), realPub(t, 22)
	// deliberately v4v before validator: the committed order is canonicalised.
	c := baseCreate()
	c.V4VSplit = []SplitRow{splitRow("v4v", v4vY, 2000), splitRow("validator", validatorX, 500)}
	ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	if err := s.applyCreate(ev, tNow, 1, true); err != nil {
		t.Fatalf("a valid split create was refused: %v", err)
	}
	au := s.Auctions[coordOf(ev.Pubkey, "v4v-lot")] // auctions are keyed by their (seller, d) coordinate
	if au == nil || len(au.V4VSplit) != 2 {
		t.Fatalf("split not stored: %+v", au)
	}
	if au.V4VSplit[0].Role != "validator" || au.V4VSplit[1].Role != "v4v" {
		t.Fatalf("split not in canonical role order (validator < v4v): %+v", au.V4VSplit)
	}
	sum := au.V4VSplit[0].AllocationBps + au.V4VSplit[1].AllocationBps
	if rem := int64(10000) - sum; rem != 7500 {
		t.Fatalf("seller remainder %d bps, want 7500", rem)
	}
}

func TestV4VSplitTotalExceeds10000Refused(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	c := baseCreate()
	c.V4VSplit = []SplitRow{splitRow("v4v", realPub(t, 21), 6000), splitRow("v4v", realPub(t, 22), 5000)}
	ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	err := s.applyCreate(ev, tNow, 1, true)
	if err == nil || !strings.Contains(err.Error(), "v4v_split_total_exceeds_10000") {
		t.Fatalf("want v4v_split_total_exceeds_10000, got %v", err)
	}
}

func TestV4VSplitDuplicateRecipientRefused(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	dup := realPub(t, 21)
	c := baseCreate()
	c.V4VSplit = []SplitRow{splitRow("validator", dup, 500), splitRow("v4v", dup, 2000)}
	ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	err := s.applyCreate(ev, tNow, 1, true)
	if err == nil || !strings.Contains(err.Error(), "v4v_split_duplicate_recipient") {
		t.Fatalf("want v4v_split_duplicate_recipient, got %v", err)
	}
}

func TestV4VSplitUnknownRoleRefused(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	c := baseCreate()
	c.V4VSplit = []SplitRow{splitRow("seller", realPub(t, 21), 500)}
	ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	err := s.applyCreate(ev, tNow, 1, true)
	if err == nil || !strings.Contains(err.Error(), "v4v_split_role_unknown") {
		t.Fatalf("want v4v_split_role_unknown, got %v", err)
	}
}

func TestV4VSplitBpsNotIntegerOrNegativeRefused(t *testing.T) {
	cases := map[string]struct {
		bps  json.Number
		want string
	}{
		"non-integer": {json.Number("12.5"), "v4v_split_bps_not_integer"},
		"negative":    {json.Number("-5"), "v4v_split_bps_out_of_range"},
		"over 10000":  {json.Number("10001"), "v4v_split_bps_out_of_range"},
		"v4v zero":    {json.Number("0"), "v4v_split_bps_out_of_range"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newState()
			s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
			seller := newBidder(t)
			c := baseCreate()
			c.V4VSplit = []SplitRow{{Role: "v4v", RecipientPubkey: realPub(t, 21), AllocationBps: tc.bps}}
			ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
			err := s.applyCreate(ev, tNow, 1, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %s, got %v", tc.want, err)
			}
		})
	}
}

// baseCreate is a valid create payload for the fixtures above.
func baseCreate() CreateContent {
	return CreateContent{Title: "lot", DurationSec: 100, StartPrice: 100, MinIncrement: 10,
		SellerWallet: sellerWalletKey(), Mode: "fixed", MintURL: testMintAddr}
}

// sellerWalletKey is a fixed, valid compressed seller payout key.
func sellerWalletKey() string {
	sk, _ := btcec.PrivKeyFromBytes(append(make([]byte, 31), 9))
	return hex.EncodeToString(sk.PubKey().SerializeCompressed())
}

// The split is a money field (spec §8): once committed, a re-publish that
// changes it is refused BY NAME, and the stored split is left untouched.
//
// The auction's identity is (seller, d) and a supersession must point at the
// ROOT (spec §8), so this builds the root inline rather than reusing the
// liveApp fixture: it needs the seller's own key to sign the edit.
func TestV4VSplitEditRefusedByName(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MinWindowSec: 60, MaxWindowSec: 900, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	recipient := realPub(t, 21)

	c := baseCreate()
	c.V4VSplit = []SplitRow{splitRow("v4v", recipient, 500)}
	root := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	if err := s.applyCreate(root, tNow, 1, true); err != nil {
		t.Fatalf("fixture root create refused: %v", err)
	}
	coord := coordOf(root.Pubkey, "v4v-lot")
	au := s.Auctions[coord]
	if au == nil || len(au.V4VSplit) != 1 || au.V4VSplit[0].AllocationBps != 500 {
		t.Fatalf("fixture split wrong: %+v", au)
	}

	// A supersession for the same (seller, d) that changes the split is refused
	// by name. Everything else is identical, so the split is the only thing
	// that can trigger it.
	c2 := baseCreate()
	c2.V4VSplit = []SplitRow{splitRow("v4v", recipient, 600)}
	ev := createWithTags(t, seller.sk, string(must(json.Marshal(c2))), tNow+20,
		[][]string{{"e", au.RootID}})
	err := s.applyCreate(ev, tNow+20, 3, true)
	if err == nil || err.Error() != "immutable_field_changed V4VSplit" {
		t.Fatalf("want immutable_field_changed V4VSplit, got %v", err)
	}
	if got := s.Auctions[coord].V4VSplit[0].AllocationBps; got != 500 {
		t.Fatalf("a refused edit must not change the committed split, got %d", got)
	}
}

// --- settle template enforcement -------------------------------------------

// mkOut builds one plain P2PK output locked to recipient with a fresh blinding
// factor. The secret must be a canonical plain P2PK lock with just a sigflag
// tag, which is what strictTemplateOutput accepts as a settled destination.
func mkOut(recipient string, amount int64, idx int, keyset, tag string) sigAllTemplateOutput {
	return sigAllTemplateOutput{
		Amount: amount, ID: keyset,
		Secret: p2pkOut(recipient, templateNonce(tag, 0x3000+idx+1)),
		R:      fmt.Sprintf("%064x", 0x400000+idx+1),
	}
}

// signTemplate turns an output list into a signed template over the bid's proofs.
func signTemplate(t *testing.T, b bidder, proofs []Proof, outs []sigAllTemplateOutput) sigAllSignedTemplate {
	t.Helper()
	var inputs []sigAllTemplateInput
	for _, p := range proofs {
		inputs = append(inputs, sigAllTemplateInput{Amount: p.Amount, ID: p.ID, Secret: p.Secret, C: p.C})
	}
	tpl := sigAllSignedTemplate{Inputs: inputs, Outputs: outs}
	d, err := sigAllTemplateDigest(tpl)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(b.walletSk, mustHex(d))
	if err != nil {
		t.Fatal(err)
	}
	tpl.Digest, tpl.BidderSignature = d, hex.EncodeToString(sig.Serialize())
	return tpl
}

// v4vBid builds a bid for a split auction. The settle template reproduces the
// committed split exactly unless mutateSettle rewrites its outputs before
// signing; the refund template is bidder-only unless mutateRefund rewrites it.
// Either way the template is re-signed, so the ONLY fault is the output set.
func v4vBid(t *testing.T, a *App, m *testMint, b bidder, auction string, amount int64, nonce string,
	mutateSettle, mutateRefund func(*sigAllSignedTemplate)) (*Event, []byte) {
	t.Helper()
	au := a.st.Auctions[auction]
	takesLead := a.st.takesLead(au, b.pub)
	extends := a.st.bidExtends(au, a.st.Time, takesLead)
	lt := a.st.minLocktime(au, a.st.Time, extends)
	var proofs []Proof
	left, i := amount, 0
	for d := int64(512); d >= 1; d /= 2 {
		for left >= d {
			proofs = append(proofs, m.sign(t, d, lockForSigAll(a.st.Params.GroupKey, b.wallet, lt, fmt.Sprintf("%s%02d", nonce, i))))
			left -= d
			i++
		}
	}
	var sout []sigAllTemplateOutput
	own := int64(0)
	if au.HighBid != "" && a.st.Bids[au.HighBid] != nil && a.st.Bids[au.HighBid].Bidder == b.pub {
		own = au.HighAmount
	}
	split, err := splitSats(au.SellerWallet, au.V4VSplit, own+amount, amount, v4vAlreadyPaid(au, a.st.Bids, b.pub), keysetDustFloor(a.st.Params.InputFeePpk), a.st.Params.Keys)
	if err != nil {
		// An admission-refusal test needs a template even when the split cannot
		// be represented. Build the raw, undecomposed shape (one output per
		// committed row plus the seller remainder) so the consensus rule that
		// refuses it -- a zero share or an undecomposable amount -- is what the
		// test exercises, not this fixture.
		split = nil
		var allocated int64
		for _, row := range au.V4VSplit {
			share := amount * row.AllocationBps / v4vTotalBps
			allocated += share
			split = append(split, splitOut{Recipient: row.RecipientPubkey, Amount: share})
		}
		if rem := amount - allocated; rem > 0 {
			split = append(split, splitOut{Recipient: au.SellerWallet, Amount: rem})
		}
	}
	for j, so := range split {
		sout = append(sout, mkOut(so.Recipient, so.Amount, j, m.id, nonce))
	}
	settle := sigAllSignedTemplate{Outputs: sout}
	if mutateSettle != nil {
		mutateSettle(&settle)
	}
	settle = signTemplate(t, b, proofs, settle.Outputs)

	var rout []sigAllTemplateOutput
	for j, p := range proofs {
		rout = append(rout, mkOut(b.wallet, p.Amount, 100+j, m.id, nonce))
	}
	refund := sigAllSignedTemplate{Outputs: rout}
	if mutateRefund != nil {
		mutateRefund(&refund)
	}
	refund = signTemplate(t, b, proofs, refund.Outputs)

	c := BidContent{Auction: auction, Amount: amount, Wallet: b.wallet, Name: "t", Proofs: proofs,
		OutcomeTemplates: &sigAllOutcomeTemplates{Settle: settle, Refund: refund}}
	ev := signEventTags(t, b.sk, KindBid, string(must(json.Marshal(c))), tNow,
		[][]string{{"e", a.st.Auctions[auction].RootID}})
	tx, _ := json.Marshal(ev)
	return ev, tx
}

func TestV4VSettleTemplateMatchesSplitAccepted(t *testing.T) {
	rows := []SplitRow{splitRow("validator", realPub(t, 21), 500), splitRow("v4v", realPub(t, 22), 2000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "aa", nil, nil) // 200 -> validator 10, v4v 40, seller 150
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a bid whose settle template matches the committed split was refused: %v", err)
	}
	if b, ok := a.st.Bids[ev.ID]; !ok || b.OutcomeTemplates == nil {
		t.Fatal("the bid must be stored with its committed templates")
	}
}

func TestV4VSettleTemplateOmitsRowRefused(t *testing.T) {
	rows := []SplitRow{splitRow("validator", realPub(t, 21), 500), splitRow("v4v", realPub(t, 22), 3000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "ab", func(tpl *sigAllSignedTemplate) {
		tpl.Outputs = tpl.Outputs[:len(tpl.Outputs)-1] // drop a row
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "omits a committed v4v split output") {
		t.Fatalf("want a refused template that omits a row, got %v", err)
	}
}

func TestV4VSettleTemplateAddsRecipientRefused(t *testing.T) {
	rows := []SplitRow{splitRow("validator", realPub(t, 21), 500), splitRow("v4v", realPub(t, 22), 3000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	attacker := realPub(t, 99)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "ac", func(tpl *sigAllSignedTemplate) {
		// keep the sum at 200 by taking a sat from the seller remainder output
		tpl.Outputs = append(tpl.Outputs, mkOut(attacker, 1, 50, m.id, "ac"))
		tpl.Outputs[len(tpl.Outputs)-2].Amount -= 1
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "adds an output that is not in the committed v4v split") {
		t.Fatalf("want a refused template that adds an uncommitted recipient, got %v", err)
	}
}

func TestV4VSettleTemplateReordersRowsRefused(t *testing.T) {
	rows := []SplitRow{splitRow("validator", realPub(t, 21), 5000), splitRow("v4v", realPub(t, 22), 3000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "ad", func(tpl *sigAllSignedTemplate) {
		// swap one denomination of row 0 with one of row 1
		tpl.Outputs[0], tpl.Outputs[3] = tpl.Outputs[3], tpl.Outputs[0]
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "reordered") {
		t.Fatalf("want a refused template that reorders rows, got %v", err)
	}
}

func TestV4VSettleTemplateRepricesRowRefused(t *testing.T) {
	rows := []SplitRow{splitRow("validator", realPub(t, 21), 5000), splitRow("v4v", realPub(t, 22), 5000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "ae", func(tpl *sigAllSignedTemplate) {
		// keep the sum at 200 so the fault is purely the per-row price
		tpl.Outputs[0].Amount, tpl.Outputs[1].Amount = 101, 99
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "reprices the committed split row") {
		t.Fatalf("want a refused template that reprices a row, got %v", err)
	}
}

func TestV4VRefundTemplateWithSplitRowRefused(t *testing.T) {
	recipient := realPub(t, 21)
	rows := []SplitRow{splitRow("v4v", recipient, 2000), splitRow("v4v", realPub(t, 22), 2000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "af", nil, func(tpl *sigAllSignedTemplate) {
		// pay the first committed V4V recipient from the refund branch
		tpl.Outputs[0].Secret = mkOut(recipient, tpl.Outputs[0].Amount, 0, m.id, "af").Secret
	})
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "refund output 0 pays a committed v4v split recipient") {
		t.Fatalf("want a refund that pays a v4v row refused by name, got %v", err)
	}
}

// A refund paying the BIDDER's own key stays a refund even when that key is one
// of the lot's committed v4v rows: the money returns to the bidder either way,
// and the app's `verifyArenaBidFunding` exempts exactly this key, so a
// producer-valid bid must not be refused here.
func TestV4VRefundToBidderWhoIsASplitRecipientAccepted(t *testing.T) {
	bob := newBidder(t)
	rows := []SplitRow{splitRow("v4v", bob.wallet, 2000), splitRow("v4v", realPub(t, 22), 2000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "a0", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a refund that pays the bidder's own key must be accepted, got %v", err)
	}
}

// --- rounding ---------------------------------------------------------------

func TestV4VRoundingRemainderToSeller(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 3333), splitRow("v4v", realPub(t, 22), 3333)}
	a, m, id, au := v4vCreateApp(t, rows)

	outs, err := splitSats(au.SellerWallet, au.V4VSplit, 100, 100, nil, 1, a.st.Params.Keys)
	if err != nil {
		t.Fatalf("split cannot be decomposed: %v", err)
	}
	// The 33/33 shares decompose to 1+32 and the seller's 34 to 2+32, each
	// recipient's parts ascending, rows in committed order.
	if len(outs) != 6 {
		t.Fatalf("want 6 denomination outputs (2 rows + seller, decomposed), got %d: %+v", len(outs), outs)
	}
	row1, row2 := realPub(t, 21), realPub(t, 22)
	want := []splitOut{
		{Recipient: row1, Amount: 1}, {Recipient: row1, Amount: 32},
		{Recipient: row2, Amount: 1}, {Recipient: row2, Amount: 32},
		{Recipient: au.SellerWallet, Amount: 2}, {Recipient: au.SellerWallet, Amount: 32},
	}
	for i, w := range want {
		if !sameKey(outs[i].Recipient, w.Recipient) || outs[i].Amount != w.Amount {
			t.Fatalf("output %d = %+v, want %+v (all outputs: %+v)", i, outs[i], w, outs)
		}
	}
	var sum int64
	for _, o := range outs {
		sum += o.Amount
	}
	if sum != 100 {
		t.Fatalf("outputs must sum to the bid amount exactly: got %d", sum)
	}

	// the committed template matching this rule is admitted
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 100, "b0", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("the floored template must be admitted: %v", err)
	}

	// a template that reprices the seller's remainder is refused
	a2, m2, id2, _ := v4vCreateApp(t, rows)
	bob2 := newBidder(t)
	ev2, _ := v4vBid(t, a2, m2, bob2, id2, 100, "b1", func(tpl *sigAllSignedTemplate) {
		tpl.Outputs[4].Amount = 1 // the seller's 2-sat remainder part
	}, nil)
	err = a2.st.applyBid(ev2, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "reprices the committed split row") {
		t.Fatalf("a template that moves the seller's dust must be refused, got %v", err)
	}
}

// When the split allocates all 10000 bps and the floors sum to the whole bid,
// there is NO seller output: the remainder is zero. That is stated explicitly.
func TestV4VFullSplitLeavesNoSellerOutput(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 5000), splitRow("v4v", realPub(t, 22), 5000)}
	a, m, id, au := v4vCreateApp(t, rows)
	outs, err := splitSats(au.SellerWallet, au.V4VSplit, 200, 200, nil, 1, a.st.Params.Keys)
	if err != nil {
		t.Fatalf("split cannot be decomposed: %v", err)
	}
	// Each 100-sat share decomposes to 4+32+64: six outputs, all to the two
	// committed rows, and none to the seller (the remainder is zero).
	if len(outs) != 6 {
		t.Fatalf("a full 10000 bps split that divides evenly must have six denomination outputs (2 rows x 3), got %+v", outs)
	}
	row1, row2 := realPub(t, 21), realPub(t, 22)
	for i, o := range outs {
		if !sameKey(o.Recipient, row1) && !sameKey(o.Recipient, row2) {
			t.Fatalf("a full split must leave no seller output, got %+v", o)
		}
		if i < 3 && !sameKey(o.Recipient, row1) || i >= 3 && !sameKey(o.Recipient, row2) {
			t.Fatalf("output %d must belong to committed row %d: %+v", i, i/3, outs)
		}
	}
	if outs[0].Amount != 4 || outs[1].Amount != 32 || outs[2].Amount != 64 {
		t.Fatalf("100 sats must decompose to 4+32+64 ascending, got %+v", outs[:3])
	}
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "c0", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a full-split bid with no seller output must be admitted: %v", err)
	}
}

// --- no regression ----------------------------------------------------------

func TestV4VNoSplitBidStillWorks(t *testing.T) {
	a, m, id := liveApp(t)
	if len(a.st.Auctions[id].V4VSplit) != 0 {
		t.Fatal("fixture must have no committed split")
	}
	bob := newBidder(t)
	ev, _ := m.bidTx(t, a, bob, id, 150, "d0")
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a bid on a split-less auction must still be accepted: %v", err)
	}
}

// settlementOutputs is split-aware: with a committed split, output i must be
// locked to the committed row i's recipient, not the seller. We tamper the
// committed template (post-admission) so an output pays the seller where a v4v
// row belongs and prove the signing policy refuses to produce outputs for it.
func TestV4VSettleTemplateDestinationIsPerRow(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 5000)}
	a, m, id, au := v4vCreateApp(t, rows)
	a.st.Params.Keys["100"] = hex.EncodeToString(m.A.SerializeCompressed())
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 200, "e0", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("split bid must be admitted: %v", err)
	}
	au.Status, au.Winner = "closed", ev.ID
	a.st.Bids[ev.ID].Status = "won"

	// Tamper row 0 (a v4v row) so the committed template pays the SELLER.
	tpl := &a.st.Bids[ev.ID].OutcomeTemplates.Settle
	tpl.Outputs[0].Secret = p2pkOut(au.SellerWallet, fmt.Sprintf("%064x", 0x9001))
	if _, _, err := a.st.settlementOutputs(a.st.Bids[ev.ID], "settle"); err == nil || !strings.Contains(err.Error(), "not locked to the committed destination") {
		t.Fatalf("a split template that pays the seller where a v4v row belongs must be refused by the destination check, got %v", err)
	}
}

// --- lightning rows (custodial Lightning destination, spec §6) --------------

// lightningRow builds a create-payload `lightning` row with a deterministic x-only
// identity derived from its destination, so call sites that do not care about the
// identity stay short. The identity is the recipient's 64-hex x-only pubkey; the
// row carries no compressed P2PK key and its share is never a template output.
func lightningRow(destination string, bps int64) SplitRow {
	return lightningRowWith(templateNonce("lightning-identity:"+destination, 0), destination, bps)
}

// lightningRowWith builds a `lightning` row with an explicit x-only identity.
func lightningRowWith(identity, destination string, bps int64) SplitRow {
	return SplitRow{Role: "lightning", RecipientPubkey: identity, Destination: destination,
		AllocationBps: json.Number(strconv.FormatInt(bps, 10))}
}

// A lightning row is admitted at create, stored with its x-only identity and its
// destination, and ordered after every validator/v4v row. The identity is in the
// committed JSON the receipt's authorship check reads.
func TestV4VLightningRowAdmittedAtCreate(t *testing.T) {
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MinWindowSec: 60, MaxWindowSec: 900, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	identity := realPub(t, 22)[2:] // the x-coordinate, no 02/03 prefix
	c := baseCreate()
	// deliberately lightning before validator: the committed order is canonicalised.
	c.V4VSplit = []SplitRow{lightningRowWith(identity, "seller@example.com", 2000), splitRow("validator", realPub(t, 21), 500)}
	ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	if err := s.applyCreate(ev, tNow, 1, true); err != nil {
		t.Fatalf("a create with a lightning row was refused: %v", err)
	}
	au := s.Auctions[coordOf(ev.Pubkey, "v4v-lot")]
	if au == nil || len(au.V4VSplit) != 2 {
		t.Fatalf("lightning split not stored: %+v", au)
	}
	if au.V4VSplit[0].Role != "validator" || au.V4VSplit[1].Role != "lightning" {
		t.Fatalf("canonical order must be validator < v4v < lightning: %+v", au.V4VSplit)
	}
	got := au.V4VSplit[1]
	if got.RecipientPubkey != identity || got.Destination != "seller@example.com" {
		t.Fatalf("a lightning row must store the x-only identity and the destination: %+v", got)
	}
	// The committed row JSON must carry the identity: the 1454 receipt binds to it.
	committed, err := json.Marshal(au)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(committed), `"recipientPubkey":"`+identity+`"`) {
		t.Fatalf("the committed row JSON must carry the x-only identity %q: %s", identity, committed)
	}
}

// Every malformed lightning row is refused by its own name, and an unknown role
// (including a case variant of "lightning") is still refused.
func TestV4VLightningRowShapeRefusedByName(t *testing.T) {
	cases := map[string]struct {
		rows []SplitRow
		want string
	}{
		"no destination": {[]SplitRow{lightningRow("", 2000)}, "v4v_split_destination_missing"},
		"compressed P2PK key": {[]SplitRow{
			lightningRowWith(realPub(t, 21), "seller@example.com", 2000),
		}, "v4v_split_lightning_key_present"},
		"empty identity": {[]SplitRow{
			lightningRowWith("", "seller@example.com", 2000),
		}, "v4v_split_recipient_invalid"},
		"malformed identity": {[]SplitRow{
			lightningRowWith("abc123", "seller@example.com", 2000),
		}, "v4v_split_recipient_invalid"},
		"zero bps": {[]SplitRow{lightningRow("seller@example.com", 0)}, "v4v_split_bps_out_of_range"},
		"duplicate destination": {[]SplitRow{
			lightningRowWith(realPub(t, 30)[2:], "dup@example.com", 1000),
			lightningRowWith(realPub(t, 31)[2:], "dup@example.com", 1000),
		}, "v4v_split_duplicate_destination"},
		"duplicate lightning identity": {[]SplitRow{
			lightningRowWith(realPub(t, 32)[2:], "first@example.com", 1000),
			lightningRowWith(realPub(t, 32)[2:], "second@example.com", 1000),
		}, "v4v_split_duplicate_recipient"},
		"identity shared with a v4v row": {[]SplitRow{
			splitRow("v4v", realPub(t, 33), 1000),
			lightningRowWith(realPub(t, 33)[2:], "seller@example.com", 1000),
		}, "v4v_split_duplicate_recipient"},
		"unknown role": {[]SplitRow{{
			Role: "lightningz", Destination: "seller@example.com", AllocationBps: json.Number("2000"),
		}}, "v4v_split_role_unknown"},
		"case-sensitive role": {[]SplitRow{{
			Role: "Lightning", Destination: "seller@example.com", AllocationBps: json.Number("2000"),
		}}, "v4v_split_role_unknown"},
		"destination on a v4v row": {[]SplitRow{{
			Role: "v4v", RecipientPubkey: realPub(t, 21), Destination: "seller@example.com", AllocationBps: json.Number("2000"),
		}}, "v4v_split_destination_unexpected"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newState()
			s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
			seller := newBidder(t)
			c := baseCreate()
			c.V4VSplit = tc.rows
			ev := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
			err := s.applyCreate(ev, tNow, 1, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %s, got %v", tc.want, err)
			}
		})
	}
}

// A lightning row's share is never a settle output: it falls to the seller
// remainder, so the seller holds the sats and owes the destination off-chain.
func TestV4VLightningShareFallsToSellerRemainder(t *testing.T) {
	recipient := realPub(t, 21)
	rows := []SplitRow{splitRow("v4v", recipient, 3000), lightningRow("seller@example.com", 2000)}
	a, _, _, au := v4vCreateApp(t, rows)
	outs, err := splitSats(au.SellerWallet, au.V4VSplit, 100, 100, nil, 1, a.st.Params.Keys)
	if err != nil {
		t.Fatalf("split cannot be decomposed: %v", err)
	}
	var sellerTotal, v4vTotal, sum int64
	for _, o := range outs {
		sum += o.Amount
		switch {
		case sameKey(o.Recipient, au.SellerWallet):
			sellerTotal += o.Amount
		case sameKey(o.Recipient, recipient):
			v4vTotal += o.Amount
		default:
			t.Fatalf("a lightning row must never be an output recipient, got %+v", o)
		}
	}
	// v4v 30 sats; the seller's 70 is its own 50 remainder PLUS the lightning 20.
	if v4vTotal != 30 || sellerTotal != 70 || sum != 100 {
		t.Fatalf("the lightning share must reach the seller remainder: v4v=%d seller=%d sum=%d (outs %+v)", v4vTotal, sellerTotal, sum, outs)
	}
}

// A lightning row is excluded from the settle template: the committed outputs
// are the payable rows decomposed plus the seller remainder, asserted against an
// expectation computed here (not by re-running splitSats), and no output names
// the lightning destination.
func TestV4VLightningRowExcludedFromSettleTemplate(t *testing.T) {
	recipient := realPub(t, 21)
	rows := []SplitRow{splitRow("v4v", recipient, 3000), lightningRow("seller@example.com", 2000)}
	a, m, id, au := v4vCreateApp(t, rows)

	// 100 sats, computed independently: the v4v row takes 30 (2+4+8+16); the
	// seller's 70 (2+4+64) is its own 50 remainder PLUS the lightning 20. A
	// lightning output would be 8+32=40 and is absent.
	want := []splitOut{
		{Recipient: recipient, Amount: 2}, {Recipient: recipient, Amount: 4},
		{Recipient: recipient, Amount: 8}, {Recipient: recipient, Amount: 16},
		{Recipient: au.SellerWallet, Amount: 2}, {Recipient: au.SellerWallet, Amount: 4},
		{Recipient: au.SellerWallet, Amount: 64},
	}

	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 100, "f0", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a bid whose template omits the lightning row must be admitted: %v", err)
	}
	stored := a.st.Bids[ev.ID].OutcomeTemplates.Settle.Outputs
	if len(stored) != len(want) {
		t.Fatalf("want %d settled outputs, got %d", len(want), len(stored))
	}
	for i, out := range stored {
		r, err := sigAllOutputRecipient(out.Secret)
		if err != nil {
			t.Fatalf("output %d: %v", i, err)
		}
		if !sameKey(r, want[i].Recipient) || out.Amount != want[i].Amount {
			t.Fatalf("settled output %d = {%s %d}, want {%s %d}", i, r, out.Amount, want[i].Recipient, want[i].Amount)
		}
		// Nothing may name the custodial destination: it is not a payout key.
		if strings.Contains(out.Secret, "seller@example.com") {
			t.Fatalf("settled output %d carries the lightning destination in its secret: %s", i, out.Secret)
		}
	}
}

// A lightning share that rounds to 0 sats does not refuse the bid: it is not an
// output, so it cannot strand escrow and the loss guard skips it.
func TestV4VLightningZeroShareDoesNotTripLossGuard(t *testing.T) {
	// 50 bps of a 100-sat bid floors to 0 sats -- the case the loss guard would
	// refuse for a payable row.
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 3000), lightningRow("seller@example.com", 50)}
	a, m, id, au := v4vCreateApp(t, rows)
	if len(au.V4VSplit) != 2 || 100*au.V4VSplit[1].AllocationBps/v4vTotalBps != 0 {
		t.Fatalf("fixture must carry a lightning row that rounds to 0 sats: %+v", au.V4VSplit)
	}
	bob := newBidder(t)
	ev, _ := v4vBid(t, a, m, bob, id, 100, "f3", nil, nil)
	if err := a.st.applyBid(ev, tNow, 11, true, true); err != nil {
		t.Fatalf("a 0-sat lightning share must not trip the loss guard: %v", err)
	}
}

// A settle template with an extra output is refused by the output-set length
// check -- the generic case, with an uncommitted recipient.
func TestV4VSettleTemplateExtraOutputRefused(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 3000), lightningRow("seller@example.com", 2000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	attacker := realPub(t, 99)
	ev, _ := v4vBid(t, a, m, bob, id, 100, "f1", func(tpl *sigAllSignedTemplate) {
		// keep the sum at 100 by taking a sat from the seller remainder output
		tpl.Outputs = append(tpl.Outputs, mkOut(attacker, 1, 60, m.id, "f1"))
		tpl.Outputs[len(tpl.Outputs)-2].Amount -= 1
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "adds an output that is not in the committed v4v split") {
		t.Fatalf("want a template that adds an output refused, got %v", err)
	}
}

// The case that matters for a lightning row: a template that pays the custodial
// share on-chain -- the row's 20 sats as outputs "locked to the destination" --
// is refused, because the chain's output set has no lightning entry at all.
func TestV4VSettleTemplatePayingLightningShareOnChainRefused(t *testing.T) {
	rows := []SplitRow{splitRow("v4v", realPub(t, 21), 3000), lightningRow("seller@example.com", 2000)}
	a, m, id, _ := v4vCreateApp(t, rows)
	bob := newBidder(t)
	// A key standing in for the destination (a lightning row has no P2PK key).
	standIn := realPub(t, 98)
	ev, _ := v4vBid(t, a, m, bob, id, 100, "f2", func(tpl *sigAllSignedTemplate) {
		// The lightning row's 20 sats, decomposed (16+4), appended as payable
		// outputs: a template that turns the obligation into a payout.
		tpl.Outputs = append(tpl.Outputs,
			mkOut(standIn, 16, 70, m.id, "f2"),
			mkOut(standIn, 4, 71, m.id, "f2"))
	}, nil)
	err := a.st.applyBid(ev, tNow, 11, true, true)
	if err == nil || !strings.Contains(err.Error(), "adds an output that is not in the committed v4v split") {
		t.Fatalf("want paying a lightning share on-chain refused, got %v", err)
	}
}

// The canonical order is TOTAL: two lightning rows canonicalise identically in
// either input order, and a supersession that only reorders them is not an
// immutable change (the documented "a cosmetic reorder is not a change").
func TestV4VLightningCanonicalOrderIsTotal(t *testing.T) {
	idA, idB := realPub(t, 42)[2:], realPub(t, 43)[2:]
	forward := []SplitRow{lightningRowWith(idA, "alpha@example.com", 1000), lightningRowWith(idB, "beta@example.com", 500)}
	reversed := []SplitRow{lightningRowWith(idB, "beta@example.com", 500), lightningRowWith(idA, "alpha@example.com", 1000)}

	canonical, err := validateV4VSplit(forward)
	if err != nil {
		t.Fatalf("forward split refused: %v", err)
	}
	other, err := validateV4VSplit(reversed)
	if err != nil {
		t.Fatalf("reversed split refused: %v", err)
	}
	if !splitEqual(canonical, other) {
		t.Fatalf("the canonical split must not depend on input order: %+v vs %+v", canonical, other)
	}
	// The identity is the tie-break now that a lightning row carries one, so the
	// canonical order is ascending x-only identity regardless of input order.
	if canonical[0].RecipientPubkey >= canonical[1].RecipientPubkey {
		t.Fatalf("lightning rows must sort by ascending x-only identity: %+v", canonical)
	}

	// A supersession that only reorders the rows is accepted, not refused as
	// immutable_field_changed V4VSplit.
	s := newState()
	s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MinWindowSec: 60, MaxWindowSec: 900, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
	seller := newBidder(t)
	c := baseCreate()
	c.V4VSplit = forward
	root := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
	if err := s.applyCreate(root, tNow, 1, true); err != nil {
		t.Fatalf("fixture root create refused: %v", err)
	}
	au := s.Auctions[coordOf(root.Pubkey, "v4v-lot")]
	c2 := baseCreate()
	c2.V4VSplit = reversed
	ev := createWithTags(t, seller.sk, string(must(json.Marshal(c2))), tNow+20,
		[][]string{{"e", au.RootID}})
	if err := s.applyCreate(ev, tNow+20, 3, true); err != nil {
		t.Fatalf("a supersession that only reorders lightning rows must be accepted: %v", err)
	}
}

// The destination AND the x-only identity are part of the immutable split: a
// supersession that changes either is refused by name and the stored row is
// left untouched.
func TestV4VLightningRowImmutable(t *testing.T) {
	identity := realPub(t, 40)[2:]
	cases := map[string]SplitRow{
		"destination changed": lightningRowWith(identity, "second@example.com", 2000),
		"identity changed":    lightningRowWith(realPub(t, 41)[2:], "first@example.com", 2000),
	}
	for name, mutated := range cases {
		t.Run(name, func(t *testing.T) {
			s := newState()
			s.Params = Params{MinDurationSec: 20, MaxDurationSec: 259200, MinWindowSec: 60, MaxWindowSec: 900, MintURL: testMintAddr, KeysetID: testKeysetID, Keys: testKeysetKeys()}
			seller := newBidder(t)
			c := baseCreate()
			c.V4VSplit = []SplitRow{lightningRowWith(identity, "first@example.com", 2000)}
			root := createWithD(t, seller.sk, string(must(json.Marshal(c))), tNow)
			if err := s.applyCreate(root, tNow, 1, true); err != nil {
				t.Fatalf("fixture root create refused: %v", err)
			}
			coord := coordOf(root.Pubkey, "v4v-lot")
			au := s.Auctions[coord]
			if au == nil || len(au.V4VSplit) != 1 ||
				au.V4VSplit[0].RecipientPubkey != identity || au.V4VSplit[0].Destination != "first@example.com" {
				t.Fatalf("fixture split wrong: %+v", au)
			}

			// A supersession for the same (seller, d) that changes ONLY one field
			// is refused by name; everything else is identical.
			c2 := baseCreate()
			c2.V4VSplit = []SplitRow{mutated}
			ev := createWithTags(t, seller.sk, string(must(json.Marshal(c2))), tNow+20,
				[][]string{{"e", au.RootID}})
			err := s.applyCreate(ev, tNow+20, 3, true)
			if err == nil || err.Error() != "immutable_field_changed V4VSplit" {
				t.Fatalf("want immutable_field_changed V4VSplit, got %v", err)
			}
			got := s.Auctions[coord].V4VSplit[0]
			if got.RecipientPubkey != identity || got.Destination != "first@example.com" {
				t.Fatalf("the stored row must be untouched, got %+v", got)
			}
		})
	}
}
