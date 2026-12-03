package main

// v0.4.0 tests (ADR 0007 and ADR 0003 §1, §4): late bids are recorded as
// void and refundable at once; the app hash ignores height and time; close
// txs; the ledger archive; pruning; the client view's voids.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	abci "github.com/cometbft/cometbft/abci/types"
)

type testMint struct {
	k  btcec.ModNScalar
	A  *btcec.PublicKey
	id string
}

func newTestMint(t *testing.T) *testMint {
	var m testMint
	m.k.SetByteSlice(randBytes(t))
	m.A = mulG(&m.k)
	m.id = "00testkeyset0001"
	return &m
}

func randBytes(t *testing.T) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func scalarHex(s *btcec.ModNScalar) string { b := s.Bytes(); return hex.EncodeToString(b[:]) }

// sign issues one proof for secret with a NUT-12 DLEQ proof.
func (m *testMint) sign(t *testing.T, amount int64, secret string) Proof {
	Y, err := hashToCurve([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	var r, p btcec.ModNScalar
	r.SetByteSlice(randBytes(t))
	p.SetByteSlice(randBytes(t))
	C := mul(&m.k, Y)
	Bb := add(Y, mulG(&r))
	Cb := mul(&m.k, Bb)
	e32 := hashE(mulG(&p), mul(&p, Bb), m.A, Cb)
	var e, s btcec.ModNScalar
	e.SetBytes(&e32)
	s.Mul2(&e, &m.k).Add(&p)
	return Proof{ID: m.id, Amount: amount, Secret: secret, C: hex.EncodeToString(C.SerializeCompressed()),
		DLEQ: &DLEQ{E: scalarHex(&e), S: scalarHex(&s), R: scalarHex(&r)}}
}

// lockForSigAll builds the canonical 2-of-2 [bidder, committee] SIG_ALL lock
// (spec §1): data = the bidder's wallet key, pubkeys = [committee], n_sigs = 2,
// refund = the bidder alone, SIG_ALL, and exactly five tags in canonical order.
// The nonce is a full 32 bytes (64 hex chars), as the strict parser requires.
func lockForSigAll(committee, wallet string, locktime int64, nonce string) string {
	n := nonce
	if len(n) > 64 {
		n = n[:64]
	}
	if len(n) < 64 {
		n = n + strings.Repeat("0", 64-len(n))
	}
	return fmt.Sprintf(`["P2PK",{"nonce":"%s","data":"%s","tags":[["locktime","%d"],["pubkeys","%s"],["n_sigs","2"],["refund","%s"],["sigflag","SIG_ALL"]]}]`,
		n, wallet, locktime, committee, wallet)
}

// lockFor builds the OLD 1-of-1 lock (group key alone, n_sigs=1) so a test can
// prove it is refused by name under the 2-of-2 rule.
func lockFor(group, wallet string, locktime int64, nonce string) string {
	return fmt.Sprintf(`["P2PK",{"nonce":"%s","data":"%s","tags":[["locktime","%d"],["refund","%s"],["sigflag","SIG_ALL"]]}]`, nonce, group, locktime, wallet)
}

// p2pkOut is one plain P2PK output secret locked to recipient (SIG_INPUTS).
func p2pkOut(recipient, nonce string) string {
	return fmt.Sprintf(`["P2PK",{"nonce":"%s","data":"%s","tags":[["sigflag","SIG_INPUTS"]]}]`, nonce, recipient)
}

// templateNonce derives a 64-character lowercase-hex nonce (the strict outcome
// template's canonical form) from a caller tag and output index, keeping each
// output distinct without ever emitting a non-hex character.
func templateNonce(tag string, i int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", tag, i)))
	return hex.EncodeToString(h[:])
}

// templates builds the bidder's two pre-signed outcome templates for proofs:
// settle -> sellerKey, refund -> the bidder's own wallet key. One output per
// input, same amounts, same keyset (spec §1.2). The bidder signs each
// template's layout-B digest with the wallet spend key it locked to.
func (m *testMint) templates(t *testing.T, b bidder, sellerKey string, proofs []Proof, tag string) *sigAllOutcomeTemplates {
	t.Helper()
	build := func(recipient string) sigAllSignedTemplate {
		var inputs []sigAllTemplateInput
		var outputs []sigAllTemplateOutput
		for i, p := range proofs {
			inputs = append(inputs, sigAllTemplateInput{Amount: p.Amount, ID: p.ID, Secret: p.Secret, C: p.C})
			outputs = append(outputs, sigAllTemplateOutput{Amount: p.Amount, ID: p.ID,
				Secret: p2pkOut(recipient, templateNonce(tag, 0x2000+i+1)),
				R:      fmt.Sprintf("%064x", 0x100000+i+1)})
		}
		tpl := sigAllSignedTemplate{Inputs: inputs, Outputs: outputs}
		digest, err := sigAllTemplateDigest(tpl)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := schnorr.Sign(b.walletSk, mustHex(digest))
		if err != nil {
			t.Fatal(err)
		}
		tpl.Digest, tpl.BidderSignature = digest, hex.EncodeToString(sig.Serialize())
		return tpl
	}
	return &sigAllOutcomeTemplates{Settle: build(sellerKey), Refund: build(b.wallet)}
}

type bidder struct {
	sk       *btcec.PrivateKey
	pub      string // x-only nostr key
	wallet   string // compressed wallet key
	walletSk *btcec.PrivateKey
}

func newBidder(t *testing.T) bidder {
	sk, _ := btcec.NewPrivateKey()
	w, _ := btcec.NewPrivateKey()
	return bidder{sk: sk, pub: hex.EncodeToString(schnorr.SerializePubKey(sk.PubKey())), wallet: hex.EncodeToString(w.PubKey().SerializeCompressed()), walletSk: w}
}

func signEvent(t *testing.T, sk *btcec.PrivateKey, kind int, content string, at int64) *Event {
	return signEventTags(t, sk, kind, content, at, [][]string{})
}

// signEventTags signs an event with explicit tags (NIP-01 id over the
// canonical serialisation).
func signEventTags(t *testing.T, sk *btcec.PrivateKey, kind int, content string, at int64, tags [][]string) *Event {
	t.Helper()
	if tags == nil {
		tags = [][]string{}
	}
	ev := &Event{Pubkey: hex.EncodeToString(schnorr.SerializePubKey(sk.PubKey())), CreatedAt: at, Kind: kind, Tags: tags, Content: content}
	h := sha256.Sum256([]byte(ev.Serialize()))
	ev.ID = hex.EncodeToString(h[:])
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		t.Fatal(err)
	}
	ev.Sig = hex.EncodeToString(sig.Serialize())
	return ev
}

const tNow = int64(1_800_000_000)

// testMintAddr is the mint URL the test fixtures commit in Params and name in
// every root create: applyCreate accepts a root create only if it names exactly
// the mint the chain trusts (Params.MintURL), so both sides must agree.  It is
// the same address node.go defaults to.
const testMintAddr = "http://127.0.0.1:3338"

// liveApp: one open fixed-time lot (start 100, +10) ending at tNow+100.
//
// The lot is created through a real 1440 create event, so it is stored under
// its (seller, d) coordinate with a genuine auction_root_event_id — the id it
// returns is that root id, and bids bind to it.
func liveApp(t *testing.T) (*App, *testMint, string) {
	a, m, id, _ := liveAppSeller(t)
	return a, m, id
}

// liveAppSeller is liveApp plus the lot's OWN seller bidder, so a test can sign
// an event as the seller (whose key liveApp otherwise keeps to itself).
func liveAppSeller(t *testing.T) (*App, *testMint, string, bidder) {
	m := newTestMint(t)
	group := hex.EncodeToString(mulG(new(btcec.ModNScalar).SetInt(7)).SerializeCompressed())
	a := NewApp()
	a.st.Params = Params{KeysetID: m.id, Keys: map[string]string{}, GroupKey: group, MaxProofs: 64,
		MinWindowSec: 60, MaxWindowSec: 900, SettlementSafetySec: 900, BidToConsensusLatencySec: 15,
		MinDurationSec: 20, MaxDurationSec: 100000, MintURL: testMintAddr}
	for _, amt := range []int64{1, 2, 4, 8, 16, 32, 64, 128, 256, 512} {
		a.st.Params.Keys[fmt.Sprint(amt)] = hex.EncodeToString(m.A.SerializeCompressed())
	}
	a.st.Height, a.st.Time = 10, tNow
	seller := newBidder(t)
	c := CreateContent{Title: "lot", StartPrice: 100, MinIncrement: 10, DurationSec: 100, SellerWallet: seller.wallet, Mode: "fixed", MintURL: testMintAddr}
	b, _ := json.Marshal(c)
	root := signEventTags(t, seller.sk, KindCreate, string(b), tNow, [][]string{{"d", "lot-42"}})
	if err := a.st.applyCreate(root, tNow, 10, true); err != nil {
		t.Fatal(err)
	}
	// The returned id is the auction's coordinate a = 1440:<seller>:<d> — the
	// key it is stored under and what bids carry in their content. Its root
	// event id (what a bid binds to via e) is au.RootID.
	return a, m, coordOf(seller.pub, "lot-42"), seller
}

// sellerWallet is the committed seller payout key of the liveApp lot, so a
// test can build a valid settle template against it.
func sellerWallet(t *testing.T) string {
	t.Helper()
	sk, _ := btcec.PrivKeyFromBytes(append(make([]byte, 31), 9))
	return hex.EncodeToString(sk.PubKey().SerializeCompressed())
}

// bidTx builds a signed 2-of-2 bid: proofs locked to the committee key (as the
// bidder), plus the bidder's pre-signed settle and refund templates.
func (m *testMint) bidTx(t *testing.T, a *App, b bidder, auction string, amount int64, nonce string) (*Event, []byte) {
	var proofs []Proof
	au := a.st.byRoot(auction)
	if au == nil {
		au = a.st.Auctions[auction] // some tests name the auction by its coordinate
	}
	takesLead := a.st.takesLead(au, b.pub)
	extends := a.st.bidExtends(au, a.st.Time, takesLead)
	lt := a.st.minLocktime(au, a.st.Time, extends)
	left, i := amount, 0
	for d := int64(512); d >= 1; d /= 2 {
		for left >= d {
			proofs = append(proofs, m.sign(t, d, lockForSigAll(a.st.Params.GroupKey, b.wallet, lt, fmt.Sprintf("%s%02d", nonce, i))))
			left -= d
			i++
		}
	}
	c, _ := json.Marshal(BidContent{Auction: au.ID, Amount: amount, Wallet: b.wallet, Name: "t", Proofs: proofs,
		OutcomeTemplates: m.templates(t, b, au.SellerWallet, proofs, nonce)})
	// every bid binds to the auction root: e = auction_root_event_id, plus our
	// own coordinate a = 1440:<seller>:<d>.
	ev := signEventTags(t, b.sk, KindBid, string(c), tNow, [][]string{{"e", au.RootID}, {"a", au.ID}})
	tx, _ := json.Marshal(ev)
	return ev, tx
}

func finalize(t *testing.T, a *App, h, at int64, txs ...[]byte) *abci.FinalizeBlockResponse {
	t.Helper()
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{Height: h, Time: time.Unix(at, 0), Txs: txs})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Commit(context.Background(), &abci.CommitRequest{}); err != nil {
		t.Fatal(err)
	}
	return res
}

// The void path covers both a genuine RACE and a bid that is late ON ARRIVAL:
// a below-floor bid is admitted at CheckTx (see
// TestBelowFloorBidIsAdmittedThenVoidAtDelivery) and committed as a refundable
// void at delivery, exactly like one that was good when it entered the mempool
// and was overtaken before its block.
func TestLateBidIsVoidAndRefundable(t *testing.T) {
	a, m, id := liveApp(t)
	alice, bob := newBidder(t), newBidder(t)
	ev1, tx1 := m.bidTx(t, a, alice, id, 200, "aa")
	ev2, tx2 := m.bidTx(t, a, bob, id, 150, "bb") // below 200+4 once Alice commits (2% of 200)

	// Both clear admission BEFORE either block lands: Bob's 150 beats the
	// opening price (100), so this is a legitimate race, not a late bid.
	ck, _ := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2})
	if ck.Code != 0 || ck.Log != "" {
		t.Fatalf("the racer must pass admission: %d %q", ck.Code, ck.Log)
	}
	ck, _ = a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx1})
	if ck.Code != 0 || ck.Log != "" {
		t.Fatalf("good bid: %d %q", ck.Code, ck.Log)
	}
	// One block, in this order: Alice's leg sets the floor at 204, then Bob's is
	// decided against it and is void, refundable now.
	res := finalize(t, a, 11, tNow+1, tx1, tx2)
	if r := res.TxResults[0]; r.Code != 0 {
		t.Fatalf("bid 1: %v", r.Log)
	}
	if r := res.TxResults[1]; r.Code != 0 || !strings.HasPrefix(r.Log, "void: bid must add at least 204") {
		t.Fatalf("the overtaken bid must be void at delivery: %d %q", r.Code, r.Log)
	}
	au, b := a.st.Auctions[id], a.st.Bids[ev2.ID]
	if b == nil || b.Status != "void" || au.HighBid != ev1.ID || len(au.Bids) != 1 || len(au.Voids) != 1 {
		t.Fatalf("void not recorded right: %+v %+v", b, au)
	}
	for _, p := range b.Proofs {
		y, _ := proofY(p.Secret)
		if a.st.UsedY[y] != ev2.ID {
			t.Fatal("a void bid's proofs must be marked used")
		}
	}
	// The client-facing half: the committed void also appends a Rejection
	// naming the overtaken bid and its verbatim reason, which the publisher
	// turns into a kind-1450 fact.
	var rej *Rejection
	for i := range a.st.Rejections {
		if a.st.Rejections[i].Event == ev2.ID {
			rej = &a.st.Rejections[i]
		}
	}
	if rej == nil || rej.Kind != KindBid || rej.Height != 11 ||
		rej.Reason != "bid must add at least 204 sats: your position would reach 150, the floor is 204" {
		t.Fatalf("the void must append the verbatim rejection: %+v", rej)
	}
	// the escrow can be refunded now: policy passes on the committed refund
	// template (the bid is void, so a refund is due).
	if _, code, err := releasePolicy(a, SignReq{Bid: ev2.ID, Outcome: "refund"}); code != 200 {
		t.Fatalf("void refund must be allowed by policy, got %d %v", code, err)
	}
	if _, code, _ := releasePolicy(a, SignReq{Bid: ev1.ID, Outcome: "refund"}); code != 409 {
		t.Fatal("the leading bid must not be refundable")
	}
	// the same proofs cannot be bid again
	ck, _ = a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx2})
	if ck.Code == 0 {
		t.Fatal("a replayed void bid must be refused")
	}
	// the bidder's own view shows it; nobody else's does
	v := clientView(a.st, map[string]bool{bob.pub: true}, 5)
	if v.Bids[ev2.ID] == nil || v.Bids[ev2.ID].Status != "void" {
		t.Fatal("the bidder's view must include their void bid")
	}
	if clientView(a.st, map[string]bool{alice.pub: true}, 5).Bids[ev2.ID] != nil {
		t.Fatal("someone else's void bid must not be in the view")
	}
}

func TestBadEscrowIsRejectedNotVoid(t *testing.T) {
	a, m, id := liveApp(t)
	bob := newBidder(t)
	ev, _ := m.bidTx(t, a, bob, id, 150, "cc")
	var c BidContent
	json.Unmarshal([]byte(ev.Content), &c)
	c.Proofs[0].DLEQ.E = strings.Repeat("11", 32) // forged
	c.Amount = 50                                 // and too low
	err := a.st.applyBid(&Event{ID: hx(99), Pubkey: bob.pub, Content: string(must(json.Marshal(c)))}, tNow, 11, true, true)
	var late *lateBid
	if err == nil || errors.As(err, &late) {
		t.Fatalf("a bad escrow must be refused outright, got %v", err)
	}
	if len(a.st.UsedY) != 0 || len(a.st.Bids) != 0 {
		t.Fatal("a refused bid must leave no trace")
	}
}

func TestLateAfterEndIsVoid(t *testing.T) {
	a, m, id := liveApp(t)
	bob := newBidder(t)
	ev, tx := m.bidTx(t, a, bob, id, 150, "dd")
	res := finalize(t, a, 11, tNow+101, tx) // the block closes the lot first
	if a.st.Auctions[id].Status != "closed" || !strings.HasPrefix(res.TxResults[0].Log, "void: auction closed") {
		t.Fatalf("bid after the end must be void: %q", res.TxResults[0].Log)
	}
	// The committed void also appends a Rejection naming the bid and its reason.
	var rej *Rejection
	for i := range a.st.Rejections {
		if a.st.Rejections[i].Event == ev.ID {
			rej = &a.st.Rejections[i]
		}
	}
	if rej == nil || rej.Kind != KindBid || rej.Height != 11 || rej.Reason != "auction closed" {
		t.Fatalf("the void must append the verbatim rejection: %+v", rej)
	}
}

func TestVoidCap(t *testing.T) {
	a, m, id := liveApp(t)
	a.st.Auctions[id].Voids = make([]string, maxVoids)
	bob := newBidder(t)
	ev, _ := m.bidTx(t, a, bob, id, 50, "ee")
	err := a.st.applyBid(ev, tNow, 11, true, true)
	var late *lateBid
	if err == nil || errors.As(err, &late) {
		t.Fatalf("past the cap a late bid is refused: %v", err)
	}
}

func TestEmptyBlocksKeepAppHash(t *testing.T) {
	a, _, _ := liveApp(t)
	h1 := finalize(t, a, 11, tNow+1).AppHash
	h2 := finalize(t, a, 12, tNow+30).AppHash
	if !bytes.Equal(h1, h2) {
		t.Fatal("an empty block must not change the app hash (else CometBFT makes a proof block every time)")
	}
	var pub struct{ Height, Time int64 }
	json.Unmarshal(a.Snapshot(), &pub)
	if pub.Height != 12 || pub.Time != tNow+30 {
		t.Fatalf("published state must carry height/time: %+v", pub)
	}
	if !bytes.HasPrefix(a.committed, []byte(canonPrefix)) {
		t.Fatal("canonical bytes must start with zero height/time")
	}
	if got := sha256.Sum256(a.committed); !bytes.Equal(got[:], h2) {
		t.Fatal("app hash must be sha256 of the canonical bytes")
	}
}

func TestCloseTx(t *testing.T) {
	a, _, id := liveApp(t)
	au := a.st.Auctions[id]
	// The close tx names the auction by its stable ROOT id (64-char hex), not
	// by the coordinate: parseClose requires a 64-char hex auction id, and
	// checkClose resolves it with byRoot, so an edit can never orphan it.
	root := au.RootID
	tx := makeClose(root, au.EndAt, tNow+100)
	c, ok := parseClose(tx)
	if !ok || c.Auction != root || c.EndAt != au.EndAt {
		t.Fatal("close tx round trip")
	}
	for name, bad := range map[string][]byte{
		"short id": []byte("close:abc:1:1"), "extra": append(append([]byte{}, tx...), ":1"...), "upper": []byte(strings.ToUpper(string(tx))),
		"not a number": []byte("close:" + root + ":x:1"),
	} {
		if _, ok := parseClose(bad); ok {
			t.Errorf("%s: parsed", name)
		}
	}
	if r := a.checkClose(c, au.EndAt-1); r.Code == 0 {
		t.Fatal("close before EndAt must be refused")
	}
	if r := a.checkClose(c, au.EndAt+60); r.Code == 0 {
		t.Fatal("a stale close must be refused")
	}
	if r := a.checkClose(&closeTx{root, au.EndAt + 5, tNow + 200}, tNow+200); r.Code == 0 {
		t.Fatal("a close for another EndAt must be refused")
	}
	if r := a.checkClose(c, au.EndAt); r.Code != 0 {
		t.Fatalf("a due close must pass: %s", r.Log)
	}
	res := finalize(t, a, 11, au.EndAt, tx)
	if res.TxResults[0].Code != 0 || au.Status != "closed" {
		t.Fatal("the block carrying a close tx closes the lot")
	}
	if r := a.checkClose(c, au.EndAt+1); r.Code == 0 {
		t.Fatal("close for a closed lot must be refused")
	}
	if a.st.TxCount != 0 {
		t.Fatal("close txs are not counted as bids/creates")
	}
}

func TestLedgerArchiveAndRetain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "ledger.jsonl")
	a, m, id := liveApp(t)
	var err error
	a.ledger, err = openLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	a.snap = &snapshotter{dir: filepath.Join(dir, "snap"), every: 0}
	a.retain = 5
	alice, bob := newBidder(t), newBidder(t)
	_, tx1 := m.bidTx(t, a, alice, id, 200, "f1")
	_, tx2 := m.bidTx(t, a, bob, id, 150, "f2")
	finalize(t, a, 11, tNow+1, tx1)
	finalize(t, a, 12, tNow+2) // empty: no line
	finalize(t, a, 13, tNow+3, tx2, []byte("junk"))
	a.ledger.close()

	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], `"result":"ok"`) || !strings.Contains(lines[1], `"result":"void"`) || !strings.Contains(lines[2], `"result":"rejected"`) {
		t.Fatalf("ledger:\n%s", b)
	}
	// a replay after restart does not duplicate; a torn tail is cut
	os.WriteFile(path, append(b, []byte(`{"height":14,"ti`)...), 0o600)
	l, err := openLedger(path)
	if err != nil || l.last != 13 {
		t.Fatalf("reopen: %v last %d", err, l.last)
	}
	l.append(13, []ledgerLine{{Height: 13, Result: "ok"}})
	l.append(14, []ledgerLine{{Height: 14, Result: "ok"}})
	l.close()
	b2, _ := os.ReadFile(path)
	if n := strings.Count(string(b2), "\n"); n != 4 || strings.Contains(string(b2), `"ti`+"\n") {
		t.Fatalf("after replay want 4 whole lines, got %d:\n%s", n, b2)
	}

	// pruning keeps retain blocks below the newest snapshot
	a.ledger = nil
	a.snap.last = 3
	if r, _ := a.Commit(context.Background(), &abci.CommitRequest{}); r.RetainHeight != 0 {
		t.Fatal("no pruning before the first snapshot clears the window")
	}
	a.snap.last = 20
	if r, _ := a.Commit(context.Background(), &abci.CommitRequest{}); r.RetainHeight != 15 {
		t.Fatalf("retain height %d, want 15", r.RetainHeight)
	}
	a.retain = 0
	if r, _ := a.Commit(context.Background(), &abci.CommitRequest{}); r.RetainHeight != 0 {
		t.Fatal("-retain-blocks 0 keeps everything")
	}
}

func TestSnapshotFormat2RestoresTime(t *testing.T) {
	dir := t.TempDir()
	a, _, _ := liveApp(t)
	a.snap = &snapshotter{dir: dir}
	finalize(t, a, 11, tNow+5)
	h, tt, hash, raw := a.committedSnapshot()
	if err := a.snap.write(h, tt, hash, raw); err != nil {
		t.Fatal(err)
	}
	s, err := loadSnapshot(dir, func(int64) ([]byte, bool, error) { return hash, true, nil })
	if err != nil || s.height != 11 || s.time != tNow+5 || s.state.Time != tNow+5 {
		t.Fatalf("restore: %v %+v", err, s)
	}
	b := NewApp()
	b.restore(s)
	if !bytes.Equal(b.Snapshot(), a.Snapshot()) {
		t.Fatal("restored published state differs")
	}
	if x, y := finalize(t, a, 12, tNow+9).AppHash, finalize(t, b, 12, tNow+9).AppHash; !bytes.Equal(x, y) {
		t.Fatal("restored app diverges")
	}
}
