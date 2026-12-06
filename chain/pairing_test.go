package main

// The pairing layer (kinds 1457/1458/1459): a first validator announces it is
// available, a second asks to be linked, and the first accepts.  These tests are
// written BEFORE chain/pairing.go exists, so the first run fails to COMPILE --
// that is stated plainly in the report and is not behavioural evidence.  The
// behavioural evidence is the run after the implementation, plus the mutation
// probe recorded in the report: deleting the signer-binding check makes
// TestPairAnnounceNamingAnotherRosterKeyIsRefusedByName,
// TestPairRequestNamingAnotherRosterKeyIsRefusedByName and
// TestPairAcceptNamingAnotherRosterKeyIsRefusedByName fail by name.
//
// THE DEFECT THIS FILE EXISTS TO CATCH is the programme's recurring one -- "a
// value the caller chooses is treated as authority" -- five instances so far
// (Item 2 request id, Item 3 SignReq.Cohort, Item 4 (c Cohort), Item 5
// roster_pubkey).  The sixth would be a pairing event whose content names
// somebody else's roster key.  Every test below that ends in
// "RefusedByName" is a hand-crafted event: the builder cannot produce the
// mismatch, so the parser is the only thing that can refuse it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// pairFixture is one validator's pairing identity plus a second key that is
// used ONLY to forge a content field in the mismatch tests.
type pairFixture struct {
	sk      *btcec.PrivateKey
	roster  string
	otherSk *btcec.PrivateKey
	other   string
	npub    string
	// fipsHex is npub in the WIRE form the content carries. The builders
	// convert; a hand-crafted content must use hex or the parser (rightly)
	// refuses it as malformed before it reaches the binding.
	fipsHex string
	// consensus is a 64-hex ed25519-style public key. The chain does not
	// validate the ed25519 point (unlike the secp256k1 FIPS key): it never signs
	// with it, it only carries it to Stage B, which writes it into a genesis.
	consensus string
	name      string
}

func newPairFixture(t *testing.T) *pairFixture {
	t.Helper()
	sk, roster := newNostrKey(t)
	otherSk, other := newNostrKey(t)
	npub := testNpub(t)
	fipsHex, err := fipsKeyHexFromNpub(npub)
	if err != nil {
		t.Fatalf("fips key hex: %v", err)
	}
	return &pairFixture{
		sk: sk, roster: roster, otherSk: otherSk, other: other,
		npub: npub, fipsHex: fipsHex, consensus: strings.Repeat("3c", 32), name: "validator-a",
	}
}

// announce is the happy path: built by the same builder the CLI uses.
func (f *pairFixture) announce(t *testing.T, at int64) (*PairAnnounce, Event) {
	t.Helper()
	ev, err := BuildPairAnnounceEvent(f.sk, f.npub, f.consensus, f.name, at)
	if err != nil {
		t.Fatalf("build pair announce: %v", err)
	}
	a, err := ParsePairAnnounce(ev)
	if err != nil {
		t.Fatalf("parse the announce we just built: %v", err)
	}
	return a, *ev
}

func (f *pairFixture) request(t *testing.T, respondsTo string, at int64) (*PairRequest, Event) {
	t.Helper()
	ev, err := BuildPairRequestEvent(f.sk, respondsTo, f.npub, f.consensus, f.name, at)
	if err != nil {
		t.Fatalf("build pair request: %v", err)
	}
	r, err := ParsePairRequest(ev)
	if err != nil {
		t.Fatalf("parse the request we just built: %v", err)
	}
	return r, *ev
}

func (f *pairFixture) accept(t *testing.T, requestID, genesisHash string, at int64) (*PairAccept, Event) {
	t.Helper()
	ev, err := BuildPairAcceptEvent(f.sk, requestID, genesisHash, at)
	if err != nil {
		t.Fatalf("build pair accept: %v", err)
	}
	a, err := ParsePairAccept(ev)
	if err != nil {
		t.Fatalf("parse the accept we just built: %v", err)
	}
	return a, *ev
}

// signedPairEvent signs ANY content under sk, bypassing the builders' field
// validation. That is the only way to reach the parser's refusals.
func signedPairEvent(t *testing.T, sk *btcec.PrivateKey, kind int, content any, at int64) *Event {
	t.Helper()
	body, err := json.Marshal(content)
	if err != nil {
		t.Fatalf("marshal pair content: %v", err)
	}
	ev, err := SignEvent(sk, kind, string(body), nil, at)
	if err != nil {
		t.Fatalf("sign pair event: %v", err)
	}
	return ev
}

// ---------------------------------------------------------------------------
// Acceptance 1: a signed announce is accepted and appears pending.

func TestPairSignedAnnounceIsAcceptedAndPending(t *testing.T) {
	f := newPairFixture(t)
	announce, ev := f.announce(t, tNow)

	// The observer a RUNNING VALIDATOR builds passes URL/Submitter/Logger only
	// (relayingest.go), so the pairing kinds must be in the DEFAULT store list.
	// Without that, A never sees B ask and the whole flow is dead on a live node.
	submitter := NewMemorySubmitter()
	observer, err := NewObserver(ObserverConfig{
		URL: "ws://pairs.example", Submitter: submitter, Logger: quietLogger(), IdleTimeout: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range PairKinds {
		if !containsKind(observer.config.StoreKinds, kind) {
			t.Fatalf("default StoreKinds = %v, want it to name pairing kind %d", observer.config.StoreKinds, kind)
		}
	}
	for _, kind := range JoinKinds {
		if !containsKind(observer.config.StoreKinds, kind) {
			t.Fatalf("default StoreKinds = %v, want the join kinds to stay", observer.config.StoreKinds)
		}
	}
	// The node's own startup line must name them, or an operator reading
	// `store=[…]` would believe the node is blind to pairing traffic.
	wantStore := fmt.Sprintf("[%d %d %d %d %d]",
		KindJoinRequest, KindJoinApprove, KindPairAnnounce, KindPairRequest, KindPairAccept)
	if got := fmt.Sprint(observer.config.StoreKinds); got != wantStore {
		t.Fatalf("store kind list = %s, want %s", got, wantStore)
	}

	observer.HandleForTest(context.Background(), nostrEvent(t, &ev))
	if n := len(submitter.Submissions()); n != 0 {
		t.Fatalf("the observer submitted %d pairing events, want 0: a pairing event is never a chain transaction", n)
	}

	rows := PendingPairsStored(observer.StoredPairs())
	if len(rows) != 1 {
		t.Fatalf("pending pairs = %d, want 1: %+v", len(rows), rows)
	}
	row := rows[0]
	if row.AnnounceID != announce.ID {
		t.Fatalf("pending row names announce %q, want %q", row.AnnounceID, announce.ID)
	}
	if row.Signer != f.roster || row.RosterPubkey != f.roster {
		t.Fatalf("pending row signer=%q roster=%q, want %q for both", row.Signer, row.RosterPubkey, f.roster)
	}
	if row.FIPSNpub != f.npub {
		t.Fatalf("pending row fips npub = %q, want %q", row.FIPSNpub, f.npub)
	}
	if row.ConsensusPubkey != f.consensus || row.ValidatorName != f.name {
		t.Fatalf("pending row consensus=%q name=%q, want %q/%q", row.ConsensusPubkey, row.ValidatorName, f.consensus, f.name)
	}
	if len(row.Requests) != 0 {
		t.Fatalf("a lone announce carries %d requests, want 0", len(row.Requests))
	}
}

// ---------------------------------------------------------------------------
// Acceptance 2: a hand-crafted announce naming another roster key is refused BY
// NAME. This is the sixth-instance guard.

func TestPairAnnounceNamingAnotherRosterKeyIsRefusedByName(t *testing.T) {
	f := newPairFixture(t)
	// Signed by f.sk, but the content claims f.other's identity. The signature
	// is VALID for the bytes signed; only the signer-binding check refuses it.
	ev := signedPairEvent(t, f.sk, KindPairAnnounce, PairAnnounceContent{
		Schema: PairAnnounceSchema, RosterPubkey: f.other, FIPSPubkey: f.fipsHex,
		ConsensusPubkey: f.consensus, ValidatorName: f.name, At: tNow,
	}, tNow)

	_, err := ParsePairAnnounce(ev)
	if !errors.Is(err, ErrPairRequestKeyMismatch) {
		t.Fatalf("parse a mis-signed announce: err = %v, want %v", err, ErrPairRequestKeyMismatch)
	}
	if !strings.Contains(err.Error(), "pair_request_key_mismatch") {
		t.Fatalf("refusal does not name pair_request_key_mismatch: %v", err)
	}
	if !strings.Contains(err.Error(), f.other) || !strings.Contains(err.Error(), f.roster) {
		t.Fatalf("refusal names neither the claimed key %q nor the signer %q: %v", f.other, f.roster, err)
	}

	// And the observer drops it: an unverifiable pairing claim must never reach
	// the pending view a human reads before accepting.
	observer, err := NewObserver(ObserverConfig{URL: "ws://pairs.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	observer.HandleForTest(context.Background(), nostrEvent(t, ev))
	if stored := observer.StoredPairs(); len(stored) != 0 {
		t.Fatalf("the observer retained %d mis-signed pairing events, want 0", len(stored))
	}
}

func TestPairRequestNamingAnotherRosterKeyIsRefusedByName(t *testing.T) {
	f := newPairFixture(t)
	announce, _ := f.announce(t, tNow)
	ev := signedPairEvent(t, f.sk, KindPairRequest, PairRequestContent{
		Schema: PairRequestSchema, RespondsTo: announce.ID, RosterPubkey: f.other,
		FIPSPubkey: f.fipsHex, ConsensusPubkey: f.consensus, ValidatorName: f.name, At: tNow,
	}, tNow)

	_, err := ParsePairRequest(ev)
	if !errors.Is(err, ErrPairRequestKeyMismatch) || !strings.Contains(err.Error(), "pair_request_key_mismatch") {
		t.Fatalf("parse a mis-signed request: err = %v, want pair_request_key_mismatch", err)
	}
}

func TestPairAcceptNamingAnotherRosterKeyIsRefusedByName(t *testing.T) {
	f := newPairFixture(t)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)
	ev := signedPairEvent(t, f.sk, KindPairAccept, PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: request.ID, RosterPubkey: f.other,
		GenesisSHA256: strings.Repeat("cd", 32), At: tNow,
	}, tNow)

	_, err := ParsePairAccept(ev)
	if !errors.Is(err, ErrPairRequestKeyMismatch) || !strings.Contains(err.Error(), "pair_request_key_mismatch") {
		t.Fatalf("parse a mis-signed accept: err = %v, want pair_request_key_mismatch", err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 3: an oversized content is refused, before it is parsed.

func TestPairOversizedContentIsRefusedByName(t *testing.T) {
	f := newPairFixture(t)
	big := strings.Repeat("x", pairContentMaxBytes+1)
	// Each field is large enough that the content is over the bound; the
	// refusal must be the SIZE, not a field rule, so the bound is checked
	// before json.Unmarshal and before any field validation.
	cases := []struct {
		name  string
		kind  int
		body  any
		parse func(*Event) error
	}{
		{"announce", KindPairAnnounce, PairAnnounceContent{
			Schema: PairAnnounceSchema, RosterPubkey: f.roster, FIPSPubkey: f.fipsHex,
			ConsensusPubkey: f.consensus, ValidatorName: big, At: tNow,
		}, func(ev *Event) error { _, err := ParsePairAnnounce(ev); return err }},
		{"request", KindPairRequest, PairRequestContent{
			Schema: PairRequestSchema, RespondsTo: strings.Repeat("ab", 32), RosterPubkey: f.roster,
			FIPSPubkey: f.fipsHex, ConsensusPubkey: f.consensus, ValidatorName: big, At: tNow,
		}, func(ev *Event) error { _, err := ParsePairRequest(ev); return err }},
		{"accept", KindPairAccept, PairAcceptContent{
			Schema: PairAcceptSchema, RequestID: strings.Repeat("ab", 32), RosterPubkey: f.roster,
			GenesisSHA256: strings.Repeat("cd", 32), At: tNow,
		}, func(ev *Event) error { _, err := ParsePairAccept(ev); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ev *Event
			if tc.name == "accept" {
				// The accept's fixed fields cannot exceed the bound; pad the
				// JSON with an unknown field, which the parser ignores but the
				// size bound must still refuse.
				body, err := json.Marshal(tc.body)
				if err != nil {
					t.Fatal(err)
				}
				ev, err = SignEvent(f.sk, tc.kind, string(body)+`,"pad":"`+big+`"`, nil, tNow)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				ev = signedPairEvent(t, f.sk, tc.kind, tc.body, tNow)
			}
			if len(ev.Content) <= pairContentMaxBytes {
				t.Fatalf("the test built a %d-byte content, want over %d", len(ev.Content), pairContentMaxBytes)
			}
			err := tc.parse(ev)
			if !errors.Is(err, ErrPairContentTooLarge) || !strings.Contains(err.Error(), "pair_content_too_large") {
				t.Fatalf("parse an oversized %s: err = %v, want pair_content_too_large", tc.name, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Field rules that keep a hand-carried flow from being a hand-typed hole.

func TestPairRequestMustRespondToAnAnnounce(t *testing.T) {
	f := newPairFixture(t)
	announce, _ := f.announce(t, tNow)
	request, _ := f.request(t, announce.ID, tNow+1)
	if request.RespondsTo != announce.ID {
		t.Fatalf("request responds_to = %q, want the announce id %q", request.RespondsTo, announce.ID)
	}

	ev := signedPairEvent(t, f.sk, KindPairRequest, PairRequestContent{
		Schema: PairRequestSchema, RespondsTo: "not-an-event-id", RosterPubkey: f.roster,
		FIPSPubkey: f.fipsHex, ConsensusPubkey: f.consensus, ValidatorName: f.name, At: tNow,
	}, tNow)
	_, err := ParsePairRequest(ev)
	if !errors.Is(err, ErrPairInvalidRespondsTo) || !strings.Contains(err.Error(), "pair_invalid_responds_to") {
		t.Fatalf("parse a request with a bad responds_to: err = %v, want pair_invalid_responds_to", err)
	}
}

func TestPairAcceptMustNameARequestAndAGenesisHash(t *testing.T) {
	f := newPairFixture(t)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)
	accept, _ := f.accept(t, request.ID, strings.Repeat("cd", 32), tNow+1)
	if accept.RequestID != request.ID {
		t.Fatalf("accept request_id = %q, want %q", accept.RequestID, request.ID)
	}

	ev := signedPairEvent(t, f.sk, KindPairAccept, PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: request.ID, RosterPubkey: f.roster,
		GenesisSHA256: "zz", At: tNow,
	}, tNow)
	_, err := ParsePairAccept(ev)
	if !errors.Is(err, ErrPairInvalidGenesisHash) || !strings.Contains(err.Error(), "pair_invalid_genesis_sha256") {
		t.Fatalf("parse an accept with a bad genesis hash: err = %v, want pair_invalid_genesis_sha256", err)
	}
}

// A pairing event carries PUBLIC keys only. The content must never contain a
// secret, and the wire must carry the hex form (a bare npub in content is what
// a relay running RejectUnprefixedNostrReferences blocks).
func TestPairContentCarriesNoPrivateKey(t *testing.T) {
	f := newPairFixture(t)
	_, ev := f.announce(t, tNow)
	lower := strings.ToLower(ev.Content)
	for _, forbidden := range []string{"nsec1", "npub1", "secret", "priv_validator_key", "private"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("announce content carries %q: %s", forbidden, ev.Content)
		}
	}
	var c PairAnnounceContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		t.Fatal(err)
	}
	if !lowerHex(c.FIPSPubkey, 64) || !lowerHex(c.ConsensusPubkey, 64) {
		t.Fatalf("keys on the wire are fips=%q consensus=%q, want 64 lowercase hex each", c.FIPSPubkey, c.ConsensusPubkey)
	}
	if strings.Contains(ev.Content, strings.ToLower(hexOfSecret(t, f.sk))) {
		t.Fatal("the announce content carries the signer's private scalar")
	}
}

// hexOfSecret is the secret in the only encoding a leak would use.
func hexOfSecret(t *testing.T, sk *btcec.PrivateKey) string {
	t.Helper()
	const digits = "0123456789abcdef"
	raw := sk.Serialize()
	out := make([]byte, 0, len(raw)*2)
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

// The three kinds are relay-only: absent from the chain's published kind map,
// never submitted by the observer, and refused by decodeTx.
func TestPairKindsAreRelayOnly(t *testing.T) {
	if PairAnnounceSchema != "arena.pair.announce.v1" || PairRequestSchema != "arena.pair.request.v1" || PairAcceptSchema != "arena.pair.accept.v1" {
		t.Fatalf("schemas = %q / %q / %q", PairAnnounceSchema, PairRequestSchema, PairAcceptSchema)
	}
	if KindPairAnnounce != 1457 || KindPairRequest != 1458 || KindPairAccept != 1459 {
		t.Fatalf("kinds = %d / %d / %d, want 1457 / 1458 / 1459", KindPairAnnounce, KindPairRequest, KindPairAccept)
	}
	for _, kind := range PairKinds {
		for role, k := range AuctionKinds {
			if k == kind {
				t.Fatalf("AuctionKinds[%q] = %d: the pairing kinds are relay-only and must not be in the chain's map", role, kind)
			}
		}
		if IsRelayKind(kind) {
			t.Fatalf("kind %d is a relay (submitted) kind: a pairing event would be submitted as a chain tx", kind)
		}
	}
	// The chain's transaction decoder refuses them, so a pairing event that
	// reaches the mempool is refused rather than applied (app.go:771).
	_, ev := newPairFixture(t).announce(t, tNow)
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTx(raw); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unsupported kind %d", KindPairAnnounce)) {
		t.Fatalf("decodeTx accepted a pairing announce (kind %d): err = %v", KindPairAnnounce, err)
	}
}

// ---------------------------------------------------------------------------
// The pending-pairs view: all three kinds resolve into one deterministic row.

func TestPairPendingViewAggregatesAnnounceRequestAndAccept(t *testing.T) {
	f := newPairFixture(t)
	announce, announceEvent := f.announce(t, tNow)
	request, requestEvent := f.request(t, announce.ID, tNow+1)
	accept, acceptEvent := f.accept(t, request.ID, strings.Repeat("cd", 32), tNow+2)

	// Round-trip all three through ONE observer, as a running node would.
	observer, err := NewObserver(ObserverConfig{URL: "ws://pairs.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []Event{announceEvent, requestEvent, acceptEvent} {
		observer.HandleForTest(context.Background(), nostrEvent(t, &ev))
	}
	if stored := observer.StoredPairs(); len(stored) != 3 {
		t.Fatalf("the observer retained %d pair events, want 3", len(stored))
	}

	rows := PendingPairsStored(observer.StoredPairs())
	if len(rows) != 1 {
		t.Fatalf("pending pairs = %d, want 1: %+v", len(rows), rows)
	}
	row := rows[0]
	if row.AnnounceID != announce.ID {
		t.Fatalf("row announce = %q, want %q", row.AnnounceID, announce.ID)
	}
	if len(row.Requests) != 1 {
		t.Fatalf("row carries %d requests, want 1: %+v", len(row.Requests), row.Requests)
	}
	req := row.Requests[0]
	if req.RequestID != request.ID || req.RespondsTo != announce.ID {
		t.Fatalf("request row id=%q responds_to=%q, want %q/%q", req.RequestID, req.RespondsTo, request.ID, announce.ID)
	}
	if req.FIPSNpub != f.npub || req.ConsensusPubkey != f.consensus {
		t.Fatalf("request row fips=%q consensus=%q", req.FIPSNpub, req.ConsensusPubkey)
	}
	if len(req.Accepts) != 1 {
		t.Fatalf("request row carries %d accepts, want 1: %+v", len(req.Accepts), req.Accepts)
	}
	if got := req.Accepts[0].AcceptID; got != accept.ID {
		t.Fatalf("accept row id = %q, want %q", got, accept.ID)
	}

	// A mis-signed accept must NOT complete a request in the view: the view is
	// built from the observer's verified parse, so this is a property of
	// retention, not of the view. Prove it at the view's own entry point too.
	rows = PendingPairs([]Event{announceEvent, requestEvent, *signedPairEvent(t, f.otherSk, KindPairAccept, PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: request.ID, RosterPubkey: f.roster,
		GenesisSHA256: strings.Repeat("cd", 32), At: tNow + 3,
	}, tNow+3)})
	if len(rows) != 1 || len(rows[0].Requests) != 1 || len(rows[0].Requests[0].Accepts) != 0 {
		t.Fatalf("a mis-signed accept appeared in the pending view: %+v", rows)
	}
}

func TestPairPendingViewIsDeterministicAcrossDeliveryOrder(t *testing.T) {
	f := newPairFixture(t)
	var events []Event
	for i := 0; i < 3; i++ {
		_, ev := f.announce(t, tNow+int64(i))
		events = append(events, ev)
	}
	forward, err := json.Marshal(PendingPairs(events))
	if err != nil {
		t.Fatal(err)
	}
	reversed := []Event{events[2], events[0], events[1]}
	backward, err := json.Marshal(PendingPairs(reversed))
	if err != nil {
		t.Fatal(err)
	}
	if string(forward) != string(backward) {
		t.Fatalf("the view depends on delivery order:\n%s\n%s", forward, backward)
	}
}

// ---------------------------------------------------------------------------
// Item 5's hardening, copied: TTL, cap, and an OWN durable cursor.

func TestPairStorePrunesByTTLAndCap(t *testing.T) {
	f := newPairFixture(t)
	observer, err := NewObserver(ObserverConfig{URL: "ws://pairs.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	// Older than storeTTL: retained never, because retention is measured on the
	// event's own created_at, the same clock the restart window asks from.
	_, stale := f.announce(t, time.Now().Add(-storeTTL-time.Minute).Unix())
	observer.HandleForTest(context.Background(), nostrEvent(t, &stale))
	if stored := observer.StoredPairs(); len(stored) != 0 {
		t.Fatalf("an event older than storeTTL was retained (%d events)", len(stored))
	}

	// Cap: one more than storeMaxEvents, all fresh. The oldest is evicted.
	var firstID string
	for i := 0; i <= storeMaxEvents; i++ {
		a, ev := f.announce(t, time.Now().Unix()+int64(i))
		if i == 0 {
			firstID = a.ID
		}
		observer.HandleForTest(context.Background(), nostrEvent(t, &ev))
	}
	stored := observer.StoredPairs()
	if len(stored) != storeMaxEvents {
		t.Fatalf("the store holds %d events, want the cap %d", len(stored), storeMaxEvents)
	}
	for _, item := range stored {
		if item.Event.ID == firstID {
			t.Fatal("the oldest event survived the cap; eviction must be by (created_at, id)")
		}
	}
}

func TestPairStoreAdvancesItsOwnCursorNotTheAuctionCursor(t *testing.T) {
	f := newPairFixture(t)
	auctionCursor := newFakeCursor()
	storeCursor := newFakeCursor()
	// The auction cursor sits where create/bid traffic left it. If the store
	// kinds shared it, asking from there would skip a pairing event retained
	// before that traffic committed -- the Item 5 audit finding.
	resume := time.Unix(1_800_000_500, 0).UTC()
	auctionCursor.entries["ws://pairs.example"] = cursorEntry{CreatedAt: resume.Unix(), EventID: strings.Repeat("e", 64)}

	observer, err := NewObserver(ObserverConfig{
		URL: "ws://pairs.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1,
		Since: &resume, Cursor: auctionCursor, StoreCursor: storeCursor,
	})
	if err != nil {
		t.Fatal(err)
	}
	announce, ev := f.announce(t, resume.Unix()+60)
	observer.HandleForTest(context.Background(), nostrEvent(t, &ev))

	storeCursor.mu.Lock()
	storeCalls := append([]cursorEntry(nil), storeCursor.calls...)
	storeCursor.mu.Unlock()
	if len(storeCalls) != 1 || storeCalls[0].EventID != announce.ID {
		t.Fatalf("the store cursor recorded %+v, want one advance for %s", storeCalls, announce.ID)
	}
	auctionCursor.mu.Lock()
	auctionCalls := len(auctionCursor.calls)
	auctionCursor.mu.Unlock()
	if auctionCalls != 0 {
		t.Fatalf("retaining a pairing event advanced the AUCTION cursor %d times; it must never", auctionCalls)
	}

	// The subscription anchor for the pairing kinds is the store cursor, not
	// the auction cursor (-1 second of subscription slack) and not the 24 h
	// window, because the cursor is inside the window.
	anchor := observer.storeAnchor(time.Now())
	if !anchor.Equal(resume.Add(time.Minute)) {
		t.Fatalf("store anchor = %s, want the store cursor %s", anchor, resume.Add(time.Minute))
	}
	if anchor.Equal(storeWindowStart(time.Now())) {
		t.Fatal("store anchor fell back to the window although its own cursor is inside it")
	}
}
