package main

// FIX 1 — the join wire format, tested from the RELAY'S side.
//
// The relay refuses any content carrying a bare bech32 reference
// (`unprefixed_nostr_reference`), and the join request necessarily named the
// joiner's FIPS npub as one. That made the join flow unusable on our own relay.
// The fix is the wire: `fips_pubkey` is 64 lowercase hex, so no reference
// policy can ever block the event, and a client cannot render the key as a
// mention. The operator still TYPES and still READS an npub.
//
// These tests are deliberately written against the surface an operator and a
// relay see, not against the conversion helper: the failure is "the published
// event contains npub1", and that is what they assert.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// The published request must contain NO bech32 reference of any kind, and the
// key field must be a real secp256k1 x-only point in lowercase hex.
func TestJoinRequestContentIsPublishableToARelay(t *testing.T) {
	j := newJoinFixture(t)
	lower := strings.ToLower(j.request.Event.Content)
	for _, forbidden := range []string{"npub1", "nsec1", "note1"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("the request content carries a bech32 reference %q, so a relay running RejectUnprefixedNostrReferences blocks it: %s",
				forbidden, j.request.Event.Content)
		}
	}
	var c JoinRequestContent
	if err := json.Unmarshal([]byte(j.request.Event.Content), &c); err != nil {
		t.Fatalf("content: %v", err)
	}
	if !lowerHex(c.FIPSPubkey, 64) {
		t.Fatalf("fips_pubkey is %q, want 64 lowercase hex", c.FIPSPubkey)
	}
	raw, err := hex.DecodeString(c.FIPSPubkey)
	if err != nil || len(raw) != 32 {
		t.Fatalf("fips_pubkey does not decode to 32 bytes: %q: %v", c.FIPSPubkey, err)
	}
	if _, err := schnorr.ParsePubKey(raw); err != nil {
		t.Fatalf("fips_pubkey %q is not a secp256k1 x-only point: %v", c.FIPSPubkey, err)
	}
}

// The CLI keeps the operator's UX: `-fips-npub` takes an npub and the tool
// still prints it, while what reaches the relay is hex.
func TestJoinRequestCLIPublishesHexAndPrintsTheNpub(t *testing.T) {
	j := newJoinFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, j.joinerSk)

	var out bytes.Buffer
	pub := &recordingPublisher{}
	if err := runJoinRequest(joinRequestOpts{
		KeyPath: keyPath, FIPSNpub: j.npub, Relay: defaultJoinRelay, At: tNow,
	}, &out, pub.publish); err != nil {
		t.Fatalf("runJoinRequest: %v", err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.events))
	}
	lower := strings.ToLower(pub.events[0].Content)
	for _, forbidden := range []string{"npub1", "nsec1", "note1"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("the CLI published a bech32 reference %q: %s", forbidden, pub.events[0].Content)
		}
	}
	if !strings.Contains(out.String(), j.npub) {
		t.Fatalf("the CLI no longer prints the npub the operator handed it:\n%s", out.String())
	}
}

// The kind-1456 approval must carry no bech32 either. Its five fields are all
// hex or ints; this test states that as a property so a future field added to
// the approval cannot silently reintroduce a relay-blockable reference.
func TestJoinApprovalContentCarriesNoBech32(t *testing.T) {
	j := newJoinFixture(t)
	_, ev := j.approval(t, j.roster[0].Pubkey, tNow+1)
	lower := strings.ToLower(ev.Content)
	for _, forbidden := range []string{"npub1", "nsec1", "note1"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("the approval content carries a bech32 reference %q: %s", forbidden, ev.Content)
		}
	}
}

// The two representations must round-trip: the operator was SHOWN an npub, and
// the validators' ACL step needs that same npub back from the hex on the wire.
func TestFIPSKeyRoundTripsBetweenNpubAndHex(t *testing.T) {
	j := newJoinFixture(t)
	if j.request.FIPSPubkey == j.npub {
		t.Fatalf("the request still carries the npub on the wire")
	}
	npub, err := j.request.FIPSNpub()
	if err != nil {
		t.Fatalf("FIPSNpub: %v", err)
	}
	if npub != j.npub {
		t.Fatalf("the wire hex round-trips to %q, but the operator was shown %q", npub, j.npub)
	}
	hexKey, err := fipsKeyHexFromNpub(j.npub)
	if err != nil {
		t.Fatalf("fipsKeyHexFromNpub: %v", err)
	}
	if hexKey != j.request.FIPSPubkey {
		t.Fatalf("npub converts to %q, request carries %q", hexKey, j.request.FIPSPubkey)
	}
	// The pending row is the surface the ACL step reads; it must expose the npub
	// without an operator re-encoding anything.
	rows := PendingJoins([]Event{j.request.Event}, j.state.Params)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if rows[0].FIPSNpub != j.npub || rows[0].FIPSPubkey != hexKey {
		t.Fatalf("pending row exposes npub %q / key %q, want %q / %q",
			rows[0].FIPSNpub, rows[0].FIPSPubkey, j.npub, hexKey)
	}
}

// The wire must not accept the bech32 form again: that is the shape the relay
// blocks. Accepting it "for convenience" would bring the blocker back.
func TestJoinRequestRefusesAnNpubOnTheWire(t *testing.T) {
	j := newJoinFixture(t)
	// Bypass the fixture helper: it normalises an npub to the wire's hex on
	// purpose, and this test needs the raw bech32 content that a client written
	// against the old format would publish.
	c := JoinRequestContent{Schema: JoinRequestSchema, RosterPubkey: j.joiner, FIPSPubkey: j.npub, At: tNow}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := SignEvent(j.joinerSk, KindJoinRequest, string(body), nil, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJoinRequest(ev); !errors.Is(err, ErrJoinBadFIPSPubkey) {
		t.Fatalf("an npub on the wire: err = %v, want %v", err, ErrJoinBadFIPSPubkey)
	}
}

// 64 hex characters can still be a value that is not a secp256k1 x-coordinate;
// the parser must refuse it, because the key is acted on (mesh ACL).
func TestJoinRequestRefusesHexThatIsNotACurvePoint(t *testing.T) {
	j := newJoinFixture(t)
	for _, bad := range []string{
		strings.Repeat("00", 32),              // not a valid x-only point
		strings.Repeat("ff", 32),              // x >= field prime
		strings.ToUpper(j.request.FIPSPubkey), // right point, wrong case
	} {
		ev := signedJoinRequest(t, j.joinerSk, j.joiner, bad, tNow)
		if _, err := ParseJoinRequest(ev); !errors.Is(err, ErrJoinBadFIPSPubkey) {
			t.Fatalf("fips_pubkey %q: err = %v, want %v", bad, err, ErrJoinBadFIPSPubkey)
		}
	}
}
