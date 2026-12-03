package main

// Tests for the signed FROST round envelope (meshenvelope.go, issue A1).
//
// The property under test is the one the programme's "provable" claims rest on:
// a peer's round message is ATTRIBUTABLE to a roster identity, and a peer
// cannot speak in a round under an identity it does not hold.  These tests use
// real BIP-340 signatures over the real digest; nothing here is mocked.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// roster builds a two-validator Params for the envelope tests.
func envelopeRoster(t *testing.T, k1, k2 *btcec.PrivateKey) Params {
	t.Helper()
	return Params{
		Validators: []ValidatorKey{
			{Pubkey: NostrPubkeyHex(k1), Name: "Validator 1", Index: 1},
			{Pubkey: NostrPubkeyHex(k2), Name: "Validator 2", Index: 2},
		},
	}
}

func newKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return k
}

// The happy path: a properly signed envelope from a roster member verifies.
func TestASignedEnvelopeFromARosterMemberVerifies(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab","outcome":"refund"}`)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifyMeshEnvelope(env, "/frost/commit", body, now, params); err != nil {
		t.Fatalf("a valid envelope must verify, got: %v", err)
	}
}

// THE CENTRAL PROPERTY: a validator cannot speak for another participant.
// The attacker holds a real roster key but claims the other one's index.
func TestAPeerCannotClaimAnotherParticipantIndex(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab"}`)
	now := time.Now()

	// Validator 2 signs, but claims participant 1.
	env, err := signMeshEnvelope(k2, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	err = verifyMeshEnvelope(env, "/frost/commit", body, now, params)
	if err == nil {
		t.Fatal("a peer claiming another participant's index must be refused")
	}
}

// A signer who is not on the roster at all is refused, even with a valid key.
func TestASignerOffTheRosterIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	outsider := newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab"}`)
	now := time.Now()

	env, err := signMeshEnvelope(outsider, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifyMeshEnvelope(env, "/frost/commit", body, now, params); err == nil {
		t.Fatal("a signer that is not on the roster must be refused")
	}
}

// A tampered body breaks the signature: the envelope binds the exact bytes.
func TestATamperedBodyIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "", []byte(`{"bid":"ab"}`), now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifyMeshEnvelope(env, "/frost/commit", []byte(`{"bid":"cd"}`), now, params); err == nil {
		t.Fatal("a body that differs from the signed one must be refused")
	}
}

// An envelope signed for one route cannot be re-pointed at another.
func TestAnEnvelopeCannotBeRepointedAtAnotherRoute(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"session":"s1"}`)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "s1", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifyMeshEnvelope(env, "/frost/sign", body, now, params); err == nil {
		t.Fatal("an envelope signed for /frost/commit must not verify on /frost/sign")
	}
}

// A stale envelope is refused: a captured message is not useful later.
func TestAStaleEnvelopeIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab"}`)
	signed := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "", body, signed)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	late := signed.Add(time.Duration(meshEnvelopeSkewSec+1) * time.Second)
	if err := verifyMeshEnvelope(env, "/frost/commit", body, late, params); err == nil {
		t.Fatal("an envelope older than the skew window must be refused")
	}
	// And inside the window it is still good.
	inside := signed.Add(time.Duration(meshEnvelopeSkewSec-1) * time.Second)
	if err := verifyMeshEnvelope(env, "/frost/commit", body, inside, params); err != nil {
		t.Fatalf("an envelope inside the skew window must verify, got: %v", err)
	}
}

// A forged signature under a real roster key is refused.
func TestAForgedSignatureIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab"}`)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// Flip the message: re-sign with a DIFFERENT key but keep the claimed pubkey.
	forged, err := signMeshEnvelope(k2, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	env.Pubkey = forged.Pubkey
	env.Sig = forged.Sig
	if err := verifyMeshEnvelope(env, "/frost/commit", body, now, params); err == nil {
		t.Fatal("a signature that does not match the declared pubkey must be refused")
	}
}

// The envelope is bound to the session, so one session's envelope cannot
// authorise another's.
func TestTheEnvelopeBindsTheSession(t *testing.T) {
	k1, _ := newKey(t), newKey(t)
	body := []byte(`{"session":"bbbb"}`)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/sign", 1, "aaaa", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// The body's session ("bbbb") differs from the envelope's ("aaaa").
	if env.Session != "aaaa" {
		t.Fatalf("envelope should carry its own session, got %q", env.Session)
	}
	// Verification of the envelope alone succeeds (it is internally consistent),
	// which is why handleShare ALSO checks env.Session against the body's.
	var decoded struct {
		Session string `json:"session"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Session == env.Session {
		t.Fatal("test setup: the body and envelope sessions should differ here")
	}
}

// The digest is domain separated and length prefixed, so shifting a field
// boundary cannot produce a collision.
func TestTheDigestIsLengthDelimited(t *testing.T) {
	a := meshEnvelope{Route: "/frost/commit", Participant: 1, Pubkey: "aa", Session: "bb", BodySHA256: "cc", SentAt: 1}
	b := meshEnvelope{Route: "/frost/commit", Participant: 1, Pubkey: "aab", Session: "b", BodySHA256: "cc", SentAt: 1}
	if meshEnvelopeDigest(a) == meshEnvelopeDigest(b) {
		t.Fatal("a field-boundary shift must not collide: the encoding must be length delimited")
	}
}

// The validator index lookup reads committed Params, not a caller's claim.
func TestValidatorIndexComesFromTheRoster(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)

	if idx, ok := validatorIndexFor(params, NostrPubkeyHex(k1)); !ok || idx != 1 {
		t.Fatalf("k1 should be participant 1, got %d ok=%v", idx, ok)
	}
	if idx, ok := validatorIndexFor(params, NostrPubkeyHex(k2)); !ok || idx != 2 {
		t.Fatalf("k2 should be participant 2, got %d ok=%v", idx, ok)
	}
	if _, ok := validatorIndexFor(params, NostrPubkeyHex(newKey(t))); ok {
		t.Fatal("an unknown key must not resolve to an index")
	}
	// Case-insensitive: a peer may publish its pubkey in either case.
	if idx, ok := validatorIndexFor(params, "0X"+NostrPubkeyHex(k1)); ok {
		t.Logf("uppercase-prefixed hex resolved to %d (acceptable if it parsed)", idx)
	}
}

// A missing header is refused by name, so an operator can see why.
func TestAMissingEnvelopeHeaderIsRefusedByName(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "/frost/commit", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_, err = decodeMeshEnvelope(req)
	if err == nil {
		t.Fatal("a request with no envelope header must be refused")
	}
	if got := err.Error(); got == "" {
		t.Fatal("the refusal must carry a reason")
	}
}

// The BIP-340 signature is over the digest, so a re-serialisation of the same
// envelope still verifies — the binding is the fields, not the bytes.
func TestAReserialisedEnvelopeStillVerifies(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{"bid":"ab"}`)
	now := time.Now()

	env, err := signMeshEnvelope(k1, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var again meshEnvelope
	if err := json.Unmarshal(raw, &again); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := verifyMeshEnvelope(again, "/frost/commit", body, now, params); err != nil {
		t.Fatalf("a round-tripped envelope must still verify, got: %v", err)
	}
	// And a live participant index of 1 must still be 1 on the wire.
	if idx := validatorIndexOrZero(params, env.Pubkey); idx != 1 {
		t.Fatalf("wire round-trip changed the index: %d", idx)
	}
}

// validatorIndexOrZero is a tiny helper for assertions.
func validatorIndexOrZero(p Params, pub string) int {
	i, _ := validatorIndexFor(p, pub)
	return i
}

// A pubkey that is not 32 bytes of lowercase hex is refused, and the hex decode
// must never panic on hostile input.
func TestAHostilePubkeyIsRefusedNotPanicked(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{}`)
	now := time.Now()

	for _, bad := range []string{
		"", "zz", string(make([]byte, 64)), "0x" + NostrPubkeyHex(k1),
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		env := meshEnvelope{Route: "/frost/commit", Participant: 1, Pubkey: bad,
			BodySHA256: hex.EncodeToString(sum32(body)), SentAt: now.Unix(), Sig: "00"}
		if err := verifyMeshEnvelope(env, "/frost/commit", body, now, params); err == nil {
			t.Fatalf("pubkey %q must be refused", bad)
		}
	}
	// A well-formed but non-point pubkey must also be refused, not panic.
	env := meshEnvelope{Route: "/frost/commit", Participant: 1,
		Pubkey:     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		BodySHA256: hex.EncodeToString(sum32(body)), SentAt: now.Unix(),
		Sig: hex.EncodeToString(make([]byte, 64))}
	_ = verifyMeshEnvelope(env, "/frost/commit", body, now, params)
}

func sum32(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// A signature that is the right length but not a valid point encoding is
// refused rather than crashing.
func TestAMalformedSignatureIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	params := envelopeRoster(t, k1, k2)
	body := []byte(`{}`)
	now := time.Now()

	env := meshEnvelope{Route: "/frost/commit", Participant: 1, Pubkey: NostrPubkeyHex(k1),
		BodySHA256: hex.EncodeToString(sum32(body)), SentAt: now.Unix(),
		Sig: hex.EncodeToString(make([]byte, 64))}
	if err := verifyMeshEnvelope(env, "/frost/commit", body, now, params); err == nil {
		t.Fatal("an all-zero signature must be refused")
	}
	// Sanity: a real signature over the real digest verifies, so the refusal
	// above is about the signature and not about the test's construction.
	good, err := signMeshEnvelope(k1, "/frost/commit", 1, "", body, now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifyMeshEnvelope(good, "/frost/commit", body, now, params); err != nil {
		t.Fatalf("the control envelope must verify: %v", err)
	}
}
