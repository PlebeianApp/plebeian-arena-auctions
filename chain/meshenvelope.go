package main

// Signed FROST round messages (issue register A1; PROGRAMME §0.2 — the audit's
// top finding; the prerequisite for the protest artefact, the identity record
// and the join flow).
//
// THE PROBLEM. Before this file, a FROST round message was plain JSON over the
// mesh: `coordinatorPost` posted a body to http://<peer>:<port>/frost/commit
// with no signature and no binding to a validator identity, and the listener
// documented that there is "deliberately no second auth scheme on these routes"
// because the FIPS ACL was assumed to be the only boundary (node.go:431-434).
// The ACL is a FIREWALL, NOT AN AUTHORISATION. Consequences, all real:
//
//   - an ACL-admitted peer could speak in a round claiming to be a validator it
//     is not, by posting a body that names another participant;
//   - an honest validator could not PROVE that a peer sent the bytes it says it
//     sent, so an accusation was the accuser's word and a forged accusation was
//     indistinguishable from a true one;
//   - "the identity root" could not be enforced, because there was no signed
//     statement to enforce it against.
//
// THE FIX. Every /frost/* request carries a signed envelope naming the sender's
// own validator identity, and every receiver rejects a request whose identity
// does not match the participant index it claims. The signature is BIP-340 over
// a domain-separated digest of (route, session, participant, body), computed
// with the sender's OWN key — the same per-validator key that signs verdicts
// (chain/verdict.go), so there is never a shared publisher key: a forged
// round message must stay distinguishable from a real one, exactly as a forged
// verdict must.
//
// WHAT THIS DOES AND DOES NOT DELIVER. It makes a round message ATTRIBUTABLE:
// a peer's bytes can be proven to be that peer's. It does NOT make the sender
// honest — a validator can still sign a digest the chain's own policy would
// reject. What it removes is the excuse of deniability, which is precisely what
// the protest artefact needs and precisely what the programme's "provable"
// claims were missing.
//
// REPLAY. The envelope binds the route, the session and the exact body, so a
// captured envelope cannot be re-pointed at another route or another session.
// `sentAt` is bounded by a skew window so a stale envelope is refused, and the
// existing session store already refuses a second use of a session.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// meshEnvelopeSkewSec bounds how far a signed round message may be from our
	// clock.  Generous enough for real clock drift between four machines, tight
	// enough that a captured envelope is not useful later.
	meshEnvelopeSkewSec = 120

	// meshEnvelopeMaxBody bounds the body a signature covers, so the digest cost
	// is bounded regardless of what an attacker sends.
	meshEnvelopeMaxBody = 1 << 20

	meshEnvelopeDomain = "arena-frost-round-v1"
)

// meshEnvelope is the signed wrapper around one /frost/* request body.
type meshEnvelope struct {
	// Route is the mesh path this envelope authorises, e.g. "/frost/commit".
	// Bound into the digest so an envelope cannot be re-pointed at another route.
	Route string `json:"route"`
	// Participant is the sender's OWN 1-based participant index. It must match
	// the sender's declared pubkey in the roster: a peer cannot name an index it
	// does not hold.
	Participant int `json:"participant"`
	// Pubkey is the sender's x-only Nostr pubkey (64 lowercase hex), the same
	// identity it signs verdicts under.
	Pubkey string `json:"pubkey"`
	// Session is the FROST session id the body belongs to (empty for routes
	// that carry no session).
	Session string `json:"session"`
	// BodySHA256 is the hex SHA-256 of the raw request body.  The body is
	// carried separately so the receiver verifies exactly the bytes that were
	// signed, not a re-serialisation of them.
	BodySHA256 string `json:"body_sha256"`
	// SentAt is unix seconds, bounded by meshEnvelopeSkewSec.
	SentAt int64 `json:"sent_at"`
	// Sig is the BIP-340 signature over meshEnvelopeDigest, under Pubkey.
	Sig string `json:"sig"`
}

// meshEnvelopeDigest is the message a round envelope signs.  It is domain
// separated and length-delimited so no field boundary can be shifted: a
// "route||session" concatenation collision is impossible because every field is
// written with its own explicit length prefix.
func meshEnvelopeDigest(e meshEnvelope) [32]byte {
	var sb strings.Builder
	writeField := func(name, value string) {
		fmt.Fprintf(&sb, "%s=%d:", name, len(value))
		sb.WriteString(value)
	}
	sb.WriteString(meshEnvelopeDomain)
	sb.WriteString("\n")
	writeField("route", e.Route)
	writeField("participant", fmt.Sprint(e.Participant))
	writeField("pubkey", strings.ToLower(e.Pubkey))
	writeField("session", e.Session)
	writeField("body_sha256", strings.ToLower(e.BodySHA256))
	writeField("sent_at", fmt.Sprint(e.SentAt))
	return sha256.Sum256([]byte(sb.String()))
}

// signMeshEnvelope builds the envelope for one outgoing request.
func signMeshEnvelope(sk *btcec.PrivateKey, route string, participant int, session string, body []byte, now time.Time) (meshEnvelope, error) {
	if sk == nil {
		return meshEnvelope{}, errors.New("mesh envelope: no signing key")
	}
	sum := sha256.Sum256(body)
	e := meshEnvelope{
		Route:       route,
		Participant: participant,
		Pubkey:      NostrPubkeyHex(sk),
		Session:     session,
		BodySHA256:  hex.EncodeToString(sum[:]),
		SentAt:      now.Unix(),
	}
	h := meshEnvelopeDigest(e)
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		return meshEnvelope{}, fmt.Errorf("mesh envelope: sign: %w", err)
	}
	e.Sig = hex.EncodeToString(sig.Serialize())
	return e, nil
}

// verifyMeshEnvelope checks an incoming envelope against the body it arrived
// with, the route it arrived on, and the chain-level roster. It is the wrapper
// for callers that have only a Params; a /frost/* handler must use
// verifyMeshEnvelopeFor with the roster of the COHORT the round is for.
//
// It refuses BY NAME — never a silent accept and never a bare timeout — so an
// operator can tell a misconfigured peer from an attacker.
func verifyMeshEnvelope(env meshEnvelope, route string, body []byte, now time.Time, params Params) error {
	return verifyMeshEnvelopeFor(env, route, body, now, params.Validators)
}

// verifyMeshEnvelopeFor checks an incoming envelope against a SPECIFIC roster.
// The roster is the COHORT's members for a /frost/* round: checking a joiner
// against the chain-level roster is what leaves it 401 on /frost/commit and
// /frost/sign for every cohort it actually belongs to.
func verifyMeshEnvelopeFor(env meshEnvelope, route string, body []byte, now time.Time, roster []ValidatorKey) error {
	if env.Route != route {
		return fmt.Errorf("mesh envelope: signed for route %q, arrived on %q", env.Route, route)
	}
	if !validLowerHex(env.Pubkey, 32) {
		return errors.New("mesh envelope: pubkey must be 32 bytes of lowercase hex")
	}
	if !validLowerHex(env.BodySHA256, 32) {
		return errors.New("mesh envelope: body_sha256 must be 32 bytes of lowercase hex")
	}
	// The body must be exactly what was signed.
	if len(body) > meshEnvelopeMaxBody {
		return fmt.Errorf("mesh envelope: body is %d bytes, over the %d limit", len(body), meshEnvelopeMaxBody)
	}
	sum := sha256.Sum256(body)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), env.BodySHA256) {
		return errors.New("mesh envelope: body does not match the signed body_sha256")
	}
	// Freshness.
	if env.SentAt <= 0 {
		return errors.New("mesh envelope: sent_at is not set")
	}
	if d := now.Unix() - env.SentAt; d > meshEnvelopeSkewSec || d < -meshEnvelopeSkewSec {
		return fmt.Errorf("mesh envelope: sent_at is %d s from our clock, outside the %d s window", d, meshEnvelopeSkewSec)
	}
	// The declared identity must be a real validator of THIS roster, and the
	// participant index must be THAT validator's index.  This is the binding
	// the ACL cannot give: a peer cannot name an index it does not hold.
	idx, ok := validatorIndexIn(roster, env.Pubkey)
	if !ok {
		return fmt.Errorf("mesh envelope: signer %s is not on the validator roster", shortHex(env.Pubkey))
	}
	if env.Participant != idx {
		return fmt.Errorf("mesh envelope: signer %s is participant %d but claims %d", shortHex(env.Pubkey), idx, env.Participant)
	}
	// The signature itself.
	raw, err := hex.DecodeString(env.Sig)
	if err != nil || len(raw) != 64 {
		return errors.New("mesh envelope: sig must be 64 bytes of hex")
	}
	sig, err := schnorr.ParseSignature(raw)
	if err != nil {
		return errors.New("mesh envelope: sig is not a valid BIP-340 signature")
	}
	pkBytes, err := hex.DecodeString(env.Pubkey)
	if err != nil {
		return errors.New("mesh envelope: pubkey is not hex")
	}
	pk, err := schnorr.ParsePubKey(pkBytes)
	if err != nil {
		return errors.New("mesh envelope: pubkey is not a valid x-only point")
	}
	h := meshEnvelopeDigest(env)
	if !sig.Verify(h[:], pk) {
		return errors.New("mesh envelope: signature does not verify for the declared pubkey")
	}
	return nil
}

// validatorIndexFor returns the 1-based participant index of a roster pubkey in
// the chain-level roster.
func validatorIndexFor(params Params, pubkey string) (int, bool) {
	return validatorIndexIn(params.Validators, pubkey)
}

// validatorIndexIn returns the 1-based participant index of a roster pubkey in
// a GIVEN roster. The roster is committed Params — the identity root the mesh
// cannot forge — and for a /frost/* round it is the COHORT's member list.
func validatorIndexIn(roster []ValidatorKey, pubkey string) (int, bool) {
	want := strings.ToLower(pubkey)
	for _, v := range roster {
		if strings.ToLower(v.Pubkey) == want {
			if v.Index > 0 {
				return v.Index, true
			}
			// Fall back to position when Index is unset, matching the node's own
			// positional convention (names[i], fk.Participant == i+1).
			for j, w := range roster {
				if strings.EqualFold(w.Pubkey, want) {
					return j + 1, true
				}
			}
		}
	}
	return 0, false
}

// readMeshBody reads and returns a bounded request body.
func readMeshBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, meshEnvelopeMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > meshEnvelopeMaxBody {
		return nil, fmt.Errorf("mesh body over the %d byte limit", meshEnvelopeMaxBody)
	}
	return b, nil
}

// decodeMeshEnvelope pulls the envelope out of the X-Arena-Envelope header.
func decodeMeshEnvelope(r *http.Request) (meshEnvelope, error) {
	raw := r.Header.Get("X-Arena-Envelope")
	if raw == "" {
		return meshEnvelope{}, errors.New("mesh envelope: missing X-Arena-Envelope header")
	}
	var env meshEnvelope
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return meshEnvelope{}, fmt.Errorf("mesh envelope: unreadable: %w", err)
	}
	return env, nil
}

// sendMeshRequest posts one signed mesh request.  The envelope rides in a
// header, not the body, so the body stays byte-identical to what the receiver
// hashes and to what the existing handlers already parse.
func sendMeshRequest(cl *http.Client, url, route string, sk *btcec.PrivateKey, participant int, session string, body any, out any, now time.Time) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	env, err := signMeshEnvelope(sk, route, participant, session, b, now)
	if err != nil {
		return 0, err
	}
	eb, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Arena-Envelope", string(eb))
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, meshEnvelopeMaxBody)).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// shortHex abbreviates a hex identity for a log line.
func shortHex(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}
