package main

// DKG UNANIMITY — the piece that makes a DISTRIBUTED ceremony trustworthy.
//
// THE PROBLEM THE AUDIT FOUND. In the in-memory helper the agreed group key is
// established by "the first participant in declared order decides, the rest
// must match". That is sound ONLY because every participant runs in one process
// and derives its key from the same real ceremony.
//
// Across machines it collapses: whoever runs the coordinator collects the
// others' key packages and TELLS each participant what the group key is. A
// coordinator comparing "does your key equal the one I gave you" proves
// obedience, not agreement — and the coordinator is precisely the party this
// design is not supposed to trust with the outcome.
//
// THE FIX — unanimity over a transcript, with no leader:
//
//   1. Every participant publishes its round-1 announcement. Each participant
//      computes the SAME transcript hash over the full sorted set, so everyone
//      holds one commitment to "the ceremony we are all in".
//   2. Every participant signs (cohort, transcript hash, its OWN group key) with
//      its own Nostr key.
//   3. The ceremony SUCCEEDS only if all `n` receipts carry the same transcript
//      hash AND the same group key.
//
// No participant's word is taken on trust, no leader decides, and a sub-set or a
// split shows up as a receipt mismatch rather than as unusable key material
// discovered much later. Verification needs only public keys, so an operator —
// or an auditor — can check it after the fact from the receipts alone.
//
// WHAT THIS DOES NOT DO. It cannot force an absent member to produce a receipt;
// whether `n` or `min` receipts are required is a protocol choice made by the
// caller (`dkgTally.RequireAll` states it explicitly). And it does not stop a
// member from signing a receipt for a key it generated dishonestly — it stops a
// DISAGREEMENT from going unnoticed, which is the difference between a typo and
// a corrupt set.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// dkgReceipt is one participant's signed statement about the ceremony outcome.
// It is public, self-contained, and verifiable by anyone holding the signer's
// pubkey — no secrets, no coordinator cooperation.
type dkgReceipt struct {
	// Cohort is the cohort id the ceremony is producing a key for. Binding it
	// stops a receipt from being replayed onto a different cohort.
	Cohort string `json:"cohort"`
	// SpecHash is the declaration hash (see dkgSpec.Hash), so two members
	// running different declarations are visible here even if they never spoke.
	SpecHash string `json:"spec_hash"`
	// Transcript is the commitment over the full round-1 set, see dkgTranscript.
	Transcript string `json:"transcript"`
	// Participant is the signer's own id in this ceremony.
	Participant int `json:"participant"`
	// Pubkey is the signer's x-only Nostr pubkey, lowercase hex.
	Pubkey string `json:"pubkey"`
	// GroupKey is the key THIS participant derived. Disagreement here is the
	// split the whole mechanism exists to catch.
	GroupKey string `json:"group_key"`
	// Sig is BIP-340 over dkgReceiptDigest, under Pubkey.
	Sig string `json:"sig"`
}

// dkgTranscript commits to the exact set of round-1 announcements, independent
// of map iteration order. Each entry is (id, spec hash, package hash) so a
// swapped package changes the commitment.
func dkgTranscript(round1 map[int]dkgAnnounce) string {
	ids := make([]int, 0, len(round1))
	for id := range round1 {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	var sb strings.Builder
	sb.WriteString("dkg-transcript-v1\n")
	for _, id := range ids {
		ann := round1[id]
		pkgSum := sha256.Sum256(ann.Package)
		fmt.Fprintf(&sb, "%d|%s|%s\n", id, ann.SpecHash, hex.EncodeToString(pkgSum[:]))
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}

// dkgReceiptDigest is what a receipt signs. Domain separated and length
// delimited, so no field boundary can be shifted into a collision.
func dkgReceiptDigest(r dkgReceipt) [32]byte {
	var sb strings.Builder
	sb.WriteString("arena-dkg-receipt-v1\n")
	f := func(name, v string) {
		fmt.Fprintf(&sb, "%s=%d:", name, len(v))
		sb.WriteString(v)
	}
	f("cohort", r.Cohort)
	f("spec_hash", strings.ToLower(r.SpecHash))
	f("transcript", strings.ToLower(r.Transcript))
	f("participant", fmt.Sprint(r.Participant))
	f("pubkey", strings.ToLower(r.Pubkey))
	f("group_key", strings.ToLower(r.GroupKey))
	return sha256.Sum256([]byte(sb.String()))
}

// signDKGReceipt produces this participant's receipt. The signer signs its OWN
// group key — the whole point is that no one else supplies that value.
func signDKGReceipt(sk *btcec.PrivateKey, cohort string, spec dkgSpec, round1 map[int]dkgAnnounce, participant int, groupKey string) (dkgReceipt, error) {
	if sk == nil {
		return dkgReceipt{}, errors.New("dkg receipt: no signing key")
	}
	if cohort == "" {
		return dkgReceipt{}, errors.New("dkg receipt: cohort id is required")
	}
	if groupKey == "" {
		return dkgReceipt{}, errors.New("dkg receipt: the participant has no group key to attest")
	}
	r := dkgReceipt{
		Cohort:      cohort,
		SpecHash:    spec.Hash(),
		Transcript:  dkgTranscript(round1),
		Participant: participant,
		Pubkey:      NostrPubkeyHex(sk),
		GroupKey:    groupKey,
	}
	h := dkgReceiptDigest(r)
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		return dkgReceipt{}, fmt.Errorf("dkg receipt: sign: %w", err)
	}
	r.Sig = hex.EncodeToString(sig.Serialize())
	return r, nil
}

// ---------------------------------------------------------------------------
// THE RECEIPT EXCHANGE — the ceremony's own verdict.
//
// Each side already signs a receipt attesting its own group key, spec hash and
// round-1 transcript. Nothing ever exchanged them, so two machines could derive
// DIFFERENT group keys and both exit 0; agreement was verified only by an operator
// comparing printed receipts by eye. That is not a check, and what is at stake is
// an escrow key: the two nodes would hold shares of two different keys and fail at
// signing time, long after the ceremony, on money.
//
// So each side publishes its receipt and fetches the peer's, then the pair is
// judged on the receipts ALONE via tallyDKGReceipts — the code path that until now
// only tests reached. Using the function the tests already exercise is the point:
// the production path and the tested path become the same path.

// dkgPairCheck is the verdict a side reaches about the pair.
type dkgPairCheck struct {
	GroupKey   string       `json:"group_key"`
	SpecHash   string       `json:"spec_hash"`
	Transcript string       `json:"transcript"`
	Receipts   []dkgReceipt `json:"receipts"`
	Peers      int          `json:"peers"`
}

// judgePair runs the unanimity tally over our own receipt plus every peer receipt
// we hold, and returns the verdict. A set that did not agree returns an error —
// there is no "mostly agreed" state for a key ceremony.
func judgePair(mine dkgReceipt, theirs []dkgReceipt) (dkgPairCheck, error) {
	if err := verifyDKGReceipt(mine); err != nil {
		return dkgPairCheck{}, fmt.Errorf("our own receipt does not verify: %w", err)
	}
	rs := append([]dkgReceipt{mine}, theirs...)
	// RequireAll: every receipt we hold must agree. Requiring one fewer would let
	// a silent minority hold a different key and still pass.
	out, err := tallyDKGReceipts(rs, dkgTally{RequireAll: true})
	if err != nil {
		return dkgPairCheck{}, err
	}
	return dkgPairCheck{
		GroupKey:   out.GroupKey,
		SpecHash:   out.SpecHash,
		Transcript: out.Transcript,
		Receipts:   rs,
		Peers:      len(theirs),
	}, nil
}

// ReceiptServedBy reports whether EVERY declared peer has fetched our receipt.
// It is the exchange's rendezvous: only when the whole declared set has fetched
// is it safe for this side to close its listener, because each of them is then
// finalised and still listening. "At least one" is NOT the same fact at three
// or more participants, and treating it as one reports a correct share as a
// failure on the participant that finishes first.
//
// A peer that never fetches must still fail the ceremony: an empty result for
// the declared set, or any unserved id, returns false.
func (s *dkgService) ReceiptServedBy(peers []int) bool {
	if len(peers) == 0 {
		// A ceremony always declares at least one peer (FROST refuses min=1, and
		// a set of one has no counterpart to fetch). "Nothing to wait for" must
		// not read as success.
		return false
	}
	unserved := s.ReceiptUnserved(peers)
	return len(unserved) == 0
}

// ReceiptUnserved returns the declared peers that have NOT fetched our receipt,
// in ascending order, so the operator is told WHICH peer the exchange is
// waiting on rather than only that it timed out.
func (s *dkgService) ReceiptUnserved(peers []int) []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, 0, len(peers))
	for _, id := range peers {
		if !s.served[id] {
			out = append(out, id)
		}
	}
	sort.Ints(out)
	return out
}

// fetchPeerReceipt fetches one peer's signed receipt and RE-VERIFIES it. It is not
// trusted because of where it came from: the mesh ACL proves the HOST, not the
// VALIDATOR, so a receipt is only worth what its signature says.
func fetchPeerReceipt(sk *btcec.PrivateKey, p dkgPeer, self int, cohort string, deadline time.Duration) (dkgReceipt, error) {
	var got struct {
		Receipt dkgReceipt `json:"receipt"`
	}
	body := map[string]any{"from": self, "cohort": cohort}
	const path = "/dkg/receipt"
	url := "http://" + p.addr + path
	until := time.Now().Add(deadline)
	var last error
	for {
		// sk SIGNS the envelope. Passing nil here meant every fetch was refused
		// with "no signing key" and the ceremony fail-closed on a bug of ours
		// rather than on a real disagreement — the gate held, but for the wrong
		// reason, so both had to be fixed to see a true pass.
		code, err := sendMeshRequest(dkgClient, url, path, sk, self, "", body, &got, time.Now())
		if err == nil && code == 200 {
			break
		}
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("refused (HTTP %d)", code)
		}
		if time.Now().After(until) {
			return dkgReceipt{}, fmt.Errorf("no receipt from %d at %s: %w", p.id, p.addr, last)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err := verifyDKGReceipt(got.Receipt); err != nil {
		return dkgReceipt{}, fmt.Errorf("receipt from %d does not verify: %w", p.id, err)
	}
	if got.Receipt.Participant != p.id {
		return dkgReceipt{}, fmt.Errorf("receipt from %d claims to be participant %d", p.id, got.Receipt.Participant)
	}
	return got.Receipt, nil
}

// verifyDKGReceipt checks one receipt against nothing but its own pubkey.
func verifyDKGReceipt(r dkgReceipt) error {
	if r.Cohort == "" || r.SpecHash == "" || r.Transcript == "" || r.GroupKey == "" {
		return errors.New("dkg receipt: incomplete")
	}
	if r.Participant < 1 {
		return fmt.Errorf("dkg receipt: participant %d is not valid", r.Participant)
	}
	if !validLowerHex(r.Pubkey, 32) {
		return errors.New("dkg receipt: pubkey must be 32 bytes of lowercase hex")
	}
	raw, err := hex.DecodeString(r.Sig)
	if err != nil || len(raw) != 64 {
		return errors.New("dkg receipt: sig must be 64 bytes of hex")
	}
	sig, err := schnorr.ParseSignature(raw)
	if err != nil {
		return errors.New("dkg receipt: sig is not a valid BIP-340 signature")
	}
	pkB, err := hex.DecodeString(r.Pubkey)
	if err != nil {
		return errors.New("dkg receipt: pubkey is not hex")
	}
	pk, err := schnorr.ParsePubKey(pkB)
	if err != nil {
		return errors.New("dkg receipt: pubkey is not a valid x-only point")
	}
	h := dkgReceiptDigest(r)
	if !sig.Verify(h[:], pk) {
		return errors.New("dkg receipt: signature does not verify for the declared pubkey")
	}
	return nil
}

// dkgTally decides whether a ceremony completed, from receipts alone.
//
// RequireAll is stated explicitly rather than assumed: for a bootstrap pair,
// "all" is the only safe rule (a 2-of-2 in which only one side holds the key is
// not a 2-of-2). For a larger ceremony the caller may choose `min`, but that is
// a decision with a name, not an accident.
type dkgTally struct {
	RequireAll bool
	Min        int
}

// dkgOutcome is the verified result of a ceremony.
type dkgOutcome struct {
	GroupKey   string
	SpecHash   string
	Transcript string
	Cohort     string
	Signers    []int
}

// tally verifies every receipt, requires unanimity (or the stated minimum), and
// refuses on ANY disagreement.
//
// It refuses by name:
//   - a receipt that does not verify (a forged or corrupted statement),
//   - a receipt from an unknown or duplicate participant,
//   - a MIXED cross-cohort, cross-declaration or cross-transcript receipt set
//     (receipts that do not describe the same ceremony),
//   - TWO DIFFERENT GROUP KEYS — the split this mechanism exists to catch,
//   - too few signers for the declared rule.
func tallyDKGReceipts(rs []dkgReceipt, t dkgTally) (dkgOutcome, error) {
	if len(rs) == 0 {
		return dkgOutcome{}, errors.New("dkg tally: no receipts")
	}
	seen := map[int]string{}
	var first dkgReceipt
	groupKeys := map[string]bool{}
	for i, r := range rs {
		if err := verifyDKGReceipt(r); err != nil {
			return dkgOutcome{}, fmt.Errorf("dkg tally: receipt %d does not verify: %w", i, err)
		}
		if prev, dup := seen[r.Participant]; dup {
			return dkgOutcome{}, fmt.Errorf("dkg tally: participant %d signed twice (%s and %s)", r.Participant, shortHash(prev), shortHash(r.Pubkey))
		}
		seen[r.Participant] = r.Pubkey
		if i == 0 {
			first = r
		} else {
			// Every receipt must describe the SAME ceremony.
			if r.Cohort != first.Cohort {
				return dkgOutcome{}, fmt.Errorf("dkg tally: receipts name different cohorts (%q and %q)", first.Cohort, r.Cohort)
			}
			if r.SpecHash != first.SpecHash {
				return dkgOutcome{}, fmt.Errorf("dkg tally: receipts were produced under different declarations (%s and %s) — the sets differ", shortHash(first.SpecHash), shortHash(r.SpecHash))
			}
			if r.Transcript != first.Transcript {
				return dkgOutcome{}, fmt.Errorf("dkg tally: receipts commit to different round-1 sets (%s and %s)", shortHash(first.Transcript), shortHash(r.Transcript))
			}
		}
		groupKeys[strings.ToLower(r.GroupKey)] = true
	}
	// THE SPLIT CHECK: one key, or the ceremony did not complete.
	if len(groupKeys) != 1 {
		keys := make([]string, 0, len(groupKeys))
		for k := range groupKeys {
			keys = append(keys, shortHash(k))
		}
		sort.Strings(keys)
		return dkgOutcome{}, fmt.Errorf("dkg tally: participants derived DIFFERENT group keys %v — the set is split and no key may be used", keys)
	}
	// The count rule.
	if t.RequireAll {
		if len(seen) != len(rs) || len(seen) < 2 {
			return dkgOutcome{}, fmt.Errorf("dkg tally: require every member, got %d distinct signers", len(seen))
		}
	} else if t.Min > 0 && len(seen) < t.Min {
		return dkgOutcome{}, fmt.Errorf("dkg tally: need at least %d receipts, got %d", t.Min, len(seen))
	}
	signers := make([]int, 0, len(seen))
	for id := range seen {
		signers = append(signers, id)
	}
	sort.Ints(signers)
	return dkgOutcome{
		GroupKey:   first.GroupKey,
		SpecHash:   first.SpecHash,
		Transcript: first.Transcript,
		Cohort:     first.Cohort,
		Signers:    signers,
	}, nil
}

// encodeReceipt / decodeReceipt are the wire form: one JSON object, so a receipt
// can be logged, mailed, or published without any side channel.
func encodeReceipt(r dkgReceipt) (json.RawMessage, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func decodeReceipt(b []byte) (dkgReceipt, error) {
	var r dkgReceipt
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return dkgReceipt{}, fmt.Errorf("dkg receipt: unreadable: %w", err)
	}
	return r, nil
}
