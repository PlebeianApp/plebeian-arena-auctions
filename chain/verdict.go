package main

// The verdict-publish path: the WRITE half of the Nostr transport.  It
// publishes a validator's verdicts (kind 1445), the periodic state commitment
// (kind 1447), the ephemeral state pulse (kind 21447) and the escrow TERMS
// (kind 1448).  See notes/REPLY-nostr-verdict-contract.md and
// MERGED-PROTOCOL-SPEC.md §9, which fix this contract.
//
// THE CHAIN PUBLISHES NO MONEY RECEIPTS.  It commits an outcome and the elected
// coordinator signs it as a committee signature (kind 1451); the executor
// performs the swap and carries it to the mint.  Kinds 1443/1444 are retired
// with the settlement record (ADR 0012), and the chain cannot verify the swap.
//
// THE RULE THAT KEEPS IT HONEST: THE RELAY NOTIFIES, THE CHAIN DECIDES, THE
// ANCHOR PROVES.  The chain stays the source of truth for ordering, time and
// validity.  A verdict published here is a signed CLAIM about ALREADY-COMMITTED
// chain state; it is not a query result and it is not authoritative.  Three
// rules shape everything in this file, and they are non-negotiable:
//
//  1. PUBLISH ONLY AFTER COMMIT, ANCHORED TO THAT BLOCK.  A verdict carries the
//     committed height and the block hash of a COMMITTED block.  A claim a reorg
//     can contradict is worse than no claim, so we never publish for a pending
//     or uncommitted height.  The publisher (verdictpublish.go) enforces this by
//     reading ONLY the app's committed snapshot and refusing to emit a verdict
//     whose committed block hash it cannot yet read.
//
//  2. THE ANCHOR IS MANDATORY.  Every verdict and every state commitment
//     carries (height, hash).  A client MUST ignore an unanchored verdict --
//     ParseVerdict refuses it by name (ErrVerdictUnanchored), so the refusal is
//     assertable in a test.
//
//  3. VERDICTS ARE APPEND-ONLY.  Kind 1445 is a REGULAR kind (NIP-01 1000 <= n
//     < 10000): a relay stores every event and replaces nothing.  We do NOT
//     make 1445 parametrised-replaceable.  A lifecycle change (placed -> won ->
//     settled) is a NEW verdict event, and a client resolves latest-per-validator
//     for display.  This is what preserves the audit trail the whole security
//     argument rests on.
//
// Regular kinds, never the NIP-01 ephemeral range (20000-29999): khatru
// (`nak serve`) refuses an ephemeral EVENT with no matching live subscription
// ("mute: no one was listening for this") and does not buffer it.  A verdict
// that only exists while somebody happens to be subscribed is not a verdict.
//
// THE STATE PULSE (kind 21447) IS THE ONE EXCEPTION, and it is deliberate: it
// is a heartbeat, not a verdict, so its loss costs nothing and it is ephemeral
// by design (owner ruling, handover §8.1).  It never carries a verdict or a bid
// confirmation; the stored anchor stays the 1447 commitment.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// VerdictSchema is the content schema of a kind-1445 verdict event.
	VerdictSchema = "arena.verdict.v1"
	// StateCommitSchema is the content schema of a kind-1447 state commitment.
	StateCommitSchema = "arena.statecommit.v1"
	// StatePulseSchema is the content schema of a kind-21447 state pulse.
	StatePulseSchema = "arena.statepulse.v1"
	// ParamsSchema is the content schema of a kind-1448 params event.
	ParamsSchema = "arena.params.v1"
	// CommitteeSignatureSchema is the content schema of a kind-1451 committee
	// signature: the elected coordinator's FROST aggregate over one committed
	// outcome's SIG_ALL digest, plus the aggregation inputs an executor needs.
	CommitteeSignatureSchema = "arena.committee_signature.v1"
	// DerivedFromCommittedState states the determinism claim ON THE WIRE: the
	// outcome is a pure function of committed state, not a validator opinion.
	DerivedFromCommittedState = "committed_state"
	// StateCommitMaxInterval is the default maximum WALL-CLOCK gap between two
	// stored state commitments.  It is the heartbeat bound: blocks are produced
	// on demand, so a block-height cadence has no wall-time bound at all and an
	// idle chain could leave its committed clock stale indefinitely (handover
	// §1).  The publisher (verdictpublish.go) also commits whenever the height
	// moves, which is the more frequent case.
	StateCommitMaxInterval = 10 * time.Second
	// StateCommitEvery is the default cadence, in blocks, for re-publishing the
	// PARAMS event (kind 1448) so a long-lived chain without a terms change
	// still refreshes it.  It is NO LONGER the state-commitment gate: the
	// commitment is gated on a verdict, the first pass, a height move or the
	// StateCommitMaxInterval heartbeat (handover §1.4).  Publisher.every is
	// kept only for this params cadence.
	StateCommitEvery int64 = 100
)

// The four outcomes the state machine can decide.  Kept as plain strings so the
// value on the wire and the value in code cannot drift.
const (
	OutcomeWinner        = "winner"
	OutcomeReserveNotMet = "reserve_not_met"
	OutcomeCancelled     = "cancelled"
	OutcomeAborted       = "aborted"
)

// Named refusals.  A client ignores an unanchored verdict; naming the refusal
// lets a test assert exactly which rule fired.
var (
	ErrVerdictKind                    = errors.New("not_a_verdict_event")
	ErrVerdictBadSchema               = errors.New("bad_verdict_schema")
	ErrVerdictUnanchored              = errors.New("unanchored_verdict")
	ErrVerdictBadSignature            = errors.New("bad_verdict_signature")
	ErrVerdictNotInRoster             = errors.New("verdict_not_in_roster")
	ErrCommitmentKind                 = errors.New("not_a_state_commitment")
	ErrCommitmentBadSchema            = errors.New("bad_state_commitment_schema")
	ErrCommitmentBadSignature         = errors.New("bad_state_commitment_signature")
	ErrCommitmentUnanchored           = errors.New("unanchored_state_commitment")
	ErrPulseKind                      = errors.New("not_a_state_pulse")
	ErrPulseBadSchema                 = errors.New("bad_state_pulse_schema")
	ErrPulseBadSignature              = errors.New("bad_state_pulse_signature")
	ErrPulseUnanchored                = errors.New("unanchored_state_pulse")
	ErrPulseNotInRoster               = errors.New("state_pulse_not_in_roster")
	ErrParamsKind                     = errors.New("not_a_params_event")
	ErrParamsBadSchema                = errors.New("bad_params_schema")
	ErrParamsBadSignature             = errors.New("bad_params_signature")
	ErrParamsUnanchored               = errors.New("unanchored_params_event")
	ErrParamsNotInRoster              = errors.New("params_not_in_roster")
	ErrCommitteeSignatureKind         = errors.New("not_a_committee_signature")
	ErrCommitteeSignatureBadSchema    = errors.New("bad_committee_signature_schema")
	ErrCommitteeSignatureBadSignature = errors.New("bad_committee_signature_signature")
	ErrCommitteeSignatureUnanchored   = errors.New("unanchored_committee_signature")
	ErrCommitteeSignatureNotInRoster  = errors.New("committee_signature_not_in_roster")
	ErrCommitteeSignatureBadDigest    = errors.New("committee_signature_digest_mismatch")
	ErrCommitteeSignatureBadAggregate = errors.New("committee_signature_bad_aggregate")
)

// ValidatorKey is one roster entry: a validator's Nostr pubkey, its moniker and
// its 1-based index.  The roster lives in Params, so it is inside the AppHash:
// a state commitment (kind 1447) commits to the roster at that height, which is
// why a client needs no separate roster-verification pass in this increment
// (REPLY §3.4).
type ValidatorKey struct {
	Pubkey string `json:"pubkey"` // x-only Nostr pubkey (64 lowercase hex)
	Name   string `json:"name"`
	Index  int    `json:"index"` // 1..N
	// ConsensusPubkey is the ed25519 PUBLIC key of the CometBFT validator that
	// this roster member IS -- 64 lowercase hex, the same value the pairing
	// wire calls consensus_pubkey (pairing.go, PairAnnounceContent) and the
	// same one the node's config/priv_validator_key.json holds. Without it the
	// app knows who may SIGN a verdict but not who may PRODUCE A BLOCK, and a
	// member admitted to the FROST roster would be a co-signer and nothing
	// else -- the shape the owner's ruling forbids.
	//
	// It is COMMITTED (inside Params, hence inside the app hash), so the
	// consensus set FinalizeBlock derives is a pure function of committed
	// state on every node. Empty on a genesis written before this field
	// existed; InitChain then has nothing to bind and says so.
	//
	// omitempty and appended LAST are load-bearing, for the reason Cohorts
	// states in app.go: a Params that never carried the field must re-encode
	// byte-identically, or snapshot.go's re-encode check would refuse it.
	ConsensusPubkey string `json:"consensusPubkey,omitempty"`
	// FIPSNpub is this member's FIPS mesh identity: the bech32 npub
	// `fipsctl pub` prints, committed HERE so it is inside Params (the app
	// hash) and inside the membership admission digest (membershipAdmission
	// embeds []ValidatorKey). It is the ONLY value the validator admits to
	// the mesh ACL: a pairing request may name a different npub and it is
	// ignored (fipsadmission.go). Committing it is what makes "admit the
	// accepted member" a committed fact rather than a submitter's choice.
	//
	// Empty on a genesis written before this field existed; such a member
	// cannot be admitted to the mesh by the validator and the reconciler
	// reports nothing for it. omitempty and appended LAST are load-bearing:
	// a Params that never carried the field re-encodes byte-identically, so
	// snapshot.go's re-encode check still passes.
	FIPSNpub string `json:"fipsNpub,omitempty"`
}

// Roster returns the validator pubkeys as a set, for the client-side check.
func (p Params) Roster() map[string]ValidatorKey {
	out := make(map[string]ValidatorKey, len(p.Validators))
	for _, v := range p.Validators {
		out[v.Pubkey] = v
	}
	return out
}

// IsValidator reports whether pubkey is on the roster.
func (p Params) IsValidator(pubkey string) bool {
	_, ok := p.Roster()[pubkey]
	return ok
}

// Verdict is what committed state decides about one auction.  It is derived
// ONLY from committed state -- no clocks, no node-local data -- so two honest
// validators given the same state derive the same verdict.  That is the
// determinism property that makes a quorum of verdicts meaningful.
type Verdict struct {
	AuctionID string
	BidID     string // "" when the auction has no winning bid
	Outcome   string
}

// DeriveVerdict returns the verdict the committed state implies for auctionID,
// or ok=false when the auction has not closed (no verdict exists yet, so
// nothing should be published).  It reads only s, and it is deliberately total
// and side-effect free:
//
//   - a closed auction with a winning bid  -> winner (bid_id = the winning bid)
//   - a closed auction with no winning bid -> reserve_not_met (no bid_id)
//
// cancelled/aborted are reserved for the funding-abort path (kind 1446); they
// are not reachable from closeDue today, so this function never invents them.
// Because it is a pure function of committed state, two validators that agree on
// the state agree on the verdict -- the property the whole publish path rests
// on, and the first thing a reviewer should ask for.
func DeriveVerdict(s *State, auctionID string) (Verdict, bool) {
	au := s.Auctions[auctionID]
	if au == nil || au.Status != "closed" {
		return Verdict{}, false
	}
	if au.Winner != "" {
		return Verdict{AuctionID: au.ID, BidID: au.Winner, Outcome: OutcomeWinner}, true
	}
	return Verdict{AuctionID: au.ID, Outcome: OutcomeReserveNotMet}, true
}

// VerdictContent is the exact content JSON of a kind-1445 verdict event.
type VerdictContent struct {
	Schema            string  `json:"schema"`
	AuctionID         string  `json:"auction_id"`
	BidID             string  `json:"bid_id"`
	Outcome           string  `json:"outcome"`
	PayoutTokenSHA256 *string `json:"payout_token_sha256"` // null when no payout is claimed
	Height            int64   `json:"height"`
	BlockHash         string  `json:"block_hash"`
	DerivedFrom       string  `json:"derived_from"`
}

// StateCommitmentContent is the exact content JSON of a kind-1447 state commit.
type StateCommitmentContent struct {
	Schema  string `json:"schema"`
	Height  int64  `json:"height"`
	AppHash string `json:"app_hash"`
	Time    int64  `json:"time"`
}

// StatePulseContent is the exact content JSON of a kind-21447 state pulse.  The
// anchor (height + app hash) is mandatory, exactly as on the commitment it
// twins; only the kind and the schema differ.  Time is the wall clock at which
// the pulse was signed and is what advances between two pulses at ONE height.
type StatePulseContent struct {
	Schema  string `json:"schema"`
	Height  int64  `json:"height"`
	AppHash string `json:"app_hash"`
	Time    int64  `json:"time"`
}

// ParamsContent is the exact content JSON of a kind-1448 params event: the
// escrow's TERMS, not a hash of them.  The market app reads every term from the
// relay alone (handover §4), so this event is the relay source for the FROST
// escrow key, the mint and keyset, the window and duration bounds, the proof
// cap, the threshold and the validator roster.  The anchor (height, app_hash)
// is the SAME one the commitment published in the same pass carries, so a
// client that reads params + height can tell they belong together: the terms
// here are the terms committed in THAT app hash (handover §4 consistency rule).
type ParamsContent struct {
	Schema        string `json:"schema"`
	Height        int64  `json:"height"`
	AppHash       string `json:"app_hash"`
	ParamsVersion string `json:"params_version"`
	// PrevParamsVersion is the lineage link: the params_version of the
	// generation this one REPLACED, and EMPTY on the first generation (there is
	// no predecessor). Unlike the committed Params field it is deliberately NOT
	// omitempty on the wire: a client must be able to distinguish "no
	// predecessor" ("") from "a publisher that predates this field" (key
	// absent), and spec Item 7 treats those two cases differently.
	PrevParamsVersion string `json:"prev_params_version"`
	GroupKey          string `json:"group_key"`
	MintURL           string `json:"mint_url"`
	// MintOrigin is the DIAL-ABLE origin a browser client should use for this
	// chain's mint, when it differs from the committed MintURL (a genesis-bound
	// loopback URL a public-origin page may not reach). It is content-ONLY and
	// deliberately NOT a Params field: it must not move params_version or the
	// app hash. Empty means "dial MintURL".
	MintOrigin string            `json:"mint_origin,omitempty"`
	KeysetID   string            `json:"keyset_id"`
	Keys       map[string]string `json:"keys"`
	// InputFeePpk is NUT-02's input_fee_ppk for the pinned keyset, published so
	// a relay-only client derives the same dust floor keysetDustFloor(ppk) the
	// chain enforces when it decides whether a v4v row is paid or deferred
	// (spec §6, R1-R5). It is a committed term (it is also in Params, so it
	// moves params_version).
	InputFeePpk int64 `json:"input_fee_ppk"`
	// SettlementSafetySec is how long after the end a bid itself establishes
	// the settlement must land; BidToConsensusLatencySec covers the bidder's
	// clock to the admitting block (spec §2.1).
	SettlementSafetySec      int64 `json:"settlement_safety_sec"`
	BidToConsensusLatencySec int64 `json:"bid_to_consensus_latency_sec"`
	// MinIncrementBps is the minimum raise over the current top, in basis
	// points of that top: admission requires max(1 sat, ceil(top * bps /
	// 10000)).  It is a committed term (it rides in the app hash with Params),
	// published here as the EFFECTIVE value, so a client reads 200 for the
	// default rather than the 0 that means "unset" inside Params.
	MinIncrementBps int64          `json:"min_increment_bps"`
	MinWindowSec    int64          `json:"min_window_sec"`
	MaxWindowSec    int64          `json:"max_window_sec"`
	MinDurationSec  int64          `json:"min_duration_sec"`
	MaxDurationSec  int64          `json:"max_duration_sec"`
	MaxProofs       int            `json:"max_proofs"`
	Threshold       int            `json:"threshold"`
	Validators      []ValidatorKey `json:"validators"`

	// The create-content rules below are CODE, not committed terms: they are
	// the limits applyCreate enforces on every kind-1440 create, published
	// here so a relay-only client can pre-validate a create against the same
	// numbers the chain enforces instead of discovering a refusal afterwards.
	// They are built from the constants in createrules.go, so a client reads
	// them as the rules THIS validator builds its params events with.
	//
	// They are deliberately NOT in Params: paramsVersion digests Params, and
	// these rules are not part of the app hash, so publishing them must leave
	// every params_version unchanged.  A client that wants the committed terms
	// reads params_version; these tell it what the chain will accept next.
	MaxTitleChars       int    `json:"max_title_chars"`
	MaxDescriptionChars int    `json:"max_description_chars"`
	MaxImageChars       int    `json:"max_image_chars"`
	MaxCategoryChars    int    `json:"max_category_chars"`
	MaxNameChars        int    `json:"max_name_chars"`
	ImageRule           string `json:"image_rule"`
	StartPriceMin       int64  `json:"start_price_min"`
	StartPriceMax       int64  `json:"start_price_max"`
	IncrementMin        int64  `json:"increment_min"`
	IncrementMax        int64  `json:"increment_max"`
}

// paramsVersion is the CONTENT DIGEST of a Params value: the sha256 hex of its
// canonical JSON.  It is NOT a counter -- there is no version number to bump,
// because the terms are simply whatever the committed state says they are at
// the height the event names.  A client compares the params it TRUSTS against
// the commitment it trusts by this value: the same digest means the terms it
// holds are the terms in that app hash, and a differing digest means they are
// stale.  json.Marshal is deterministic here (map keys sorted, struct fields in
// declaration order), so every validator computes the same digest for the same
// Params -- which is the whole point of putting it on the wire.
func paramsVersion(p Params) string {
	// Params cannot fail to marshal for committed state: it is strings, ints,
	// string maps and a json.RawMessage that already came from JSON.
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NostrPubkeyHex is the x-only Nostr pubkey (64 lowercase hex) for a secp256k1
// key.  This is the identity a validator signs its verdicts under, and the key
// a client roster-checks.
func NostrPubkeyHex(sk *btcec.PrivateKey) string {
	return hex.EncodeToString(schnorr.SerializePubKey(sk.PubKey()))
}

// verdictKeyFile is a validator's own verdict-signing key, written by
// `arena init` to that validator's home.  Like the FROST share it is per
// validator: a verdict signed under one key must stay distinguishable from a
// verdict signed under another, so there is never a shared publisher key.  One
// shared publisher would make a forged verdict indistinguishable from a real
// one, and the quorum argument would collapse.
type verdictKeyFile struct {
	Pubkey string `json:"pubkey"` // x-only Nostr pubkey (64 lowercase hex)
	Secret string `json:"secret"` // secp256k1 secret scalar (32-byte hex)
}

// loadVerdictKey reads a verdict-signing key from disk.
func loadVerdictKey(path string) (*btcec.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f verdictKeyFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(f.Secret)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("verdict key: secret must be 32-byte hex")
	}
	sk, _ := btcec.PrivKeyFromBytes(raw)
	if NostrPubkeyHex(sk) != f.Pubkey {
		return nil, errors.New("verdict key: pubkey does not match the secret")
	}
	return sk, nil
}

// SignEvent builds and BIP-340 signs a Nostr event with this module's canonical
// serializer, so the event id and signature are exactly what Event.Verify
// accepts.  It is the one signer both the verdict and the commitment use.
func SignEvent(sk *btcec.PrivateKey, kind int, content string, tags [][]string, at int64) (*Event, error) {
	ev := &Event{Pubkey: NostrPubkeyHex(sk), CreatedAt: at, Kind: kind, Tags: tags, Content: content}
	h := sha256.Sum256([]byte(ev.Serialize()))
	ev.ID = hex.EncodeToString(h[:])
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		return nil, err
	}
	ev.Sig = hex.EncodeToString(sig.Serialize())
	return ev, nil
}

// BuildVerdictEvent builds a signed kind-1445 verdict event.  The height and
// block hash are MANDATORY: an empty block hash or a non-positive height is an
// error here, so an unanchored verdict cannot be built at all.  The event is
// signed under sk -- the validator's OWN key.  There is never one shared
// publisher key: a forged verdict must stay distinguishable from a real one.
func BuildVerdictEvent(sk *btcec.PrivateKey, v Verdict, height int64, blockHash string, payoutTokenSHA256 *string, at int64) (*Event, error) {
	if height <= 0 || blockHash == "" {
		return nil, ErrVerdictUnanchored
	}
	if v.AuctionID == "" || v.Outcome == "" {
		return nil, fmt.Errorf("verdict needs an auction id and an outcome")
	}
	c := VerdictContent{
		Schema:            VerdictSchema,
		AuctionID:         v.AuctionID,
		BidID:             v.BidID,
		Outcome:           v.Outcome,
		PayoutTokenSHA256: payoutTokenSHA256,
		Height:            height,
		BlockHash:         blockHash,
		DerivedFrom:       DerivedFromCommittedState,
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"auction", v.AuctionID},
	}
	// The bid tag is omitted for a no-bid / aborted auction (REPLY §3.2).
	if v.BidID != "" {
		tags = append(tags, []string{"bid", v.BidID})
	}
	tags = append(tags,
		[]string{"height", strconv.FormatInt(height, 10)},
		[]string{"hash", blockHash},
		[]string{"outcome", v.Outcome},
		[]string{"p", NostrPubkeyHex(sk)},
	)
	return SignEvent(sk, KindOutcome, string(body), tags, at)
}

// ParseVerdict reads a kind-1445 event as a client would: it verifies the
// signature, the schema, and the MANDATORY anchor, and refuses by name when the
// anchor is missing.  roster, when non-nil, additionally checks membership.
func ParseVerdict(ev *Event, roster map[string]ValidatorKey) (*VerdictContent, error) {
	if ev == nil || ev.Kind != KindOutcome {
		return nil, ErrVerdictKind
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerdictBadSignature, err)
	}
	var c VerdictContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, ErrVerdictBadSchema
	}
	if c.Schema != VerdictSchema {
		return nil, fmt.Errorf("%w: %q", ErrVerdictBadSchema, c.Schema)
	}
	// The anchor is read from the TAGS (indexable) and cross-checked against the
	// content, so a relay that re-framed one cannot hide the other.
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	if !okH || !okHash || tagHeight == "" || tagHash == "" || c.Height <= 0 || c.BlockHash == "" {
		return nil, ErrVerdictUnanchored
	}
	if tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.BlockHash {
		return nil, ErrVerdictUnanchored
	}
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrVerdictNotInRoster, ev.Pubkey)
	}
	return &c, nil
}

// BuildStateCommitmentEvent builds a signed kind-1447 state commitment.  The
// anchor (height + app hash) is mandatory, as on a verdict.
func BuildStateCommitmentEvent(sk *btcec.PrivateKey, height int64, appHashHex string, at int64) (*Event, error) {
	if height <= 0 || appHashHex == "" {
		return nil, ErrCommitmentUnanchored
	}
	c := StateCommitmentContent{Schema: StateCommitSchema, Height: height, AppHash: appHashHex, Time: at}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"height", strconv.FormatInt(height, 10)},
		{"hash", appHashHex},
		{"p", NostrPubkeyHex(sk)},
	}
	return SignEvent(sk, KindStateCommit, string(body), tags, at)
}

// ParseStateCommitment reads a kind-1447 event, verifying signature, schema and
// the mandatory anchor.
func ParseStateCommitment(ev *Event, roster map[string]ValidatorKey) (*StateCommitmentContent, error) {
	if ev == nil || ev.Kind != KindStateCommit {
		return nil, ErrCommitmentKind
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCommitmentBadSignature, err)
	}
	var c StateCommitmentContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, ErrCommitmentBadSchema
	}
	if c.Schema != StateCommitSchema {
		return nil, fmt.Errorf("%w: %q", ErrCommitmentBadSchema, c.Schema)
	}
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	if !okH || !okHash || tagHeight == "" || tagHash == "" || c.Height <= 0 || c.AppHash == "" {
		return nil, ErrCommitmentUnanchored
	}
	if tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.AppHash {
		return nil, ErrCommitmentUnanchored
	}
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrVerdictNotInRoster, ev.Pubkey)
	}
	return &c, nil
}

// CommitteeSignatureInput is one committed escrow input in the SIG_ALL order.
type CommitteeSignatureInput struct {
	Secret string `json:"secret"`
	C      string `json:"C"`
}

// CommitteeSignatureOutput is one committed template output in template order.
type CommitteeSignatureOutput struct {
	Amount int64  `json:"amount"`
	B      string `json:"B_"`
}

// CommitteeSignatureContent is the exact content JSON of a kind-1451 committee
// signature.  It carries the aggregate AND the ordered SIG_ALL inputs an
// executor needs, so a wallet or facilitator can reconstruct the digest without
// guessing the committed ordering.
type CommitteeSignatureContent struct {
	Schema    string                     `json:"schema"`
	Bid       string                     `json:"bid"`
	Auction   string                     `json:"auction"`
	Outcome   string                     `json:"outcome"`
	Height    int64                      `json:"height"`
	BlockHash string                     `json:"block_hash"`
	AppHash   string                     `json:"app_hash"`
	Digest    string                     `json:"digest"`
	Signature string                     `json:"signature"`
	Inputs    []CommitteeSignatureInput  `json:"inputs"`
	Outputs   []CommitteeSignatureOutput `json:"outputs"`
}

// committeeSignatureDigest is the frozen digest: sha256 over each input's
// secret||C followed by each output's decimal amount||B_, exactly the NUT-11
// SIG_ALL message the chain already signs.  It is the same bytes as
// sigAllMessage/arenaSigAllDigest, so a 1451 digest covers exactly the message
// the committee signs.
func committeeSignatureDigest(inputs []CommitteeSignatureInput, outputs []CommitteeSignatureOutput) string {
	var sb strings.Builder
	for _, in := range inputs {
		sb.WriteString(in.Secret)
		sb.WriteString(in.C)
	}
	for _, out := range outputs {
		sb.WriteString(strconv.FormatInt(out.Amount, 10))
		sb.WriteString(out.B)
	}
	d := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(d[:])
}

// BuildCommitteeSignatureEvent builds a signed kind-1451 committee signature.
// The anchor (height + block hash) and the aggregate are mandatory: an
// unanchored signature cannot be built at all.  The event is signed under sk --
// the elected coordinator's own verdict key.
func BuildCommitteeSignatureEvent(sk *btcec.PrivateKey, c CommitteeSignatureContent, at int64) (*Event, error) {
	if c.Height <= 0 || c.BlockHash == "" {
		return nil, ErrCommitteeSignatureUnanchored
	}
	if !lowerHex(c.Bid, 64) || !lowerHex(c.BlockHash, 64) || !lowerHex(c.AppHash, 64) ||
		!lowerHex(c.Digest, 64) || !lowerHex(c.Signature, 128) {
		return nil, fmt.Errorf("%w: ids, hashes, digest and signature must be lowercase hex", ErrCommitteeSignatureBadSchema)
	}
	if c.Outcome != "settle" && c.Outcome != "refund" {
		return nil, fmt.Errorf("%w: outcome %q", ErrCommitteeSignatureBadSchema, c.Outcome)
	}
	if len(c.Inputs) == 0 || len(c.Outputs) == 0 || len(c.Outputs) > 64 {
		return nil, fmt.Errorf("%w: inputs/outputs count", ErrCommitteeSignatureBadSchema)
	}
	if got := committeeSignatureDigest(c.Inputs, c.Outputs); got != c.Digest {
		return nil, fmt.Errorf("%w: digest %s does not cover the inputs and outputs", ErrCommitteeSignatureBadDigest, c.Digest)
	}
	c.Schema = CommitteeSignatureSchema
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"bid", c.Bid},
		{"auction", c.Auction},
		{"outcome", c.Outcome},
		{"height", strconv.FormatInt(c.Height, 10)},
		{"hash", c.BlockHash},
		{"p", NostrPubkeyHex(sk)},
	}
	return SignEvent(sk, KindCommitteeSignature, string(body), tags, at)
}

// ParseCommitteeSignature reads a kind-1451 event as an executor would: it
// verifies the event signature, the schema, the mandatory anchor, the roster
// membership, the digest over the ordered inputs/outputs, and the FROST
// aggregate under groupKey.  The anchor is read from the TAGS and cross-checked
// against the content, so a relay that re-framed one cannot hide the other.
func ParseCommitteeSignature(ev *Event, roster map[string]ValidatorKey, groupKey string) (*CommitteeSignatureContent, error) {
	if ev == nil || ev.Kind != KindCommitteeSignature {
		return nil, ErrCommitteeSignatureKind
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCommitteeSignatureBadSignature, err)
	}
	var c CommitteeSignatureContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, ErrCommitteeSignatureBadSchema
	}
	if c.Schema != CommitteeSignatureSchema {
		return nil, fmt.Errorf("%w: %q", ErrCommitteeSignatureBadSchema, c.Schema)
	}
	tagBid, okBid := tagValue(ev.Tags, "bid")
	tagAuction, okAuction := tagValue(ev.Tags, "auction")
	tagOutcome, okOutcome := tagValue(ev.Tags, "outcome")
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	if !okBid || !okAuction || !okOutcome || !okH || !okHash ||
		tagBid != c.Bid || tagAuction != c.Auction || tagOutcome != c.Outcome ||
		tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.BlockHash {
		return nil, ErrCommitteeSignatureUnanchored
	}
	if c.Height <= 0 || c.BlockHash == "" || c.AppHash == "" || c.Bid == "" || c.Auction == "" {
		return nil, ErrCommitteeSignatureUnanchored
	}
	if c.Outcome != "settle" && c.Outcome != "refund" {
		return nil, fmt.Errorf("%w: outcome %q", ErrCommitteeSignatureBadSchema, c.Outcome)
	}
	if !lowerHex(c.Bid, 64) || !lowerHex(c.BlockHash, 64) || !lowerHex(c.AppHash, 64) ||
		!lowerHex(c.Digest, 64) || !lowerHex(c.Signature, 128) {
		return nil, fmt.Errorf("%w: ids, hashes, digest and signature must be lowercase hex", ErrCommitteeSignatureBadSchema)
	}
	if len(c.Inputs) == 0 || len(c.Outputs) == 0 || len(c.Outputs) > 64 {
		return nil, fmt.Errorf("%w: inputs/outputs count", ErrCommitteeSignatureBadSchema)
	}
	if got := committeeSignatureDigest(c.Inputs, c.Outputs); got != c.Digest {
		return nil, fmt.Errorf("%w: digest %s does not cover the inputs and outputs", ErrCommitteeSignatureBadDigest, c.Digest)
	}
	dh, err := hex.DecodeString(c.Digest)
	if err != nil || len(dh) != 32 || !schnorrVerifyHash(dh, groupKey, c.Signature) {
		return nil, ErrCommitteeSignatureBadAggregate
	}
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrCommitteeSignatureNotInRoster, ev.Pubkey)
	}
	return &c, nil
}

// BuildStatePulseEvent builds a signed kind-21447 state pulse.  The anchor
// (height + app hash) is mandatory, exactly as on a state commitment, and the
// tags are the same height/hash/p triple; only the kind and the schema differ.
// The event is EPHEMERAL: the relay forwards it to live subscribers and stores
// nothing, so a pulse dropped for having no listener is a non-event.
func BuildStatePulseEvent(sk *btcec.PrivateKey, height int64, appHashHex string, at int64) (*Event, error) {
	if height <= 0 || appHashHex == "" {
		return nil, ErrPulseUnanchored
	}
	c := StatePulseContent{Schema: StatePulseSchema, Height: height, AppHash: appHashHex, Time: at}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"height", strconv.FormatInt(height, 10)},
		{"hash", appHashHex},
		{"p", NostrPubkeyHex(sk)},
	}
	return SignEvent(sk, KindStatePulse, string(body), tags, at)
}

// ParseStatePulse reads a kind-21447 event, verifying signature, schema and the
// mandatory anchor -- the same gate as ParseStateCommitment.
func ParseStatePulse(ev *Event, roster map[string]ValidatorKey) (*StatePulseContent, error) {
	if ev == nil || ev.Kind != KindStatePulse {
		return nil, ErrPulseKind
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPulseBadSignature, err)
	}
	var c StatePulseContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, ErrPulseBadSchema
	}
	if c.Schema != StatePulseSchema {
		return nil, fmt.Errorf("%w: %q", ErrPulseBadSchema, c.Schema)
	}
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	if !okH || !okHash || tagHeight == "" || tagHash == "" || c.Height <= 0 || c.AppHash == "" {
		return nil, ErrPulseUnanchored
	}
	if tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.AppHash {
		return nil, ErrPulseUnanchored
	}
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrPulseNotInRoster, ev.Pubkey)
	}
	return &c, nil
}

// BuildParamsEvent builds a signed kind-1448 params event carrying the escrow's
// terms.  The anchor (height + app hash) is mandatory, exactly as on a state
// commitment, and it must be the same height and app hash as the commitment
// published in the same pass, so a client can tell the terms and the commitment
// belong together (handover §4).  The event is a STORED (regular) kind: a client
// that was offline still finds the current terms.
func BuildParamsEvent(sk *btcec.PrivateKey, p Params, height int64, appHashHex string, mintOrigin string, at int64) (*Event, error) {
	if height <= 0 || appHashHex == "" {
		return nil, ErrParamsUnanchored
	}
	c := ParamsContent{
		Schema: ParamsSchema, Height: height, AppHash: appHashHex, ParamsVersion: paramsVersion(p),
		PrevParamsVersion: p.PrevParamsVersion,
		GroupKey:          p.GroupKey, MintURL: p.MintURL, MintOrigin: strings.TrimSpace(mintOrigin), KeysetID: p.KeysetID, Keys: p.Keys, InputFeePpk: p.InputFeePpk,
		SettlementSafetySec: p.SettlementSafetySec, BidToConsensusLatencySec: p.BidToConsensusLatencySec,
		MinIncrementBps: effectiveMinIncrementBps(p),
		MinWindowSec:    p.MinWindowSec, MaxWindowSec: p.MaxWindowSec,
		MinDurationSec: p.MinDurationSec, MaxDurationSec: p.MaxDurationSec,
		MaxProofs: p.MaxProofs, Threshold: p.Threshold, Validators: p.Validators,
		// From createrules.go: the same constants applyCreate enforces, never a
		// second copy of the numbers.
		MaxTitleChars: MaxTitleChars, MaxDescriptionChars: MaxDescriptionChars,
		MaxImageChars: MaxImageChars, MaxCategoryChars: MaxCategoryChars, MaxNameChars: MaxNameChars,
		ImageRule:     ImageRule,
		StartPriceMin: MinStartPrice, StartPriceMax: MaxStartPrice,
		IncrementMin: MinIncrement, IncrementMax: MaxIncrement,
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"height", strconv.FormatInt(height, 10)},
		{"hash", appHashHex},
		{"p", NostrPubkeyHex(sk)},
	}
	return SignEvent(sk, KindParams, string(body), tags, at)
}

// ParseParamsEvent reads a kind-1448 event as a client would: it verifies the
// signature and the schema, and cross-checks the tag anchor against the content
// anchor, refusing by name when they disagree -- so a relay that re-framed one
// cannot hide the other.  roster, when non-nil, additionally checks membership.
func ParseParamsEvent(ev *Event, roster map[string]ValidatorKey) (*ParamsContent, error) {
	if ev == nil || ev.Kind != KindParams {
		return nil, ErrParamsKind
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrParamsBadSignature, err)
	}
	var c ParamsContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, ErrParamsBadSchema
	}
	if c.Schema != ParamsSchema {
		return nil, fmt.Errorf("%w: %q", ErrParamsBadSchema, c.Schema)
	}
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	if !okH || !okHash || tagHeight == "" || tagHash == "" || c.Height <= 0 || c.AppHash == "" {
		return nil, ErrParamsUnanchored
	}
	if tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.AppHash {
		return nil, ErrParamsUnanchored
	}
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrParamsNotInRoster, ev.Pubkey)
	}
	return &c, nil
}

// ClientOutcome is what a relay-only client reconstructs from verdict events
// alone: the resolved outcome for one auction, and the height it was anchored
// to.  latest-per-validator is resolved here (append-only: the newest anchored
// verdict per validator wins for DISPLAY).
type ClientOutcome struct {
	AuctionID string
	Outcome   string
	BidID     string
	Height    int64
	BlockHash string
	Signers   []string
}

// verdictClaim is one validator's newest anchored verdict for an auction.
type verdictClaim struct {
	content *VerdictContent
	at      int64
	id      string
}

// ResolveOutcome folds a stream of relay events into one auction's outcome,
// using ONLY data read from the relay.  It ignores anything that is not a
// well-formed, anchored, roster-signed verdict for that auction (ParseVerdict
// is the gate).  latest-per-validator wins; ties break on created_at then id,
// so the fold is deterministic.
func ResolveOutcome(auctionID string, events []*Event, roster map[string]ValidatorKey) (ClientOutcome, bool) {
	perValidator := map[string]verdictClaim{}
	for _, ev := range events {
		if ev == nil || ev.Kind != KindOutcome {
			continue
		}
		if a, ok := tagValue(ev.Tags, "auction"); !ok || a != auctionID {
			continue
		}
		c, err := ParseVerdict(ev, roster)
		if err != nil {
			continue // unanchored / off-roster / malformed: ignore
		}
		prev, seen := perValidator[ev.Pubkey]
		if !seen || ev.CreatedAt > prev.at || (ev.CreatedAt == prev.at && ev.ID > prev.id) {
			perValidator[ev.Pubkey] = verdictClaim{content: c, at: ev.CreatedAt, id: ev.ID}
		}
	}
	if len(perValidator) == 0 {
		return ClientOutcome{}, false
	}
	signers := make([]string, 0, len(perValidator))
	for pubkey := range perValidator {
		signers = append(signers, pubkey)
	}
	sort.Strings(signers)

	// The quorum view: the outcome the most validators signed, ties broken by
	// the lexicographically smallest outcome for determinism.  A demo client
	// trusts the quorum (see REPLY §2); this is the same security model as the
	// chain's, relocated to the transport.
	counts := map[string]int{}
	for _, pubkey := range signers {
		counts[perValidator[pubkey].content.Outcome]++
	}
	chosen, bestCount := "", -1
	for _, outcome := range sortedKeys(counts, func(k string) string { return k }) {
		if counts[outcome] > bestCount {
			chosen, bestCount = outcome, counts[outcome]
		}
	}
	// The newest anchored verdict among the validators that signed that view.
	var best verdictClaim
	for _, pubkey := range signers {
		cl := perValidator[pubkey]
		if cl.content.Outcome != chosen {
			continue
		}
		if best.content == nil || cl.at > best.at || (cl.at == best.at && cl.id > best.id) {
			best = cl
		}
	}
	out := ClientOutcome{AuctionID: best.content.AuctionID, Outcome: best.content.Outcome, BidID: best.content.BidID,
		Height: best.content.Height, BlockHash: best.content.BlockHash, Signers: signers}
	return out, true
}

// sortedKeys returns the keys of m sorted by key(k); it exists so every fold
// over a map in this file is deterministic.
func sortedKeys[V any](m map[string]V, key func(string) string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}
