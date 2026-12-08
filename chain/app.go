package main

// The auction state machine. Every validator runs this identically; the
// AppHash (sha256 of the canonical JSON state) proves they agree.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
)

type Params struct {
	MintURL        string            `json:"mintUrl"`
	KeysetID       string            `json:"keysetId"`
	Keys           map[string]string `json:"keys"`
	GroupKey       string            `json:"groupKey"`    // FROST 3-of-4 escrow key (compressed hex); no single validator holds it
	FrostPublic    json.RawMessage   `json:"frostPublic"` // FROST public key package: group key + each validator's verifying share
	ValidatorNames []string          `json:"validatorNames"`
	MinWindowSec   int64             `json:"minWindowSec"` // anti-snipe window bounds (ADR 0009)
	MaxWindowSec   int64             `json:"maxWindowSec"`
	// SettlementSafetySec is how long after the end a bid itself establishes
	// the settlement must land, before the bidder's unilateral refund branch
	// opens (spec §2.1). It replaces LockMarginSec as the lock driver.
	SettlementSafetySec int64 `json:"settlementSafetySec"`
	// BidToConsensusLatencySec covers the gap between the bidder's clock and
	// the block that admits the bid (spec §2.1). It replaces lockGraceSec.
	BidToConsensusLatencySec int64 `json:"bidToConsensusLatencySec"`
	// LockMarginSec is retired as a lock driver: SettlementSafetySec is the
	// lock rule now (spec §10). It is kept only so an older genesis still
	// parses; it drives nothing.
	LockMarginSec  int64 `json:"lockMarginSec,omitempty"`
	MinDurationSec int64 `json:"minDurationSec"`
	MaxDurationSec int64 `json:"maxDurationSec"`
	MaxProofs      int   `json:"maxProofs"`
	Threshold      int   `json:"threshold"`
	// MinIncrementBps is the minimum raise a bid must add over the current top,
	// in BASIS POINTS of that top: the admission rule is
	// max(1 sat, ceil(HighAmount * MinIncrementBps / 10000)).  It lives in
	// Params, so it rides in the app hash and the publisher carries it in the
	// kind-1448 params event for the app to read live.  0 means unset, and the
	// chain then uses DefaultMinIncrementBps (200 = 2%); omitempty keeps an
	// unset value out of the encoding, so existing state re-encodes and hashes
	// byte-identically.
	MinIncrementBps int64 `json:"minIncrementBps,omitempty"`
	// InputFeePpk is NUT-02's input_fee_ppk for the pinned keyset: sats of
	// input fee per 1000 sats. It fixes the DUST FLOOR
	// keysetDustFloor(InputFeePpk) = ceil(InputFeePpk/1000)+1, the smallest
	// output worth minting/spending, which decides whether a v4v row's share is
	// paid by a leg or deferred to a later one (R1-R5, spec §6). It is
	// COMMITTED (it rides in the app hash) so the chain and the app derive the
	// same floor; omitempty keeps a zero-fee keyset's encoding -- and therefore
	// params_version -- byte-identical to a chain that never carried it.
	InputFeePpk int64 `json:"input_fee_ppk,omitempty"`
	// Validators is the verdict-publish roster (spec §9, REPLY §3.4): each
	// validator's own Nostr pubkey, moniker and index.  It lives in Params, so
	// it is inside the AppHash -- a state commitment (kind 1447) commits to the
	// roster at that height, which is why a client needs no separate roster
	// verification in this increment.  A verdict is signed under the validator's
	// OWN key from this list, never a shared publisher key.
	Validators []ValidatorKey `json:"validators,omitempty"`
	// Cohorts is the durable, APPEND-ONLY history of the validator sets the
	// chain has been on (spec Item 1). The top-level fields above are the
	// CURRENT set; a Cohort is a set that some committed bid may still be
	// escrowed under, so it must never be lost when the top-level fields are
	// repointed at a new cohort. A nil slice means the LEGACY state: the
	// top-level fields ARE the legacy key, until the first membership fact
	// materialises them as an entry (rule 3).
	//
	// omitempty and append-at-the-END are load-bearing, not style: a nil slice
	// is omitted by json.Marshal and Go emits fields in declaration order, so a
	// chain with no cohorts re-encodes byte-identically to one that predates
	// this field. snapshot.go refuses any state whose canonical encoding does
	// not re-encode byte-identically, so a field that changed the encoding of
	// existing state would be a hard fault.
	Cohorts []Cohort `json:"cohorts,omitempty"`
	// PrevParamsVersion is the paramsVersion() digest (verdict.go) of the
	// Params this generation SUPERSEDED -- the lineage of a repoint. It is set
	// in the SAME state transition that moves GroupKey (applyMembership,
	// membershipfact.go) and carried in the kind-1448 params event beside
	// ParamsVersion, so a client can tell that a newer generation descends from
	// the one it holds rather than adopting a faithful-looking stranger by
	// recency (spec Item 7).
	//
	// It is EMPTY on the first generation: there is no predecessor. That is the
	// honest statement, not a missing value. omitempty and append-at-the-END
	// are load-bearing for the same reason Cohorts states above: a chain that
	// has never repointed re-encodes byte-identically to one that predates
	// this field, so snapshot.go's re-encode check still passes.
	//
	// HONEST LIMITATION: this lineage is written by the SAME roster that signs
	// the event. A hostile generation that knows the digest it is replacing can
	// still forge a valid link. Lineage makes adoption traceable and
	// non-accidental -- it defeats the recency takeover by an unrelated
	// generation -- but it is NOT a substitute for the roster check, and must
	// not be read as proof of authorship.
	PrevParamsVersion string `json:"prevParamsVersion,omitempty"`
}

// Cohort is one durable validator set in Params.Cohorts: a snapshot of the
// set the chain was on, kept so a bid escrowed under it still resolves after
// the top-level fields have been repointed at a newer cohort.
type Cohort struct {
	ID          string          `json:"id"`
	Members     []ValidatorKey  `json:"members"`
	Threshold   int             `json:"threshold"`
	Max         int             `json:"max"`
	GroupKey    string          `json:"groupKey"`
	FrostPublic json.RawMessage `json:"frostPublic"`
	CreatedH    int64           `json:"createdH"`
	// Mint is the mint bundle this cohort's escrow is custodied by, frozen at
	// the moment the cohort is created. nil means "carries no mint" and is the
	// refusal ErrCohortNoMint, never a fallback to the top-level fields.
	//
	// It is a POINTER and appended LAST for the same load-bearing reason
	// Params.Cohorts states above: json.Marshal omits a nil pointer, so a
	// snapshot written before this field re-encodes byte-identically and
	// snapshot.go's re-encode check still passes. A pointer (rather than four
	// flat omitempty fields) makes presence atomic: a cohort cannot look
	// minted while its keyset is missing.
	Mint *MintBundle `json:"mint,omitempty"`
}

// MintBundle is one mint configuration: the URL, the keyset it pinned, that
// keyset's denomination keys and NUT-02's input fee. It is the unit a cohort
// freezes, so a bid's escrow settles at the mint its OWN cohort names even
// after the top-level Params fields have been repointed at a newer one.
//
// The JSON tags reuse the top-level spelling (app.go Params) so a bundle's
// fields map 1:1 onto the flat Params fields, but the bundle is NOT liftable
// into the kind-1448 params event verbatim: BuildParamsEvent builds a flat
// ParamsContent by per-field assignment (verdict.go).
type MintBundle struct {
	MintURL     string            `json:"mintUrl"`
	KeysetID    string            `json:"keysetId"`
	Keys        map[string]string `json:"keys"`
	InputFeePpk int64             `json:"input_fee_ppk,omitempty"`
}

// validate reports whether the bundle is a usable mint configuration: a
// non-empty mint URL that is an absolute http(s) URL with a host, a non-empty
// keyset id, at least one denomination key -- each a positive integer amount
// mapped to a compressed secp256k1 point -- and a non-negative input fee.
//
// It is the ONE validator the cohort resolution (mintBundleFor) and the
// membership fact's rotation check (checkMint) share, so the two rule sets
// cannot drift. checkMint adds exactly ONE rule on top (see there): canonicity.
//
// It deliberately does NOT require the URL to be CANONICAL (no trailing slash,
// no surrounding space). This validator runs against COMMITTED state, and both
// genesis writers (node.go cmdInit, pairboot.go buildPairParams) store the
// operator's `-mint` value VERBATIM, so a chain initialised with
// `-mint http://127.0.0.1:3338/` carries a trailing slash for the life of the
// chain. Requiring canonical form HERE would refuse every bid and every create
// on that chain -- a chain that worked before D1. Canonicity is a rule for a
// URL ENTERING the chain from the network, so it lives only in the fact path's
// checkMint, where a non-canonical spelling is refused before it is committed.
func (m MintBundle) validate() error {
	if normalizeMint(m.MintURL) == "" {
		return fmt.Errorf("mint bundle url %q is not a non-empty mint url", m.MintURL)
	}
	u, err := url.Parse(m.MintURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("mint bundle url %q is not an absolute http(s) URL with a host", m.MintURL)
	}
	if strings.TrimSpace(m.KeysetID) == "" {
		return errors.New("mint bundle names no keyset id")
	}
	if len(m.Keys) == 0 {
		return errors.New("mint bundle carries no keyset keys")
	}
	for amount, key := range m.Keys {
		// NUT-00 amounts are uint64: 2^63 is a legitimate denomination, so a
		// signed parse would refuse a real mint's largest key. ParseUint admits
		// the full range; the value 0 is still refused (no positive amount).
		n, err := strconv.ParseUint(amount, 10, 64)
		if err != nil || n == 0 {
			return fmt.Errorf("mint bundle keyset key %q is not a positive amount", amount)
		}
		if !isPubHex(key) {
			return fmt.Errorf("mint bundle keyset key for amount %s is not a compressed secp256k1 point", amount)
		}
	}
	if m.InputFeePpk < 0 {
		return fmt.Errorf("mint bundle input fee %d is negative", m.InputFeePpk)
	}
	return nil
}

// ErrCohortNoMint is the refusal for a cohort that carries no usable mint
// bundle. It is NEVER answered by falling back to the top-level Params fields:
// after a repoint those name the NEW cohort, so the fallback would settle an
// old cohort's escrow at a mint that does not custody it -- the class of error
// the per-cohort mint exists to remove. The precedent is electionRankFor
// (node.go), which refuses a cohort with no member list rather than
// substituting the chain-level roster: a broken state, not a legacy chain.
var ErrCohortNoMint = errors.New("cohort_no_mint")

// ErrMembershipUnknownCohort is the refusal for a bid that cannot be attributed
// to a cohort of this chain. Two shapes reach it, both on the RESOLUTION path:
//
//   - the bid names a non-empty cohort id that is not in Params.Cohorts; or
//   - Params.Cohorts is NOT empty (so the legacy set is an entry of it) and the
//     bid's own committed `pubkeys` tag matches no cohort -- or it carries no
//     usable tag at all.
//
// In both cases the bid's escrow cannot be placed, and resolving it from the
// top-level fields would name whichever set is current (the NEW one after a
// repoint) and silently misattribute it. It never belongs to a membership FACT:
// an ADDITION fact creates a cohort, so it cannot name an unknown one.
var ErrMembershipUnknownCohort = errors.New("membership_unknown_cohort")

// legacyCohortID is the id the pre-cohort top-level set is materialised under
// (spec §7.1). Ids are stable and never reused; the first membership fact
// creates cohort-2.
const legacyCohortID = "cohort-1"

// CohortByGroupKey returns the cohort whose GroupKey is groupKey, compared
// x-only: the parity byte is not part of the group identity, so a 02- and a
// 03-prefixed encoding of one point are the same group (groupKeyX). The second
// result is false when no cohort matches.
func (p Params) CohortByGroupKey(groupKey string) (Cohort, bool) {
	x := groupKeyX(groupKey)
	if x == "" {
		return Cohort{}, false
	}
	for _, c := range p.Cohorts {
		if groupKeyX(c.GroupKey) == x {
			return c, true
		}
	}
	return Cohort{}, false
}

// pubkeysTagOf returns the committee key named by the `pubkeys` tag of the
// first proof whose committed secret carries one, or "" when none does. That
// tag is the only durable record of which group a bid was locked under: a
// committed Bid stores no key of its own (sigall.go pins the tag to the
// committee key, tags[1][0] == "pubkeys").
func pubkeysTagOf(proofs []Proof) string {
	for _, pr := range proofs {
		var outer []json.RawMessage
		if err := json.Unmarshal([]byte(pr.Secret), &outer); err != nil || len(outer) != 2 {
			continue
		}
		var cond sigAllLockCondition
		if err := json.Unmarshal(outer[1], &cond); err != nil {
			continue
		}
		for _, tag := range cond.Tags {
			if len(tag) == 2 && tag[0] == "pubkeys" {
				return tag[1]
			}
		}
	}
	return ""
}

// legacyCohort renders the pre-cohort top-level set as a Cohort value.
// CreatedH is left 0 here; the materialisation sets it to the fact's anchor
// height.
//
// It is the ONE place the top-level mint fields legitimately ARE the legacy
// set -- the same rule already applied to GroupKey/FrostPublic/Members -- so
// the materialised entry freezes the mint the chain was on before any repoint.
func (p Params) legacyCohort() Cohort {
	return Cohort{
		ID:          legacyCohortID,
		Members:     p.Validators,
		Threshold:   p.Threshold,
		Max:         len(p.Validators),
		GroupKey:    p.GroupKey,
		FrostPublic: p.FrostPublic,
		Mint:        p.topLevelMintBundle(),
	}
}

// topLevelMintBundle snapshots the committed top-level mint fields as a
// MintBundle. It is the ONE bundle the legacy set was born with: legacyCohort
// freezes it into the materialised cohort-1, so the two must be byte-identical.
func (p Params) topLevelMintBundle() *MintBundle {
	return &MintBundle{
		MintURL:     p.MintURL,
		KeysetID:    p.KeysetID,
		Keys:        p.Keys,
		InputFeePpk: p.InputFeePpk,
	}
}

// ResolveBidCohort resolves the cohort a committed bid signs under. Precedence:
//
//  1. a non-empty cohort id WINS: it must name a present cohort, else the bid
//     is refused with ErrMembershipUnknownCohort;
//  2. with no id, the key in the bid's own committed proofs' `pubkeys` tag
//     selects the cohort by group key, compared x-only;
//  3. if no cohort matches AND Params.Cohorts is empty, the bid is on the
//     LEGACY set, which the top-level fields still describe. If Cohorts is NOT
//     empty the legacy set is already an entry of it, so an unmatched key is
//     UNKNOWN and the bid is refused with ErrMembershipUnknownCohort --
//     resolving it from the top-level fields would name whichever set is
//     current (the NEW one after a repoint) and silently misattribute the
//     escrow, which is the class of error this item exists to remove.
//
// The legacy case is NEVER resolved by comparing the bid's key to
// Params.GroupKey: after a repoint Params.GroupKey names the NEW cohort, so
// such a comparison would strand every pre-fact bid. Once the legacy set has
// been materialised (rule 3), the scan in (2) finds it by the bid's own key;
// the fallback (3) applies only while no cohort entry matches at all, i.e.
// before the first materialisation, when the top-level fields still ARE the
// legacy set.
func (p Params) ResolveBidCohort(cohortID string, proofs []Proof) (Cohort, error) {
	if cohortID != "" {
		for _, c := range p.Cohorts {
			if c.ID == cohortID {
				return c, nil
			}
		}
		return Cohort{}, ErrMembershipUnknownCohort
	}
	if key := pubkeysTagOf(proofs); key != "" {
		if c, ok := p.CohortByGroupKey(key); ok {
			return c, nil
		}
	}
	// Cohorts exist and the bid matched none of them -- whether it carried a
	// `pubkeys` tag naming an unknown key, or no usable tag at all. Once
	// anything has been materialised the legacy set IS an entry of Cohorts, so
	// neither kind of bid is a legacy bid: refuse it rather than attributing
	// the escrow to whatever the top-level fields happen to describe now.
	//
	// The guard must sit HERE and not inside the tag branch above: a bid with no
	// usable tag would otherwise reach the fallback below and be attributed to
	// the current -- i.e. after a repoint, the NEW -- cohort.
	if len(p.Cohorts) > 0 {
		return Cohort{}, ErrMembershipUnknownCohort
	}
	// Only while Cohorts is nil do the top-level fields themselves constitute
	// the legacy set.
	return p.legacyCohort(), nil
}

// CohortByID returns the cohort with this id, or false. The id is the durable
// handle a committed Bid carries; unlike a group key it survives a repoint.
func (p Params) CohortByID(id string) (Cohort, bool) {
	if id == "" {
		return Cohort{}, false
	}
	for _, c := range p.Cohorts {
		if c.ID == id {
			return c, true
		}
	}
	return Cohort{}, false
}

// bidCohortStamp is the cohort a NEW bid binds to: the id of the cohort whose
// key is the committed top-level GroupKey, or "" while the chain has no
// Cohorts at all. "" is what keeps a cohort-less chain's committed encoding
// byte-identical to one that predates the field, and it is the LEGACY state
// Item 1 rule 2 describes -- never an id invented for the top-level fields.
//
// It is "" EXACTLY when len(Cohorts) == 0. On a cohort-bearing chain whose
// top-level key matches no cohort it returns ErrMembershipUnknownCohort rather
// than "" (which is what it used to do, and which ResolveBidCohort then refused
// only at SETTLEMENT -- fail-closed but late). ResolveBidCohort deliberately
// does NOT special-case the legacy id, so a chain-level set must be reached
// through the nil-Cohorts fallback and never stamped as an id.
func (p Params) bidCohortStamp() (string, error) {
	if c, ok := p.CohortByGroupKey(p.GroupKey); ok {
		return c.ID, nil
	}
	if len(p.Cohorts) == 0 {
		return "", nil
	}
	return "", ErrMembershipUnknownCohort
}

// mintBundleFor resolves the mint bundle a cohort custodies its escrow with.
// It NEVER falls back to the top-level fields: a cohort with no bundle is the
// refusal ErrCohortNoMint, and a bundle that fails validate() (no URL, no
// keyset, no keys) is the same refusal -- the escrow cannot be placed.
func (p Params) mintBundleFor(c Cohort) (MintBundle, error) {
	if c.Mint == nil {
		return MintBundle{}, fmt.Errorf("%w: cohort %s carries no mint bundle", ErrCohortNoMint, c.ID)
	}
	if err := c.Mint.validate(); err != nil {
		return MintBundle{}, fmt.Errorf("%w: cohort %s: %v", ErrCohortNoMint, c.ID, err)
	}
	return *c.Mint, nil
}

// currentMintBundle is the bundle of the set the chain is ON now: the current
// cohort's mint (currentCohort), which is the legacy top-level bundle while no
// cohort record exists. It is what a NEW bid and a create are checked against.
func (p Params) currentMintBundle() (MintBundle, error) {
	c, err := p.currentCohort()
	if err != nil {
		return MintBundle{}, err
	}
	return p.mintBundleFor(c)
}

// escrowTerms is the escrow configuration a bid is bound to: the cohort whose
// group key its proofs are locked under, and the mint bundle that custodies
// them. Resolved once, from committed state, so no per-bid consumer can reach
// up to the live top-level fields.
type escrowTerms struct {
	Cohort Cohort
	Mint   MintBundle
}

// escrowTermsFor resolves, from committed state, the terms a COMMITTED bid
// settles under: the cohort its proofs are locked under (ResolveBidCohort) and
// that cohort's mint bundle. This is the settlement path's only resolution.
func (p Params) escrowTermsFor(b *Bid) (escrowTerms, error) {
	c, err := p.ResolveBidCohort(b.Cohort, b.Proofs)
	if err != nil {
		return escrowTerms{}, err
	}
	m, err := p.mintBundleFor(c)
	if err != nil {
		return escrowTerms{}, err
	}
	return escrowTerms{Cohort: c, Mint: m}, nil
}

// currentEscrowTerms resolves the terms a NEW bid binds to: the current cohort
// and its mint. It is what applyBid checks a bid against at admission.
func (p Params) currentEscrowTerms() (escrowTerms, error) {
	c, err := p.currentCohort()
	if err != nil {
		return escrowTerms{}, err
	}
	m, err := p.mintBundleFor(c)
	if err != nil {
		return escrowTerms{}, err
	}
	return escrowTerms{Cohort: c, Mint: m}, nil
}

// bidMint resolves the mint bundle a committed bid settles at.
func (p Params) bidMint(b *Bid) (MintBundle, error) {
	t, err := p.escrowTermsFor(b)
	if err != nil {
		return MintBundle{}, err
	}
	return t.Mint, nil
}

// repointMint moves the top-level mint fields to m. It is called ONLY from
// applyMembership, in the same transition that appends the new cohort and moves
// GroupKey, and only AFTER the pre-change set has been materialised -- so the
// old cohort keeps its own bundle and only NEW work sees the new mint.
func (s *State) repointMint(m MintBundle) {
	s.Params.MintURL = m.MintURL
	s.Params.KeysetID = m.KeysetID
	s.Params.Keys = m.Keys
	s.Params.InputFeePpk = m.InputFeePpk
}

// chainLevelLegacyCohort renders the top-level set for a chain with NO cohort
// record at all. It is the ONLY place the compiled frostLegacyMax/Min defaults
// survive: a genesis that predates the roster has no other source for a size
// or a quorum, and applying them anywhere else would silently hand a real
// cohort a legacy quorum -- the failure Item 3 exists to prevent.
func (p Params) chainLevelLegacyCohort() Cohort {
	c := p.legacyCohort()
	if len(c.Members) == 0 {
		c.Max = frostLegacyMax
		if c.Threshold <= 0 {
			c.Threshold = frostLegacyMin
		}
	}
	return c
}

// currentCohort is the set the chain is ON now: the cohort whose key is the
// committed top-level GroupKey, or the chain-level legacy set while no cohort
// record exists. It is what a NEW bid binds to and what startup uses to pick
// the node's own share.
func (p Params) currentCohort() (Cohort, error) {
	if c, ok := p.CohortByGroupKey(p.GroupKey); ok {
		return c, nil
	}
	if len(p.Cohorts) == 0 {
		return p.chainLevelLegacyCohort(), nil
	}
	return Cohort{}, ErrMembershipUnknownCohort
}

// releaseCohort resolves, from LIVE committed Params, the cohort a release
// signs under. It is the per-release resolution Item 3 requires: the
// coordinator must never act on a Params captured at genesis, because the
// genesis file is never rewritten by a committed fact and its key goes stale
// at the first repoint.
//
// cohortID is the id a committed Bid carries (or the legacy id a chain-level
// resolution minted). "" means the chain has no cohort record and the
// top-level fields ARE the set. A non-empty id that names no cohort is an
// integrity error, refused by name -- never attributed to whatever the
// top-level fields describe now.
func (p Params) releaseCohort(cohortID string) (Cohort, error) {
	if cohortID != "" {
		if c, ok := p.CohortByID(cohortID); ok {
			return c, nil
		}
		// A cohort-less chain has no Cohorts entry, yet ResolveBidCohort still
		// names its chain-level set legacyCohortID. That name resolves only
		// while no record exists: once one does, the legacy set is a real
		// entry and a missing id is genuinely unknown.
		if len(p.Cohorts) == 0 && cohortID == legacyCohortID {
			return p.chainLevelLegacyCohort(), nil
		}
		return Cohort{}, ErrMembershipUnknownCohort
	}
	if len(p.Cohorts) > 0 {
		return Cohort{}, ErrMembershipUnknownCohort
	}
	return p.chainLevelLegacyCohort(), nil
}

// committeeGroupKeyFor is the key a kind-1451 aggregate for bidID must verify
// under, resolved from committed state: the cohort the bid is escrowed on,
// never the chain-level top-level key (which names the NEW cohort after a
// repoint). ParseCommitteeSignature's callers hand it this key.
func committeeGroupKeyFor(st *State, bidID string) (string, error) {
	b, ok := st.Bids[bidID]
	if !ok {
		return "", fmt.Errorf("%w: no committed bid %s", ErrMembershipUnknownCohort, shortHex(bidID))
	}
	c, err := st.Params.ResolveBidCohort(b.Cohort, b.Proofs)
	if err != nil {
		return "", err
	}
	return c.GroupKey, nil
}

// MaterialiseLegacyCohort ensures the pre-change top-level set exists as a
// durable Cohorts entry (spec Item 1 rule 3) and returns its id. It is
// IDEMPOTENT by key: if an entry already matches the top-level key (x-only) it
// is REUSED, whatever its id, and nothing is appended.
//
// When nothing matches, one entry is appended: Max = len(Validators) (Params
// carries no Max; leaving it 0 would make groupMin refuse every release),
// CreatedH = anchorH (the fact's anchor height), Threshold = Params.Threshold,
// Members = Params.Validators, FrostPublic = the top-level one verbatim, the
// top-level MINT BUNDLE frozen into the entry (legacyCohort), and the §7.1 id.
//
// FREEZING THE MINT IS THE POINT OF CALLING THIS FIRST. applyMembership runs
// this BEFORE it repoints anything, so the entry captures the mint the chain
// was on BEFORE the transition; a rotation that repointed first would capture
// the NEW mint into cohort-1, which is the exact defect one level up.
//
// Every check runs BEFORE the append, so a refusal leaves Params.Cohorts
// untouched -- the same validate-before-mutate order applyCreate/applyBid use.
func (s *State) MaterialiseLegacyCohort(anchorH int64) (string, error) {
	p := s.Params
	if len(p.Validators) == 0 {
		return "", errors.New("materialise legacy cohort: the chain has no validator roster")
	}
	if groupKeyX(p.GroupKey) == "" {
		return "", errors.New("materialise legacy cohort: the chain has no legacy group key")
	}
	for _, c := range p.Cohorts {
		if groupKeyX(c.GroupKey) == groupKeyX(p.GroupKey) {
			return c.ID, nil // reuse by key; do not mint a second entry
		}
	}
	for _, c := range p.Cohorts {
		if c.ID == legacyCohortID {
			return "", fmt.Errorf("materialise legacy cohort: id %q is already taken by a different key", legacyCohortID)
		}
	}
	c := p.legacyCohort()
	c.CreatedH = anchorH
	s.Params.Cohorts = append(p.Cohorts, c)
	return c.ID, nil
}

// DefaultMinIncrementBps is the raise rule the chain enforces when
// Params.MinIncrementBps is unset (0): 200 basis points, i.e. 2% of the current
// top.  It is a code default, not committed state -- but effectiveMinIncrementBps
// resolves it before publication, so the kind-1448 params event always carries
// the number the chain actually enforces.
const DefaultMinIncrementBps int64 = 200

// effectiveMinIncrementBps is the raise rule actually in force: the committed
// Params value when it is set (positive), else the compiled default.
func effectiveMinIncrementBps(p Params) int64 {
	if p.MinIncrementBps > 0 {
		return p.MinIncrementBps
	}
	return DefaultMinIncrementBps
}

type Auction struct {
	ID           string   `json:"id"` // coordinate a = 1440:<seller>:<d>; the auction's stable identity
	Seller       string   `json:"seller"`
	SellerWallet string   `json:"sellerWallet"`
	SellerName   string   `json:"sellerName"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Image        string   `json:"image"`
	Category     string   `json:"category"`
	StartPrice   int64    `json:"startPrice"`
	MinIncrement int64    `json:"minIncrement"`
	CreatedAt    int64    `json:"createdAt"`
	CreatedH     int64    `json:"createdHeight"`
	EndAt        int64    `json:"endAt"`
	Mode         string   `json:"mode"`      // fixed | antisnipe (ADR 0009)
	WindowSec    int64    `json:"windowSec"` // antisnipe: a bid with less than this left resets the clock to it
	Status       string   `json:"status"`    // open | closed
	HighBid      string   `json:"highBid"`
	HighAmount   int64    `json:"highAmount"`
	Bids         []string `json:"bids"`
	Extensions   int      `json:"extensions"`
	Winner       string   `json:"winner"`          // bid id
	Voids        []string `json:"voids,omitempty"` // late bids, refundable at once (ADR 0007)
	ClosedAt     int64    `json:"closedAt"`
	ClosedH      int64    `json:"closedHeight"`
	// AcceptedH is the committed height at which the chain ACCEPTED this lot:
	// the height the ROOT create was applied at. It is the lot's acceptance
	// fact -- the anchor the chain publishes a kind-1449 arena.createadmit.v1
	// event at, so a reader learns from the chain itself that this auction is
	// being followed. It is set ONCE, in the root branch of applyCreate below,
	// and a supersession NEVER moves it: an already-accepted lot stays accepted
	// at its original height, however many times it is edited.
	//
	// omitempty is MANDATORY, not style, for exactly the reason the settle-when
	// and lot-state fields below state: snapshot.go's load path refuses any
	// state whose canonical encoding does not re-encode byte-identically, so a
	// field without it would make every existing data/app-state/*.json
	// unreadable and stop the live root restarting. It is zero on every lot
	// already in state when this field first ships, so an old snapshot loads
	// as-is; such a lot keeps AcceptedH == 0 forever (a supersession does not
	// fill it in), and the publisher's legacy path handles it -- see
	// verdictpublish.go's publishAccepts.
	AcceptedH int64 `json:"acceptedH,omitempty"`
	// Root pinning and supersession (owner decision 2026-11-12, spec §8). The
	// auction's identity is (seller, d); the FIRST 1440 event for it is the
	// root and its id is auction_root_event_id. Later 1440 events are
	// supersessions gated by the immutable allow-list, and this struct always
	// holds the latest ACCEPTED version — the one resolution a regular kind
	// does not get from the relay.
	D                string `json:"d"`                // the d tag = auction_id
	RootID           string `json:"rootId"`           // auction_root_event_id
	VersionID        string `json:"versionId"`        // event id of the canonical (latest accepted) version
	VersionCreatedAt int64  `json:"versionCreatedAt"` // created_at of that version; gates supersession order
	DurationSec      int64  `json:"durationSec"`      // frozen duration; EndAt is its materialisation
	// V4VSplit is the committed value-for-value payout schedule (spec §6). It is
	// set once, at the create, and is an IMMUTABLE money field (spec §8): no
	// later event may change it. Each row names a payout recipient and an
	// integer basis-point share; the seller keeps 10000-sum(allocationBps). A
	// `lightning` row names the recipient's x-only identity and a custodial
	// `destination` instead of a P2PK lock key and is never a settle output --
	// its share also falls to the seller remainder.
	// The bidder's pre-signed SETTLE template must carry the exact outputs of
	// the payable rows, so the money can only reach those recipients (see
	// verifySigAllBidTemplates).
	V4VSplit []CommittedSplitRow `json:"v4vSplit,omitempty"`
}

// OriginalEnd is the end time the CREATE implies: CreatedAt + DurationSec.
// Neither field ever moves -- applyCreate sets EndAt = now + c.DurationSec and
// CreatedAt = now, and a supersession never recomputes either -- so this is the
// lot's end as committed, whatever later anti-snipe bids did to EndAt.  A
// kind-1449 lot event carries it beside the CURRENT end so a reader can tell an
// extension from the original schedule.
func (au *Auction) OriginalEnd() int64 { return au.CreatedAt + au.DurationSec }

type Bid struct {
	ID       string  `json:"id"`
	Auction  string  `json:"auction"`
	Bidder   string  `json:"bidder"`
	Name     string  `json:"name"`
	Wallet   string  `json:"wallet"`
	Amount   int64   `json:"amount"`
	Proofs   []Proof `json:"proofs"`
	Locktime int64   `json:"locktime"`
	Height   int64   `json:"height"`
	Time     int64   `json:"time"`
	Status   string  `json:"status"` // leading | outbid | won | lost | void
	Extended bool    `json:"extended"`
	// The bidder's two pre-signed outcome transactions, carried verbatim in
	// the committed bid (spec §1.2/§2). Every validator re-derives each
	// template's digest and re-checks the bidder's signature at admission, so
	// the chain verifies the only two spends the escrow may ever make. A
	// template that re-locks to the committee key is forbidden (spec §4).
	OutcomeTemplates *sigAllOutcomeTemplates `json:"outcome_templates,omitempty"`
	// The per-bid lot state (kind 1449): the end THIS bid committed by
	// extending the lot and the lot's extension count right after that move.
	// Both are needed because a later bid moves au.EndAt again, so the current
	// EndAt cannot say what an earlier bid established.  omitempty is
	// MANDATORY here, not style: snapshot.go's load path refuses a state whose
	// canonical encoding does not re-encode byte-identically, so a field
	// without it would make every existing data/app-state/*.json unreadable.
	// Both are zero on every bid that did not extend, so an old snapshot loads
	// as-is.
	EstablishedEnd   int64 `json:"establishedEnd,omitempty"`   // the end this bid committed by extending the lot
	ExtensionOrdinal int   `json:"extensionOrdinal,omitempty"` // the lot's extension count after this bid's move (1 for the first)
	// Cohort is the id of the validator cohort this bid's escrow is bound to,
	// stamped by the CHAIN at admission from the committed top-level fields
	// (spec Item 3). BidContent has no cohort field, so a bidder cannot choose
	// one -- the chain assigns it, and that is what makes it trustworthy. It
	// is the durable record of which key this escrow settles under after the
	// top-level fields have been repointed at a newer cohort; the `pubkeys`
	// tag scan (ResolveBidCohort) is the fallback for a bid admitted before
	// the field existed.
	//
	// omitempty is MANDATORY, not style: "" is the LEGACY state (a bid on a
	// chain with no Cohorts), and snapshot.go refuses any state whose
	// canonical encoding does not re-encode byte-identically. Every bid
	// already in state when this field ships is zero, so an old snapshot
	// loads as-is.
	Cohort string `json:"cohort,omitempty"`
}

type Rejection struct {
	Height int64  `json:"height"`
	Time   int64  `json:"time"`
	Kind   int    `json:"kind"`
	Pubkey string `json:"pubkey"`
	Event  string `json:"event"`
	Reason string `json:"reason"`
}

// Height and Time are kept in memory and published, but hashed as zero
// (canonical): an empty block then leaves the app hash unchanged, so
// CometBFT does not need a block to prove it (ADR 0003 §1). They must stay
// the first two fields: publish() rewrites that prefix.
type State struct {
	Height     int64               `json:"height"`
	Time       int64               `json:"time"`
	Params     Params              `json:"params"`
	Auctions   map[string]*Auction `json:"auctions"`
	Order      []string            `json:"order"`
	Bids       map[string]*Bid     `json:"bids"`
	UsedY      map[string]string   `json:"usedY"`
	Rejections []Rejection         `json:"rejections"`
	TxCount    int64               `json:"txCount"`
}

func newState() *State {
	return &State{Auctions: map[string]*Auction{}, Bids: map[string]*Bid{}, UsedY: map[string]string{}, Rejections: []Rejection{}, Order: []string{}}
}

// canonical is the hashed encoding: the state with Height and Time zeroed.
// Go sorts map keys, so it is deterministic.
func (s *State) canonical() []byte {
	c := *s
	c.Height, c.Time = 0, 0
	b, _ := json.Marshal(&c)
	return b
}

func (s *State) hash() []byte {
	h := sha256.Sum256(s.canonical())
	return h[:]
}

const canonPrefix = `{"height":0,"time":0,`

// publish turns canonical bytes into the published state by filling in the
// height and time.
func publish(canon []byte, h, t int64) []byte {
	if !bytes.HasPrefix(canon, []byte(canonPrefix)) {
		return canon
	}
	out := make([]byte, 0, len(canon)+24)
	out = append(out, `{"height":`...)
	out = strconv.AppendInt(out, h, 10)
	out = append(out, `,"time":`...)
	out = strconv.AppendInt(out, t, 10)
	out = append(out, ',')
	return append(out, canon[len(canonPrefix):]...)
}

type App struct {
	abci.BaseApplication
	mu         sync.RWMutex
	st         *State
	committed  []byte  // canonical JSON of the last committed state (Height, Time zero)
	committedH int64   // height of that snapshot
	committedT int64   // its block time
	pending    []byte  // snapshot made in FinalizeBlock, published at Commit
	ledger     *ledger // per-block tx archive (ADR 0003 §4); nil in tests
	retain     int64   // keep this many blocks below the newest snapshot; 0 keeps all
	pendLines  []ledgerLine
	appHash    []byte
	// hash of committed; Info reports it with committedH (ADR 0003 §2)
	committedHash []byte
	snap          *snapshotter  // nil: no snapshots (tests)
	commitCh      chan struct{} // closed and replaced at every Commit (for /height?after=)
	// fips is the node's FIPS mesh ACL (nil in tests and on a node that has
	// no FIPS). It is a SIDE-EFFECT client, never an input to consensus: the
	// state transition above stays a pure function of committed facts, and
	// the admission it performs is a node-local consequence of the fact that
	// just committed. See fipsadmission.go.
	fips *FIPSMesh
	// fipsSig is the roster signature the ACL was last reconciled against, so
	// a block that does not change the committed identities does no ACL I/O.
	fipsSig string
}

// waitCommit blocks until the committed height is above after, the context
// ends or max passes; it returns the committed height then.
func (a *App) waitCommit(ctx context.Context, after int64, max time.Duration) int64 {
	t := time.NewTimer(max)
	defer t.Stop()
	for {
		a.mu.Lock()
		h := a.committedH
		if a.commitCh == nil {
			a.commitCh = make(chan struct{})
		}
		ch := a.commitCh
		a.mu.Unlock()
		if h > after {
			return h
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return h
		case <-t.C:
			return h
		}
	}
}

func NewApp() *App { return &App{st: newState()} }

// Snapshot is the published committed state (with its height and time).
func (a *App) Snapshot() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return publish(a.committed, a.committedH, a.committedT)
}

func (a *App) Read(f func(s *State)) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	f(a.st)
}

func (a *App) Info(context.Context, *abci.InfoRequest) (*abci.InfoResponse, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	// The committed height and hash: 0 on a fresh start (CometBFT replays
	// from genesis), or a restored snapshot's (it replays only what follows).
	return &abci.InfoResponse{Data: "arena-auctions", Version: "0.5.2", AppVersion: 1,
		LastBlockHeight: a.committedH, LastBlockAppHash: a.committedHash}, nil
}

func (a *App) InitChain(_ context.Context, req *abci.InitChainRequest) (*abci.InitChainResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st = newState()
	if err := json.Unmarshal(req.AppStateBytes, &a.st.Params); err != nil {
		return nil, fmt.Errorf("bad app_state: %w", err)
	}
	// STAGE F: the app's roster and the genesis validator set are the same
	// identities, and this is the only place genesis can say so. A mismatch is
	// refused BEFORE the state is published: running two disagreeing surfaces
	// is precisely the defect the ruling names.
	//
	// The response carries NO validator list. The genesis set is the one every
	// peer started from, and CometBFT treats a non-empty InitChainResponse
	// .Validators as a REPLACEMENT for it -- so returning the same list would
	// add a second, redundant authority over the opening set, and returning a
	// different one would silently contradict the file the peers agree on.
	// Recording and checking is the app's job here; changing the set is
	// FinalizeBlock's.
	if err := checkGenesisConsensus(a.st.Params.Validators, req.Validators); err != nil {
		return nil, err
	}
	a.committed = a.st.canonical()
	return &abci.InitChainResponse{}, nil
}

type CreateContent struct {
	Title        string `json:"title"`
	Description  string `json:"description"`
	Image        string `json:"image"`
	Category     string `json:"category"`
	StartPrice   int64  `json:"startPrice"`
	MinIncrement int64  `json:"minIncrement"`
	DurationSec  int64  `json:"durationSec"`
	Mode         string `json:"mode"`
	WindowSec    int64  `json:"windowSec"`
	SellerWallet string `json:"sellerWallet"`
	Name         string `json:"name"`
	// V4VSplit is the OPTIONAL committed value-for-value payout schedule (spec
	// §6). Each row is {role, recipientPubkey, allocationBps}; a `lightning` row
	// is {role: "lightning", recipientPubkey: <x-only identity>, destination,
	// allocationBps} instead (no usable P2PK lock key, never a settle output).
	// The seller keeps the remainder. It is validated by
	// validateV4VSplit, stored immutably on the auction, and reproduced exactly
	// by the bidder's pre-signed SETTLE template.
	V4VSplit []SplitRow `json:"v4vSplit,omitempty"`
	// MintURL is the mint this lot escrows against (spec §3.6, handover §6.4):
	// a ROOT create MUST name it and it must equal the mint the chain commits in
	// Params.MintURL, because a validator accepts a lot only if it trusts that
	// mint.  A supersession may omit it (the root already announced it) but must
	// not name a different one.  It is NOT stored on the Auction: the trusted
	// mint is committed state (Params), not per-lot state.
	MintURL string `json:"mintUrl,omitempty"`
	// Relays is the OPTIONAL list of relays the seller announces for the lot
	// (spec §3.6).  It is validated when present (ws:// or wss:// with a host,
	// at most MaxCreateRelays, no duplicates) and is NOT stored on the Auction:
	// cross-relay operation is a separate increment, so this is an announcement,
	// never committed routing.
	Relays []string `json:"relays,omitempty"`
}

type BidContent struct {
	Auction string  `json:"auction"`
	Amount  int64   `json:"amount"`
	Wallet  string  `json:"wallet"`
	Name    string  `json:"name"`
	Proofs  []Proof `json:"proofs"`
	// The bidder's pre-signed settle and refund transactions (spec §1.2). The
	// chain refuses a bid without them, and refuses any template not locked to
	// the committed seller (settle) or the bidder (refund) keys.
	OutcomeTemplates *sigAllOutcomeTemplates `json:"outcome_templates,omitempty"`
}

// closeTx is the validators' own "close what is due" transaction (ADR 0003
// §1): close:<auction id>:<endAt>:<unix seconds sent>. It is not a Nostr
// event, so the gateway's /api/tx (JSON only) cannot submit one.
const closePrefix = "close:"

type closeTx struct {
	Auction string
	EndAt   int64
	Sent    int64
}

func parseClose(tx []byte) (*closeTx, bool) {
	if !bytes.HasPrefix(tx, []byte(closePrefix)) || len(tx) > 128 {
		return nil, false
	}
	parts := strings.Split(string(tx[len(closePrefix):]), ":")
	if len(parts) != 3 || !lowerHex(parts[0], 64) {
		return nil, false
	}
	end, e1 := strconv.ParseInt(parts[1], 10, 64)
	sent, e2 := strconv.ParseInt(parts[2], 10, 64)
	if e1 != nil || e2 != nil {
		return nil, false
	}
	return &closeTx{parts[0], end, sent}, true
}

func makeClose(id string, endAt, now int64) []byte {
	return []byte(fmt.Sprintf("%s%s:%d:%d", closePrefix, id, endAt, now))
}

// lateBid marks a bid that lost the race on the ECONOMY alone: the lot was
// closed, the bidder is the seller, or the delta left the bidder below the
// position floor. At delivery it has already been verified in full (applyBid
// runs the escrow before it commits anything), so the chain records it as
// void and the validators can refund it at once (ADR 0007). At CheckTx the
// same marker is what the mempool short-circuit returns BEFORE any escrow
// work, so a refused-at-admission bid may never have had its escrow checked.
type lateBid struct{ reason string }

func (e *lateBid) Error() string { return e.reason }

// maxVoids caps the late bids one auction keeps; past it they are refused
// (the bidder reclaims after locktime, as before).
const maxVoids = 256

// decodeTx is the FIRST gate every tx passes (CheckTx and FinalizeBlock both
// call it), so a kind missing here is unreachable no matter what the dispatch
// switches below handle. KindMembership is the one INBOUND kind: a validator
// submits a membership fact as a tx, and ev.Verify() below is what
// authenticates its signer before the fact's own roster check runs.
func decodeTx(tx []byte) (*Event, error) {
	var ev Event
	if err := json.Unmarshal(tx, &ev); err != nil {
		return nil, errors.New("tx is not a Nostr event")
	}
	if ev.Kind != KindCreate && ev.Kind != KindBid && ev.Kind != KindMembership {
		return nil, fmt.Errorf("unsupported kind %d", ev.Kind)
	}
	if err := ev.Verify(); err != nil {
		return nil, err
	}
	return &ev, nil
}

// safeImage allows an empty image, a same-site path or an https URL made of
// URL-safe characters only, so it can never break out of an HTML attribute
// (internal audit A5).
func safeImage(s string) bool {
	if s == "" {
		return true
	}
	if !(strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//")) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~:/?#[]@!$&()*+,;=%", c) >= 0) {
			return false
		}
	}
	return true
}

func isPubHex(s string) bool {
	if len(s) != 66 || !(strings.HasPrefix(s, "02") || strings.HasPrefix(s, "03")) {
		return false
	}
	_, err := parsePub(s)
	return err == nil
}

// validD: the d tag (auction_id). NIP-01 addressable/parametrised-replaceable
// charset — [A-Za-z0-9_-], 1..64 chars. An auction whose d fails this is not
// an auction: the coordinate a = 1440:<seller>:<d> would not be parseable.
func validD(d string) bool {
	if len(d) < 1 || len(d) > 64 {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// coordOf is OUR coordinate convention for a regular kind: a =
// 1440:<seller_pubkey>:<d>. This is not NIP-01 addressability — 1440 is
// regular, so the relay replaces nothing and the latest accepted version must
// be resolved explicitly (spec §7, §8). The coordinate is the auction's stable
// identity: bids and the auction map are keyed by it, not by a mutable version
// event id.
func coordOf(seller, d string) string {
	return strconv.Itoa(KindCreate) + ":" + seller + ":" + d
}

// tagValue returns the first value of the named tag.
func tagValue(tags [][]string, name string) (string, bool) {
	for _, t := range tags {
		if len(t) >= 2 && t[0] == name {
			return t[1], true
		}
	}
	return "", false
}

// immutableFields is the allow-list's immutable half, remapped onto his current
// create payload (owner decision 2026-11-12, spec §8). The principle is
// display is mutable; money, time and cryptography are not:
//
//   - StartPrice        money  — the absolute floor every bid is checked against
//   - MinIncrement      money  — the step rule
//   - Mode              time   — fixed | antisnipe decides whether EndAt can move
//   - WindowSec         time   — the anti-snipe reset amount; EndAt derives from it
//   - DurationSec       time   — when a fixed lot closes
//   - SellerWallet      crypto — where settlement pays; the lock's refund/data key
//
// The d value and the seller are immutable structurally: they are the
// coordinate (seller, d), so changing either is a different auction, never an
// edit. Title, Description and Image are display and stay editable. Category
// and SellerName are judgement calls, both mutable (see the report): a
// category is metadata, and a display name is a display field with no bearing
// on money, time or the lock.
func immutableChanged(cur *Auction, c *CreateContent, mode string) string {
	switch {
	case c.StartPrice != cur.StartPrice:
		return "StartPrice"
	case c.MinIncrement != cur.MinIncrement:
		return "MinIncrement"
	case mode != cur.Mode:
		return "Mode"
	case c.WindowSec != cur.WindowSec:
		return "WindowSec"
	case c.DurationSec != cur.DurationSec:
		return "DurationSec"
	case strings.ToLower(c.SellerWallet) != cur.SellerWallet:
		return "SellerWallet"
	case splitImmutableChanged(cur, c.V4VSplit) != "":
		// The split is a money field (spec §8). It is checked here, in the one
		// immutability mechanism, so a supersession that changes who gets paid
		// is refused by name against the canonical version rather than being
		// silently accepted and then tripping the bid template check.
		return "V4VSplit"
	}
	return ""
}

// canonicalAuction resolves (seller, d) to the canonical auction: the latest
// 1440 event that passed the immutable check. Because 1440 is a regular kind,
// no relay performed this replacement for us, so the persisted state IS the
// resolution — a root that never existed, or an update that failed the check,
// simply never overwrote it, and the entity holds the last accepted version.
func (s *State) canonicalAuction(seller, d string) *Auction {
	return s.Auctions[coordOf(seller, d)]
}

// byRoot finds the auction whose root event id is rootID — or, as a
// convenience for callers that name the auction by its coordinate, the auction
// stored under that coordinate key. The validators' own close tx names an
// auction by its stable root id, not by a mutable version.
func (s *State) byRoot(rootID string) *Auction {
	if au := s.Auctions[rootID]; au != nil {
		return au
	}
	for _, au := range s.Auctions {
		if au.RootID == rootID {
			return au
		}
	}
	return nil
}

// applyCreate validates and (if apply) executes a 1440 create event at block
// time now.
//
// The auction's identity is (seller, d), keyed by the coordinate
// a = 1440:<seller>:<d>. The FIRST event for a coordinate is the ROOT; its
// event id is auction_root_event_id. A later event for the same coordinate is a
// SUPERSESSION: it must carry e = <auction_root_event_id> and may change only
// the allow-listed display fields. A change to any immutable field (money,
// time, cryptography) is refused with "immutable_field_changed <field>" and
// ignored — the state keeps the last accepted version.
func (s *State) applyCreate(ev *Event, now, height int64, apply bool) error {
	d, ok := tagValue(ev.Tags, "d")
	if !ok || !validD(d) {
		return errors.New("create needs a valid d tag")
	}
	coord := coordOf(ev.Pubkey, d)
	root, hasRoot := tagValue(ev.Tags, "e")

	var c CreateContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return errors.New("bad create content")
	}
	p := s.Params
	switch {
	case len(strings.TrimSpace(c.Title)) == 0 || len(c.Title) > MaxTitleChars:
		// The bound is formatted from the constant: the reason text a refusal
		// carries must never advertise a limit the check does not enforce.
		return fmt.Errorf("title required (max %d chars)", MaxTitleChars)
	case len(c.Description) > MaxDescriptionChars || len(c.Image) > MaxImageChars || len(c.Category) > MaxCategoryChars || len(c.Name) > MaxNameChars:
		return errors.New("field too long")
	case !safeImage(c.Image):
		return errors.New("image must be a same-site path or an https URL")
	case c.StartPrice < MinStartPrice || c.StartPrice > MaxStartPrice:
		return errors.New("start price out of range")
	case c.MinIncrement < MinIncrement || c.MinIncrement > MaxIncrement:
		return errors.New("increment out of range")
	case c.DurationSec < p.MinDurationSec || c.DurationSec > p.MaxDurationSec:
		return fmt.Errorf("duration must be %d-%d seconds", p.MinDurationSec, p.MaxDurationSec)
	case !isPubHex(strings.ToLower(c.SellerWallet)):
		return errors.New("seller wallet pubkey invalid")
	case c.Mode != "" && c.Mode != "fixed" && c.Mode != "antisnipe":
		return errors.New("mode must be fixed or antisnipe")
	case c.Mode == "antisnipe" && (c.WindowSec < p.MinWindowSec || c.WindowSec > p.MaxWindowSec):
		return fmt.Errorf("anti-snipe window must be %d-%d seconds", p.MinWindowSec, p.MaxWindowSec)
	case c.Mode != "antisnipe" && c.WindowSec != 0:
		return errors.New("a fixed-time lot has no anti-snipe window")
	}
	// The committed V4V split is optional but, when present, strictly
	// validated; a malformed split is refused by name (validateV4VSplit).
	split, err := validateV4VSplit(c.V4VSplit)
	if err != nil {
		return err
	}
	mode := c.Mode
	if mode == "" {
		mode = "fixed"
	}

	cur := s.Auctions[coord]
	// Mint trust and relay announcements (spec §3.6/§3.7, handover §6.4).  These
	// are create-content rules, checked AFTER the field rules above so a create
	// that is refused for its title still says so: the refusal reason a client
	// reads (kind 1450) must name the first thing that is wrong, and the CheckTx
	// "will be decided at delivery" note carries that same first reason.
	if err := s.checkCreateMintAndRelays(cur, &c); err != nil {
		return err
	}
	if cur == nil {
		// The root: the first 1440 for this (seller, d). It must not claim a
		// root it cannot know about — only a supersession carries e.
		if hasRoot {
			return errors.New("first create for this (seller, d) must not carry an e tag")
		}
		if !apply {
			return nil
		}
		end := now + c.DurationSec
		s.Auctions[coord] = &Auction{
			ID: coord, D: d, RootID: ev.ID, VersionID: ev.ID, VersionCreatedAt: ev.CreatedAt, DurationSec: c.DurationSec,
			Seller: ev.Pubkey, SellerWallet: strings.ToLower(c.SellerWallet), SellerName: c.Name,
			Title: c.Title, Description: c.Description, Image: c.Image, Category: c.Category,
			StartPrice: c.StartPrice, MinIncrement: c.MinIncrement, CreatedAt: now, CreatedH: height,
			EndAt: end, Mode: mode, WindowSec: c.WindowSec, Status: "open", Bids: []string{},
			V4VSplit: split, AcceptedH: height,
		}
		s.Order = append(s.Order, coord)
		return nil
	}

	// A supersession. It must point at the ROOT — not at whatever version it
	// last saw. That is what keeps bids (which also point at the root)
	// attached across an edit.
	if !hasRoot || root != cur.RootID {
		return errors.New("update must reference the auction root (e = auction_root_event_id)")
	}
	// Immutable check against the canonical (latest accepted) version. A
	// refused supersession is ignored, never applied: the state below stays
	// untouched, so the canonical auction remains the last accepted one.
	if f := immutableChanged(cur, &c, mode); f != "" {
		return fmt.Errorf("immutable_field_changed %s", f)
	}
	// Latest by created_at that passes the check: an edit no newer than the
	// canonical version does not win, and a replay is ignored.
	if ev.CreatedAt <= cur.VersionCreatedAt {
		return errors.New("stale update ignored")
	}
	if !apply {
		return nil
	}
	// Only display fields change; money, time and cryptography stay put, and
	// EndAt is never recomputed.  AcceptedH is deliberately NOT in this list:
	// an already-accepted lot stays accepted at its original height, and the
	// createadmit fact's anchor never moves for it.
	cur.Title, cur.Description, cur.Image, cur.Category, cur.SellerName = c.Title, c.Description, c.Image, c.Category, c.Name
	cur.VersionID, cur.VersionCreatedAt, cur.CreatedH = ev.ID, ev.CreatedAt, height
	return nil
}

// MaxCreateRelays bounds the relay list a create may announce (spec §3.6).  It
// is deliberately small: the announcement is a hint for a client, and a create
// that names an unbounded list is a denial-of-service shape, not a lot.
const MaxCreateRelays = 8

// normalizeMint normalises a mint URL for comparison: it drops a trailing slash
// (the ONLY normalisation, so nothing else is silently rewritten) and trims
// surrounding space.
func normalizeMint(u string) string { return strings.TrimRight(strings.TrimSpace(u), "/") }

// validRelayURL: a relay a create announces must be a ws:// or wss:// URL that
// names a host.  A bare scheme, a relative path or an http(s) URL is not a
// relay and is refused by name.
func validRelayURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return false
	}
	return u.Host != ""
}

// checkCreateRelays validates the OPTIONAL relay list a create announces
// (spec §3.6): only ws:// or wss:// URLs with a host, at most MaxCreateRelays,
// no duplicates.  An empty list is fine -- the announcement is optional.
func checkCreateRelays(relays []string) error {
	if len(relays) > MaxCreateRelays {
		return fmt.Errorf("create announces %d relays (max %d)", len(relays), MaxCreateRelays)
	}
	seen := make(map[string]bool, len(relays))
	for _, r := range relays {
		if !validRelayURL(r) {
			return fmt.Errorf("create relay %q must be a ws:// or wss:// URL with a host", r)
		}
		if seen[r] {
			return fmt.Errorf("create relay %q is announced twice", r)
		}
		seen[r] = true
	}
	return nil
}

// checkCreateMintAndRelays enforces the create's mint and relay announcements
// (spec §3.6/§3.7, handover §6.4).  cur is the lot's canonical auction, nil for
// a ROOT create:
//
//   - a ROOT create must name a mint, and it must be the mint the chain trusts
//     (the CURRENT cohort's bundle, currentMintBundle) -- otherwise a validator
//     would escrow a bidder's proofs against a mint it cannot rely on;
//   - a supersession MAY omit the mint (the root already announced it) but must
//     not name a different one;
//   - relays are validated when present, on either shape.
//
// Every refusal is by name.  Nothing here is stored on the Auction: the trusted
// mint lives in Params and the relays are an announcement, not committed
// routing (the state encoding does not change).
func (s *State) checkCreateMintAndRelays(cur *Auction, c *CreateContent) error {
	if err := checkCreateRelays(c.Relays); err != nil {
		return err
	}
	// The trusted mint is the CURRENT COHORT's bundle, never the raw top-level
	// field: after a rotation the two are the same, but reading through the
	// cohort is what makes the invariant a single resolution the mint rotation
	// (applyMembership) can move in one place.
	trusted, err := s.Params.currentMintBundle()
	if err != nil {
		return fmt.Errorf("create cannot be checked against a trusted mint: %w", err)
	}
	switch {
	case cur == nil && strings.TrimSpace(c.MintURL) == "":
		return errors.New("create must name a mint (mintUrl)")
	case strings.TrimSpace(c.MintURL) != "" && normalizeMint(c.MintURL) != normalizeMint(trusted.MintURL):
		return fmt.Errorf("create names an untrusted mint %q", c.MintURL)
	}
	return nil
}

// takesLead reports whether an incoming bid by pubkey CHANGES THE LEAD. A
// first bid takes the lead; a bidder who is not the current leader takes it
// from them; a leader raising their own position does NOT take the lead again.
// This is the one definition applyBid uses to decide whether the anti-snipe
// clock may move, so a self-raise can never extend a lot.
func (s *State) takesLead(au *Auction, pubkey string) bool {
	return au.HighBid == "" || s.Bids[au.HighBid].Bidder != pubkey
}

// bidExtends reports whether this bid moves the anti-snipe end. Only a
// lead-changing bid arriving inside the window extends: a self-raise must not,
// or one bidder could hold a lot open indefinitely. A bid at or after EndAt is
// already late (closeDue has run) and never extends.
func (s *State) bidExtends(au *Auction, now int64, takesLead bool) bool {
	return au.Mode == "antisnipe" && now < au.EndAt && au.EndAt-now < au.WindowSec && takesLead
}

// establishedEnd is the end time a bid establishes, given whether it extends.
// A lead-changing bid inside the window moves the lot's end to now+WindowSec
// (see applyBid), so THAT is the end the bid's locktime must clear. Every
// other bid -- a fixed lot, or a self-raise inside the window -- establishes
// the lot's current EndAt. The `extends` argument is resolved by the caller
// (applyBid) and is never recomputed from the clock here.
func (s *State) establishedEnd(au *Auction, now int64, extends bool) int64 {
	if extends {
		return now + au.WindowSec
	}
	return au.EndAt
}

// minLocktime is the earliest refund locktime a bid on au may carry at block
// time now, derived from the end THIS bid establishes (spec §2.1/§2.2):
//
//	minLocktime = max(establishedEnd, now + WindowSec)
//	            + SettlementSafetySec + BidToConsensusLatencySec
//
// The now+WindowSec term applies only when the bid EXTENDS (it is already the
// established end then, so the max is explicit rather than incidental). A
// self-raise inside the window establishes the OLD end, so its floor is
// au.EndAt + SettlementSafetySec + BidToConsensusLatencySec: it must still
// clear the settlement safety even though it does not move the clock. `extends`
// is an input, never a clock recomputation, so admission and the signing policy
// cannot disagree about which end a bid survives.
func (s *State) minLocktime(au *Auction, now int64, extends bool) int64 {
	end := s.establishedEnd(au, now, extends)
	floor := end
	// A fixed lot has no window (WindowSec is 0 and its end never moves), so
	// the term is vacuous and the floor is the lot's own end.
	if extends && now+au.WindowSec > floor {
		floor = now + au.WindowSec
	}
	return floor + s.Params.SettlementSafetySec + s.Params.BidToConsensusLatencySec
}

// checkLock enforces the 2-of-2 [bidder, committee] SIG_ALL escrow lock (spec
// §1): the bidder's wallet key is the first main key, the committee (FROST
// group) key is the pubkeys entry, n_sigs is 2, SIG_ALL, refund to the bidder
// alone, exactly five canonical tags, and the locktime clears minLock -- which
// minLocktime derives from the end this bid establishes, not the old one.
func (s *State) checkLock(proofs []Proof, wallet string, minLock int64) (int64, error) {
	if len(proofs) == 0 {
		return 0, errors.New("all proofs must share one lock")
	}
	return checkSigAllLock(proofs, wallet, s.Params.GroupKey, minLock)
}

func lower(a []string) []string {
	out := make([]string, len(a))
	for i, v := range a {
		out[i] = strings.ToLower(v)
	}
	return out
}

func (s *State) applyBid(ev *Event, now, height int64, apply, timed bool) error {
	if _, ok := s.Bids[ev.ID]; ok {
		return errors.New("bid already recorded")
	}
	var b BidContent
	if err := json.Unmarshal([]byte(ev.Content), &b); err != nil {
		return errors.New("bad bid content")
	}
	au, ok := s.Auctions[b.Auction]
	if !ok {
		return errors.New("unknown auction")
	}
	// 0. The bid binds to the auction ROOT, not to the latest version: it must
	// carry e = <auction_root_event_id>. This check lives HERE, in the
	// deterministic transition, not only in CheckTx: admission is a mempool
	// filter and a Byzantine proposer can include a transaction that never
	// passed it (spec §8).
	if e, ok := tagValue(ev.Tags, "e"); !ok || e != au.RootID {
		return errors.New("bid must reference the auction root (auction_root_event_id)")
	}
	// The coordinate convention a = 1440:<seller>:<d>, if present, must match.
	if a, ok := tagValue(ev.Tags, "a"); ok && a != au.ID {
		return errors.New("bid's a coordinate does not match the auction")
	}
	// The anti-snipe decision is resolved BEFORE the locktime floor, because
	// the floor must be the end THIS bid must survive. Only a bid that CHANGES
	// THE LEAD may move the clock: a first bid or a challenger takes the lead,
	// while the leader raising their own position does not. A self-raise
	// therefore cannot extend the lot (and cannot hold it open indefinitely),
	// and its escrow must still clear the CURRENT end plus the settlement
	// safety. The order is load-bearing: resolve extends -> derive the floor
	// from the end this bid establishes -> check the lock.
	takesLead := s.takesLead(au, ev.Pubkey)
	extends := s.bidExtends(au, now, takesLead)
	// 1. Is it economically admissible? This is the CHEAP half of the
	// transition -- pure arithmetic, no cryptography -- and it runs FIRST so a
	// bid that is late ON ARRIVAL at CheckTx (apply == false) is refused
	// before a single DLEQ or SIG_ALL is paid for: such a bid can never become
	// valid (the position floor only rises, a closed lot stays closed, the
	// seller never changes). A bid that CLEARS the economy is NOT admitted
	// cheaply, though: it still pays the full escrow verification below, so the
	// BID branch stays strict and no unverified bid reaches the mempool. At
	// apply == true the escrow likewise runs BEFORE this bid is written or
	// marked void -- that crypto/void ordering is load-bearing (a fabricated
	// escrow must never become a committed void).
	//
	// A bid's Amount is a DELTA added to the bidder's POSITION, never a
	// resulting total (app doctrine: ui/auction/arena/bid-rules.ts:155-165; the
	// escrow IS this delta, see the proof-sum check below). The top is the
	// leader's position, and every other bidder's position on this lot is ZERO:
	// their earlier legs were outbid and are refundable, so the money they
	// still hold here is nothing (plan §2.1).
	//
	// That makes the floor a POSITION floor -- the resulting position
	// own+Amount must reach top + the RAISE the top demands. The raise is the
	// effective increment in basis points of the top, rounded up, never less
	// than 1 sat (maintainer's ruling: "minimum increment becomes 2% of the
	// highest bid", the default 200 bps); the bps live in Params, so they ride
	// in the app hash and the kind-1448 params event carries them to the app.
	// This REPLACES Params.MinIncrement/Auction.MinIncrement for the raise:
	// those survive only as the create-side/instance minimum (the kind-1440
	// field).  A leader raising their own position obeys the SAME rule -- the
	// old R2-A "own beats the floor" exemption is DELETED, so the extra Amount
	// must itself cover the raise and a 1-sat self-raise can no longer exist.
	//
	// INVARIANT (asserted in tests, and the chain's form of ADR-0003 S4.9):
	// after any accepted bid au.HighAmount == Σ { bid.Amount : bid.Status ==
	// "leading" } and, after close, == Σ { bid.Amount : bid.Status == "won" }.
	own := int64(0)
	if au.HighBid != "" && s.Bids[au.HighBid].Bidder == ev.Pubkey {
		own = au.HighAmount // the leader's position IS the top
	}
	min := au.StartPrice // a first bid's position must reach the opening price
	if au.HighBid != "" {
		// inc = max(1, ceil(HighAmount * bps / 10000)), the raise in the
		// effective basis points: a top of 1,000 at 200 bps asks for 20, a top
		// of 50 asks for 1.  The product is guarded against overflow; a top of
		// 0 cannot come from a committed bid (every proof amount is positive)
		// but the max(1, …) floor keeps the rule total.
		bps := effectiveMinIncrementBps(s.Params)
		inc := int64(1)
		if au.HighAmount > 0 {
			if au.HighAmount > math.MaxInt64/bps {
				// A top so large that HighAmount*bps would wrap: the raise is
				// then far past any real supply, so saturate rather than wrap.
				inc = math.MaxInt64/10000 + 1
			} else {
				p := au.HighAmount * bps
				inc = p / 10000
				if p%10000 != 0 {
					inc++
				}
			}
		}
		if inc < 1 {
			inc = 1
		}
		min = au.HighAmount + inc
	}
	var late error
	switch {
	case au.Status != "open" || (timed && now >= au.EndAt):
		late = &lateBid{"auction closed"}
	case ev.Pubkey == au.Seller:
		late = &lateBid{"seller cannot bid on own lot"}
	case isValidatorIdentity(s.Params, ev.Pubkey):
		// A8 / the "free lot".  Without this, a validator could bid on a lot,
		// win it, and then — as one of the parties that must co-operate on the
		// refund — release the funds back to itself, so the lot cost nothing.
		// The destination checks below never see this, because they inspect the
		// bid's PROOFS and not the bidder's identity.
		//
		// This is not the same as "a validator must never hold cashu": a
		// validator's payment PROOFS have no spending destination and cannot be
		// told from anyone else's, so refusing them is not possible and not
		// intended.  The attack needs the bidder identity in the roster, and
		// that is what is refused here.
		//
		// Scope, stated honestly: this stops a validator bidding under its OWN
		// roster identity.  A validator can still bid under an unrelated key —
		// the chain cannot connect that key to a person, and a rule that tried
		// to would be unenforceable.  What it removes is the situation where the
		// chain's own operators are structurally both sides of a trade.
		//
		// It also needs a DIVERGENT quorum, not a lone operator: ≥3 of the 4
		// alter their binaries to drop this rule, because the honest majority
		// reject the bid and it never reaches a committed block.
		late = &lateBid{"a validator cannot bid on a lot it signs for"}
	case b.Amount > math.MaxInt64-own:
		// Byzantine guard: Amount is bounded by the proof-sum check below, but
		// own accumulates over the leader's legs, so the SUM must not wrap.
		return errors.New("position overflows")
	case own+b.Amount < min:
		late = &lateBid{fmt.Sprintf("bid must add at least %d sats: your position would reach %d, the floor is %d",
			min-own, own+b.Amount, min)}
	}
	if late != nil && len(au.Voids) >= maxVoids {
		return errors.New(late.Error() + " (late-bid limit reached for this lot)")
	}
	// Mempool short-circuit: at CheckTx a bid that is late ON ARRIVAL is
	// refused right here, before any DLEQ/SIG_ALL work. A bid that clears the
	// economy does NOT return here -- it falls through to the escrow block
	// below, because admission stays strict about unverified bids (CHAIN-STATE
	// HALF §3.3: admitting them would multiply the crypto across every
	// validator). Only apply == true reaches the write path that follows.
	if !apply && late != nil {
		return late
	}
	// 2. Is it a real, fully locked escrow? If not, refuse it outright. This
	// runs for every apply == true bid AND for an economy-clean apply == false
	// bid, and it MUST finish before the void/refuse commit on the write path:
	// a bid with a fabricated escrow is refused by NAME, never recorded as a
	// void with its proofs burned into UsedY.
	wallet := strings.ToLower(b.Wallet)
	if !isPubHex(wallet) {
		return errors.New("wallet pubkey invalid")
	}
	// The escrow's TERMS, resolved ONCE from committed state: the cohort this
	// bid binds to and that cohort's mint bundle. A chain whose current cohort
	// cannot be resolved -- a cohort-bearing chain whose top-level key matches
	// no cohort, or a cohort that carries no mint -- refuses the bid HERE,
	// rather than admitting it and refusing it only at settlement.
	terms, err := s.Params.currentEscrowTerms()
	if err != nil {
		return err
	}
	// The cohort the bid is stamped with. "" exactly while the chain has no
	// cohort record; a cohort id otherwise (never the legacy id, which
	// ResolveBidCohort does not special-case).
	stamp, err := s.Params.bidCohortStamp()
	if err != nil {
		return err
	}
	if len(b.Proofs) == 0 || len(b.Proofs) > s.Params.MaxProofs {
		return errors.New("bad proof count")
	}
	var sum int64
	seen := map[string]bool{}
	ys := make([]string, 0, len(b.Proofs))
	for _, pr := range b.Proofs {
		if pr.ID != terms.Mint.KeysetID {
			return errors.New("proof from unpinned keyset")
		}
		kh, ok := terms.Mint.Keys[fmt.Sprint(pr.Amount)]
		if !ok || pr.Amount <= 0 {
			return errors.New("bad proof amount")
		}
		A, err := parsePub(kh)
		if err != nil {
			return errors.New("bad keyset key")
		}
		if err := verifyDLEQ(pr, A); err != nil {
			return err
		}
		y, err := proofY(pr.Secret)
		if err != nil {
			return err
		}
		if seen[y] {
			return errors.New("duplicate proof")
		}
		if _, used := s.UsedY[y]; used {
			return errors.New("proof already used in another bid")
		}
		seen[y] = true
		ys = append(ys, y)
		if sum > math.MaxInt64-pr.Amount {
			return errors.New("proof total overflows")
		}
		sum += pr.Amount
	}
	if sum != b.Amount {
		return fmt.Errorf("proofs total %d but bid is %d", sum, b.Amount)
	}
	lt, err := s.checkLock(b.Proofs, wallet, s.minLocktime(au, now, extends))
	if err != nil {
		return err
	}
	// The bidder's pre-signed outcome templates: consensus verifies the only
	// two spends the escrow may ever make (spec §1.2). A bid without them, or
	// with a template not locked to the committed seller/bidder keys, is
	// refused by name -- there is no fallback and no server-side synthesis.
	// The V4V split rule needs the bidder's position AFTER this leg and what
	// the bidder's still-in-force legs already paid each row (R2/R3/R6): both
	// are pure functions of committed facts, so the template is judged against
	// exactly the numbers a later settle derives.
	if err := verifySigAllBidTemplates(au, &b, terms, own+b.Amount, v4vAlreadyPaid(au, s.Bids, ev.Pubkey)); err != nil {
		return err
	}
	if !apply {
		// Economy-clean CheckTx bid: the escrow just verified, but nothing may
		// be written at admission (late is nil here, so this returns nil and
		// CheckTx admits it for delivery to decide).
		return late
	}
	// From here the bid has cleared BOTH halves: the economy (step 1) and the
	// escrow (step 2). Only now may it be recorded -- and only now is `late`
	// resolved into a committed void, so a cheap-bad bid with a fabricated
	// escrow was refused above and never reaches this line.
	bid := &Bid{ID: ev.ID, Auction: au.ID, Bidder: ev.Pubkey, Name: b.Name, Wallet: wallet, Amount: b.Amount,
		Proofs: b.Proofs, Locktime: lt, Height: height, Time: now, Status: "leading",
		OutcomeTemplates: b.OutcomeTemplates, Cohort: stamp}
	s.Bids[ev.ID] = bid
	for _, y := range ys {
		s.UsedY[y] = ev.ID
	}
	if late != nil {
		bid.Status = "void"
		au.Voids = append(au.Voids, ev.ID)
		return late
	}
	if au.HighBid != "" && s.Bids[au.HighBid].Bidder != ev.Pubkey {
		// The lead CHANGED HANDS: the dethroned bidder's whole position is
		// outbid -- every leg of it, because each leg's escrow is a separate
		// delta that must be given back. A leader RAISING their own position
		// keeps every leg leading: those legs ARE the position, and settlement
		// walks each one (plan §2.3). This runs before the new bid is appended,
		// so it can never touch it.
		for _, id := range au.Bids {
			if s.Bids[id].Status == "leading" {
				s.Bids[id].Status = "outbid"
			}
		}
	}
	// Anti-snipe (ADR 0009): a LEAD-CHANGING bid with less than the window left
	// puts the clock back to the window. A self-raise does not: the leader
	// already owns the position, so letting them extend would let one bidder
	// hold the lot open forever. No cap: the lot ends when the bidding stops.
	// Fixed lots end at their set time, whatever happens. `extends` was resolved
	// above and is the same decision the locktime floor used, so a bid can never
	// be validated against one end and commit another.
	if extends {
		au.EndAt = now + au.WindowSec
		au.Extensions++
		bid.Extended = true
		// The committed end and ordinal belong to THIS bid: a later bid moves
		// au.EndAt again, so the lot's current end cannot say what this one
		// established (kind 1449 publishes exactly this pair).
		bid.EstablishedEnd, bid.ExtensionOrdinal = au.EndAt, au.Extensions
	}
	// HighAmount is the leader's POSITION (the sum of every leading leg), not
	// the last delta; HighBid is the LEG that established it -- the same id
	// closeDue promotes to Winner and DeriveVerdict names (plan §2.4). The caps
	// and the anti-snipe extension above are unchanged by this.
	au.HighBid, au.HighAmount = ev.ID, own+b.Amount
	au.Bids = append(au.Bids, ev.ID)
	return nil
}

// closeDue closes every open lot whose end has passed. There is no no-sale
// path and no expiry: an anti-snipe lot ends when the bidding stops, and a
// lock may be arbitrarily long -- it freezes only the bidder's own funds
// (spec §2.3), and the last-resort refund simply arrives later.
func (s *State) closeDue(now, height int64) {
	ids := append([]string{}, s.Order...)
	sort.Strings(ids)
	for _, id := range ids {
		au := s.Auctions[id]
		if au.Status == "open" && now >= au.EndAt {
			au.Status, au.ClosedAt, au.ClosedH = "closed", now, height
			if au.HighBid != "" {
				au.Winner = au.HighBid
			}
			// Every LEADING leg is part of the winning position and is paid;
			// every other accepted leg is refundable. Keyed on the STATUS, not
			// the bidder (plan §2.5): a bidder's outbid legs, from a chain a
			// later challenger defeated, are refundable and must never be
			// promoted to won. Void bids are not in au.Bids at all.
			//
			// INVARIANT: HighAmount == Σ { bid.Amount : bid.Status == "won" }.
			// INVARIANT (asserted by TestClosedWonLegsClearSettlementSafety):
			// every won leg has Locktime > ClosedAt + SettlementSafetySec.
			// minLocktime derives each won leg's locktime from the end the bid
			// establishes plus the safety and latency, so a close at EndAt keeps
			// the settlement margin. This is the tripwire for a future change
			// that moves the end without moving the floor.
			for _, id := range au.Bids {
				if s.Bids[id].Status == "leading" {
					s.Bids[id].Status = "won"
				} else {
					s.Bids[id].Status = "lost"
				}
			}
		}
	}
}

// positionOf returns the position a bid BELONGS TO, read from committed state:
// the sum of its bidder's live legs, which is au.HighAmount while the bid leads
// and the winning total after close (the §2.4 invariant).  ok is false for a
// bid that is neither leading nor won: an outbid/lost leg's position is no
// longer a committed fact (its money is on its way back), so nothing may be
// stated about it -- this is the one place the guarantee is written down, and
// the publisher (R4) keys on it.
func (s *State) positionOf(bid *Bid) (int64, bool) {
	if bid == nil || (bid.Status != "leading" && bid.Status != "won") {
		return 0, false
	}
	au := s.Auctions[bid.Auction]
	if au == nil || au.HighBid == "" {
		return 0, false
	}
	return au.HighAmount, true
}

func (a *App) CheckTx(_ context.Context, req *abci.CheckTxRequest) (*abci.CheckTxResponse, error) {
	if c, ok := parseClose(req.Tx); ok {
		return a.checkClose(c, time.Now().Unix()), nil
	}
	ev, err := decodeTx(req.Tx)
	if err != nil {
		return &abci.CheckTxResponse{Code: 1, Log: err.Error()}, nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	switch ev.Kind {
	case KindCreate:
		err = a.st.applyCreate(ev, a.st.Time, a.st.Height, false)
		if err != nil {
			// A create refused HERE never reaches a block, so FinalizeBlock's
			// rejection path never runs, State.Rejections never gains it and a
			// relay-only client never learns the reason (kind 1450 exists for
			// exactly that).  So admit the tx and let delivery decide: the
			// decision is deterministic and is made again there, where
			// applyCreate(..., apply=true) refuses it identically, appends the
			// Rejection with THAT block's height and the publisher anchors the
			// kind-1450 to it.  The dry run above mutates nothing (apply=false
			// returns before every write), so admitting costs no state change
			// and creates are one per lot, so the block-space cost is bounded.
			// The BID branch deliberately stays strict: applyBid verifies
			// escrow cryptography (DLEQ, SIG_ALL), and admitting unverified
			// bids would multiply that work across all four validators. It
			// also REFUSES a bid that is economically late (R3), because such
			// a bid can never become valid -- see the comment below.
			return &abci.CheckTxResponse{Code: 0, Log: "will be decided at delivery: " + err.Error()}, nil
		}
	case KindBid:
		// The BID branch decides the ECONOMY here (R3), and decides it FIRST:
		// applyBid runs the cheap arithmetic (auction open? seller? position
		// floor? overflow?) before any cryptography, so a bid that is late on
		// arrival is refused without paying for a single DLEQ or SIG_ALL. Only
		// when the economy passes does applyBid then verify the whole escrow
		// (DLEQ per proof, one shared SIG_ALL lock, the bidder's two pre-signed
		// outcome templates) -- so an unverified bid is still refused outright;
		// what changes is what happens to a bid that is verified but LATE.
		//
		// A bid that is late NOW can never become valid: the position floor
		// only rises, a closed lot stays closed, and the seller never changes.
		// So it is refused at admission and never committed -- no state entry,
		// no void list entry, no escrow touched.  The reason goes back on the
		// submit (`/api/tx`), NOT as a later kind-1450: a mempool refusal never
		// reaches a block, so the chain has no committed height to anchor a
		// refusal event to (exactly the reasoning the create branch records
		// above).
		//
		// The wall clock and the lot's clock are used (as checkClose does): a
		// lot whose end has passed cannot be won by a bid the next block will
		// close first.  This can only make CheckTx STRICTER than delivery, never
		// looser: minLocktime is monotone in `now`, and a block's time is never
		// earlier than the wall clock this validator saw.
		//
		// `void` still exists and is still what a genuine race produces: a bid
		// that passed this filter and was overtaken before its block (another
		// bid took the lead and raised the floor), or a bid only a Byzantine
		// proposer could have included.  Those are decided at delivery, where
		// applyBid marks them void and refundable.
		err = a.st.applyBid(ev, time.Now().Unix(), a.st.Height, false, true)
		var late *lateBid
		if errors.As(err, &late) {
			return &abci.CheckTxResponse{Code: 2, Log: late.reason}, nil
		}
	case KindMembership:
		// ADMISSION: every refusal whose outcome cannot change without another
		// tx in the same block, and NO anchor decision. CheckTx has no height
		// of its own -- a.st.Height is H-1 -- and a rejection here is terminal
		// for the loopback fan-out (relaysubmit.go:53-58), so a fact whose
		// anchor simply cannot be resolved YET must be admitted and decided in
		// FinalizeBlock instead of being dropped. The env carries nothing
		// node-local: the anchor is the PARENT block (spec §7.5), and which
		// block that is is known only at delivery.
		//
		// A structural refusal is Code 2, unlike the create branch above: a
		// membership fact is submitted by a validator, which gets this answer
		// synchronously, whereas a create's refusal has to be COMMITTED for a
		// relay-only client that has no other way to learn it.
		if _, err = a.st.membershipCheck(ev, membershipEnv{}); err != nil {
			return &abci.CheckTxResponse{Code: 2, Log: err.Error()}, nil
		}
	}
	if err != nil {
		return &abci.CheckTxResponse{Code: 2, Log: err.Error()}, nil
	}
	return &abci.CheckTxResponse{Code: 0}, nil
}

// checkClose admits a close transaction only while that auction is open,
// still ends at endAt, and endAt has passed on this validator's clock; and
// only if it was made in the last 30 s. Anything else is refused, so it is
// no use for spam.
func (a *App) checkClose(c *closeTx, now int64) *abci.CheckTxResponse {
	a.mu.RLock()
	defer a.mu.RUnlock()
	// The close tx names the auction by its stable ROOT id, never by a mutable
	// version event id: an edit must not be able to orphan an in-flight close.
	au := a.st.byRoot(c.Auction)
	switch {
	case au == nil || au.Status != "open" || au.EndAt != c.EndAt:
		return &abci.CheckTxResponse{Code: 3, Log: "nothing to close"}
	case c.EndAt > now:
		return &abci.CheckTxResponse{Code: 3, Log: "not due yet"}
	case c.Sent < now-30 || c.Sent > now+5:
		return &abci.CheckTxResponse{Code: 3, Log: "stale close"}
	}
	return &abci.CheckTxResponse{Code: 0}
}

func (a *App) FinalizeBlock(_ context.Context, req *abci.FinalizeBlockRequest) (*abci.FinalizeBlockResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.st
	now := req.Time.Unix()
	s.Height, s.Time = req.Height, now
	s.closeDue(now, req.Height)
	// STAGE F: the consensus set BEFORE this block, derived from committed
	// state. The delta emitted at the end is `after - before`; nothing is
	// remembered between blocks, so a node replaying from genesis (the joining
	// node) derives exactly what the live nodes did.
	beforeConsensus, err := consensusSetFromRoster(s.Params.Validators)
	if err != nil {
		return nil, fmt.Errorf("consensus set before block %d: %w", req.Height, err)
	}
	res := make([]*abci.ExecTxResult, len(req.Txs))
	lines := make([]ledgerLine, 0, len(req.Txs))
	for i, tx := range req.Txs {
		if _, ok := parseClose(tx); ok {
			// closeDue above already did the work; the tx only made the block
			res[i] = &abci.ExecTxResult{Code: 0}
			continue
		}
		ev, err := decodeTx(tx)
		if err == nil {
			switch ev.Kind {
			case KindCreate:
				err = s.applyCreate(ev, now, req.Height, true)
			case KindBid:
				err = s.applyBid(ev, now, req.Height, true, true)
			case KindMembership:
				// DELIVERY: the anchor is decided HERE, where s.Height ==
				// req.Height makes `height == req.Height-1` evaluable and the
				// node's block store can supply the PARENT block's hash through
				// the one seam. The env carries nothing node-local: the node's
				// retained window (-retain-blocks) drives pruning only (Commit
				// -> RetainHeight) and is deliberately not an input to the
				// state transition (spec §7.5).
				err = s.applyMembershipFact(ev, membershipEnv{Height: req.Height, Resolve: true})
			}
		}
		var late *lateBid
		if errors.As(err, &late) {
			s.TxCount++
			res[i] = &abci.ExecTxResult{Code: 0, Log: "void: " + late.reason}
			lines = append(lines, ledgerLine{Height: req.Height, Time: now, Kind: ev.Kind, Event: ev.ID, Result: "void", Reason: late.reason})
			continue
		}
		if err != nil {
			r := Rejection{Height: req.Height, Time: now, Reason: err.Error()}
			if ev != nil {
				r.Kind, r.Pubkey, r.Event = ev.Kind, ev.Pubkey, ev.ID
			}
			s.Rejections = append(s.Rejections, r)
			if len(s.Rejections) > 50 {
				s.Rejections = s.Rejections[len(s.Rejections)-50:]
			}
			res[i] = &abci.ExecTxResult{Code: 2, Log: err.Error()}
			ll := ledgerLine{Height: req.Height, Time: now, Result: "rejected", Reason: err.Error()}
			if ev != nil {
				ll.Kind, ll.Event = ev.Kind, ev.ID
			}
			lines = append(lines, ll)
			continue
		}
		s.TxCount++
		res[i] = &abci.ExecTxResult{Code: 0}
		lines = append(lines, ledgerLine{Height: req.Height, Time: now, Kind: ev.Kind, Event: ev.ID, Result: "ok", Tx: json.RawMessage(tx)})
	}
	a.pendLines = lines
	// STAGE F: the consensus set AFTER this block, derived from the same
	// committed state, and the exact delta CometBFT must apply. An empty delta
	// is the normal case: a validator set changes only on the block that
	// commits a membership fact (applyMembership is the sole writer of
	// Params.Validators outside InitChain).
	afterConsensus, err := consensusSetFromRoster(s.Params.Validators)
	if err != nil {
		return nil, fmt.Errorf("consensus set after block %d: %w", req.Height, err)
	}
	// One serialisation per block: the app hash is the SHA-256 of the same
	// canonical JSON that Commit publishes (identical to s.hash()).
	b := s.canonical()
	h := sha256.Sum256(b)
	a.appHash, a.pending = h[:], b
	return &abci.FinalizeBlockResponse{TxResults: res, AppHash: a.appHash, ValidatorUpdates: consensusUpdates(beforeConsensus, afterConsensus)}, nil
}

func (a *App) Commit(context.Context, *abci.CommitRequest) (*abci.CommitResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// THE GATE HAS PASSED: this block is committed, so the membership fact it
	// carries is now a COMMITTED fact. Admission runs HERE, after the fact,
	// never before it, and never from a pairing message. It is a goroutine so
	// a slow probe cannot stall consensus, and its failure is a named log line
	// -- it can never turn a committed block into an error or a silent success.
	if a.fips != nil {
		p, mesh := a.st.Params, a.fips
		if sig := rosterFIPSSignature(p.Validators); sig != a.fipsSig {
			a.fipsSig = sig
			// THE ORDERING TOKEN IS ALLOCATED HERE, in the same critical
			// section as a.fipsSig (Commit holds a.mu for the whole block).
			// The two are one decision -- "this committed roster is the
			// newest one launched" -- and the token is evaluated BEFORE the
			// goroutine starts, so it records the order the rosters were
			// observed in (Commit is serialised by a.mu), not the order the
			// goroutines happen to reach the ACL lock. See FIPSMesh.gen.
			go reconcileFIPS(mesh, p, "commit", mesh.nextReconcileGen())
		}
	}
	if a.pending != nil {
		a.committed, a.pending = a.pending, nil
		a.committedHash = a.appHash
	} else {
		a.committed = a.st.canonical()
		h := sha256.Sum256(a.committed)
		a.committedHash = h[:]
	}
	a.committedH, a.committedT = a.st.Height, a.st.Time
	if a.commitCh != nil {
		close(a.commitCh)
		a.commitCh = nil
	}
	// the ledger line goes to disk before any block it covers can be pruned
	if a.ledger != nil {
		if err := a.ledger.append(a.committedH, a.pendLines); err != nil {
			log.Printf("ledger %d: %v", a.committedH, err)
		}
	}
	a.pendLines = nil
	var retain int64
	if a.retain > 0 && a.snap != nil {
		if r := a.snap.lastHeight() - a.retain; r > 0 {
			retain = r
		}
	}
	if a.snap != nil && a.snap.every > 0 && a.committedH%a.snap.every == 0 {
		h, t, hash, raw := a.committedH, a.committedT, a.committedHash, a.committed
		go func() {
			if err := a.snap.write(h, t, hash, raw); err != nil {
				log.Printf("snapshot %d: %v", h, err)
			}
		}()
	}
	return &abci.CommitResponse{RetainHeight: retain}, nil
}
