package main

// The membership fact (kind 1453): the event that says "this is the chain's new
// validator set" (spec §1 ITEM 2).
//
// WHY IT IS A FACT AND NOT A MESSAGE. Every other kind in the 1440 series is
// published BY a validator about something the chain already did. This one is
// INBOUND: a validator submits it as a transaction and the chain changes its own
// committed Params because of it. That is why it needs two things nothing else
// carries -- the new cohort's PUBLIC KEY PACKAGE (without it the aggregate at
// frost.go:726 cannot be produced, so the new cohort could never sign) and the
// COMPLETE APPROVAL SET (one signature from every member of the PRE-CHANGE
// roster, all over one ADMISSION DIGEST of the fact's payload).
//
// THE ANCHOR IS THE PARENT BLOCK, AND THE ANCHOR IS NOT SIGNED (spec §7.5,
// settled 2026-12-05). The fact must name the block immediately preceding the
// one that carries it (checkMembershipAnchor), so every node holds it and no
// node-local setting -- the old -retain-blocks window -- takes part in the state
// transition. And the approval digest deliberately covers the PAYLOAD only, so
// the off-chain approval round may take minutes or days while the SUBMITTER
// picks the anchor at submission time. Replay is closed by the cohort id, not
// the anchor: Params.Cohorts is unique and append-only.
//
// ADDITION ONLY. Removal is a future kind with its own rules (it is the case
// that can orphan an escrow); this file defines addition and nothing else.
//
// THE ORDER IS LOAD-BEARING (handover §4): every refusal is evaluated against
// the PRE-CHANGE state, and only after the last one passes does the applier
// materialise the pre-change set (Item 1 rule 3), append the new cohort and
// repoint the top-level fields. A refused fact must leave Params byte-identical:
// a partial mutation on a Code 2 rejection is a consensus-visible state change.
//
// THE ENCODING (chosen here; the validation rules above are binding):
//
//	content: {"schema":"arena.membership.v1","cohortId":"cohort-2",
//	          "members":[{"pubkey","name","index"}...],"threshold":2,"max":2,
//	          "groupKey":"02..","frostPublic":{...},"requestId":"<64 hex>",
//	          "approvals":[{"pubkey","sig"}...],"height":N,"blockHash":"<64 hex>"}
//	tags:    ["d", cohortId] ["height", N] ["hash", blockHash] ["p", signer]
//
// Members carry their FROST participant index explicitly (never inferred from
// array position -- that is the largest unbuilt piece the design names), and the
// cohort's package is one object, the same one `arena init -frost-public` takes,
// because Cohort.FrostPublic is one object (Item 1).

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	// MembershipFactSchema is the version tag every membership fact carries.
	MembershipFactSchema = "arena.membership.v1"
	// membershipMaxMembers is the FROST tool's own ceiling: it refuses
	// `max > 16` and scans ids 1..=max (frost/src/main.rs:67, :50-52), so a
	// larger cohort cannot be signed for.
	membershipMaxMembers = 16
	// membershipMinThreshold is the tool's floor (`min < 2` is refused,
	// frost/src/main.rs:67). A cohort below it can never sign again.
	membershipMinThreshold = 2
)

var (
	// ErrMembershipNotRoster: the fact is not signed by a member of the
	// PRE-CHANGE roster. Evaluated BEFORE applying, so a key that is only in
	// the set the fact creates is refused.
	ErrMembershipNotRoster = errors.New("membership_not_roster")
	// ErrMembershipDuplicateCohort: Params.Cohorts is append-only and a cohort
	// id is never reused. Re-issuing an id would silently redefine a key that
	// locks may already be bound to.
	ErrMembershipDuplicateCohort = errors.New("membership_duplicate_cohort")
	// ErrMembershipKeyCollision: the new cohort's group key is one the chain
	// already has (any existing cohort, or the legacy top-level key), compared
	// x-only. Two cohorts sharing a key is not a new cohort -- it is the old
	// key under a new name.
	ErrMembershipKeyCollision = errors.New("membership_key_collision")
	// ErrMembershipBadThreshold: threshold outside 2..=Max, Max > 16, or
	// Max != len(Members). The case that bites is Threshold > Max: such a
	// cohort can be committed yet can never sign.
	ErrMembershipBadThreshold = errors.New("membership_bad_threshold")
	// ErrMembershipBadMember: the member list is malformed -- a pubkey that is
	// not 64 lowercase hex, a duplicate pubkey, or an index that is not part of
	// a dense 1..Max permutation. The index cases and the pubkey cases share
	// this one name on purpose: both mean "the member list is malformed".
	ErrMembershipBadMember = errors.New("membership_bad_member")
	// ErrMembershipApprovalIncomplete: the approval set is not one valid
	// signature from every member of the pre-change roster over the fact's
	// request id.
	ErrMembershipApprovalIncomplete = errors.New("membership_approval_incomplete")
	// ErrMembershipBadPublicKeyPackage: the fact carries no usable FROST public
	// key package, or one whose verifying key is not the group key the fact
	// claims. A package whose key does not match would yield shares that can
	// never aggregate.
	ErrMembershipBadPublicKeyPackage = errors.New("membership_bad_public_key_package")
	// ErrMembershipBadMint: the fact carries an optional mint bundle (an
	// explicit ROTATION of the chain's committed mint) and it is malformed --
	// an empty or non-canonical mint url, no keyset id, no keyset keys, a key
	// that is not a positive amount or not a compressed point, or a negative
	// input fee. A rotation that cannot be used must be refused by name before
	// it is committed, not carried into the chain to fail every bid later.
	ErrMembershipBadMint = errors.New("membership_bad_mint")
	// ErrMembershipBadSchema: the event is not a well-formed membership fact at
	// all -- wrong kind, unparseable content, wrong schema tag, missing or
	// inconsistent tags. The tx path verifies the event signature before this
	// parser runs (decodeTx -> ev.Verify).
	ErrMembershipBadSchema = errors.New("membership_bad_schema")
	// ErrMembershipApprovalDigestVersion: an approval was made over a DIFFERENT
	// COVERAGE VERSION of the admission digest -- a validator on an older
	// binary signed a SMALLER byte set under an older domain tag. It is
	// fail-closed (the approval is REFUSED, never accepted) and NAMED, so a
	// mixed-version round says WHY instead of surfacing an opaque signature
	// mismatch. The round must be re-run once every validator is on the
	// current binary. See membershipApprovalDomain / legacyAdmissionDigest.
	ErrMembershipApprovalDigestVersion = errors.New("membership_approval_digest_version")
)

// MembershipApproval is one current roster member's signature over the fact's
// ADMISSION DIGEST (BIP-340 over those 32 bytes), naming its own pubkey.
type MembershipApproval struct {
	Pubkey string `json:"pubkey"`
	Sig    string `json:"sig"`
}

// membershipApprovalDomain separates this digest from every other 32-byte value
// a validator is asked to sign, so a signature made here can never be replayed
// as a signature made elsewhere in the protocol.
//
// IT IS VERSIONED, AND THE VERSION IS PART OF THE SIGNED BYTES. The tag MUST be
// bumped whenever the COVERAGE of the digest changes -- when a field joins
// membershipAdmission, or when a field of a type it EMBEDS (ValidatorKey) is
// added, because embedding puts the whole member in the covered set. `v1`
// covered an admission whose members carried no `fipsNpub`; `v2` covered an
// admission with `fipsNpub` but no mint. This binary's coverage adds the
// optional mint bundle (an explicit rotation of the chain's committed mint), so
// the tag is `v3`. A validator on an older binary signs a DIFFERENT digest over
// a SMALLER byte set and its approval cannot verify here.
//
// BUMPING THE TAG CHANGES EVERY DIGEST, so any in-flight approval round must be
// RE-RUN. That is a real cost and it is paid deliberately: the owner has ruled
// that nothing is settled on mainnet and that wiping is preferred to migrating,
// so a hard bump is the right trade rather than carrying two coverage versions
// forever. It is still a round-invalidating change -- say so, do not bury it.
//
// WHY THE TAG, AND NOT A COMMENT. A tag that does not move when the covered
// byte set moves is a tag that LIES, and the failure it hides is SILENT: an
// approval made over the smaller set simply does not verify, and the operator
// sees only membership_approval_incomplete with no version signal. The tag is
// the version marker; the legacy tags below are what let the refusal NAME the
// mismatch (ErrMembershipApprovalDigestVersion) instead of printing an opaque
// signature failure.
const membershipApprovalDomain = "arena.membership.approval.v3"

// legacyV2MembershipApprovalDomain is the tag a validator from BEFORE the mint
// joined the coverage used: members WITH `fipsNpub`, no mint. It exists ONLY so
// a mixed-version round can be REFUSED BY NAME; a signature over the digest it
// tags is NEVER accepted. See legacyV2AdmissionDigest.
const legacyV2MembershipApprovalDomain = "arena.membership.approval.v2"

// legacyMembershipApprovalDomain is the tag a validator from BEFORE `fipsNpub`
// joined ValidatorKey used. It exists ONLY so a mixed-version round can be
// REFUSED BY NAME; a signature over the digest it tags is NEVER accepted. See
// legacyAdmissionDigest.
const legacyMembershipApprovalDomain = "arena.membership.approval.v1"

// admissionDigest returns the 32 bytes every approval signs -- the canonical
// admission digest of the fact's PAYLOAD (review FIX 1, spec §7.5).
//
// WHY IT IS NOT A NONCE. The approvals used to be verified over c.RequestID
// alone -- a free 64-hex field the SUBMITTER chooses and nothing else in the
// chain reads. So one genuine approval round authorised ANY cohort: the same
// signatures with the same request id attached to a payload whose cohort id,
// members and group key were never approved were accepted, and the chain's
// committed top-level GroupKey became the attacker's key. An approval is an
// authorisation of an ADMISSION, so it must sign the admission.
//
// WHAT IT COVERS -- this set, exactly, in this declared order:
//
//	schema, cohortId, members[{pubkey,name,index}] in declared order,
//	threshold, max, groupKey, frostPublic, requestId
//
// so a payload swap (cohortId, members, groupKey, frostPublic), a threshold
// change, a re-ordered member list or a different request id invalidates every
// signature.
//
// THE ANCHOR IS DELIBERATELY NOT COVERED (spec §7.5, settled 2026-12-05). The
// approval round is MANUAL and OFF-CHAIN -- minutes or days -- so a digest that
// included height/blockHash would freeze the anchor at signing time and force
// the fact into the block immediately after that anchor. Under the parent rule
// (checkMembershipAnchor) that block is long past by the time the humans are
// done, so the pairing as first specified was IMPOSSIBLE. The SUBMITTER now
// chooses the anchor at submission time and the round has no timing
// constraint.
//
// Replay does NOT regress by leaving the anchor unsigned: the cohort id closes
// it (ErrMembershipDuplicateCohort -- Params.Cohorts is unique and append-only),
// so the anchor is a freshness stamp and the id is the identity. That is the
// right division of labour.
//
// WHY IT IS AN EXPLICIT STRUCT AND NOT "marshal the content with the approvals
// cleared". That is exactly what it used to be, and it is the mechanism that
// caused the break above: a digest computed from the whole content silently
// admits EVERY field added to the fact later, and height/blockHash joined it
// that way without anyone deciding it. membershipAdmission names the covered
// set field by field, so a field added to MembershipFactContent is NOT covered
// until someone adds it here ON PURPOSE -- and the compiler sends them to this
// type to do it.
//
// schema is NORMALISED to the one value the parser accepts before hashing. It
// is a constant of the wire format -- ParseMembershipFact refuses anything but
// MembershipFactSchema and BuildMembershipFactEvent fills it in on the
// committed copy -- so an approver that computes the digest from a content
// value whose Schema field happens to be left empty must still get the digest
// the chain will check. Leaving it raw made the binary test fail with
// "did not sign this admission", which is exactly the sort of mismatch this
// normalisation removes.
//
// The encoding is canonical and deterministic: encoding/json emits struct
// fields in declaration order, preserves slice order and compacts a
// json.RawMessage, so every validator hashes the same bytes.
func (c *MembershipFactContent) admissionDigest() ([]byte, error) {
	body, err := json.Marshal(membershipAdmission{
		Schema:      MembershipFactSchema,
		CohortID:    c.CohortID,
		Members:     c.Members,
		Threshold:   c.Threshold,
		Max:         c.Max,
		GroupKey:    c.GroupKey,
		FrostPublic: c.FrostPublic,
		RequestID:   c.RequestID,
		Mint:        c.Mint,
	})
	if err != nil {
		return nil, err
	}
	return digestUnder(membershipApprovalDomain, body), nil
}

// legacyAdmissionDigest is the digest a validator from BEFORE `fipsNpub` joined
// ValidatorKey computed: the same declared field list in the same order, but
// with every member's FIPS identity OMITTED (the field did not exist in its
// ValidatorKey, so its JSON carried none) and under the `v1` tag.
//
// IT EXISTS TO NAME A REFUSAL, NEVER TO ACCEPT ONE. checkApprovals reaches it
// only AFTER the current digest has failed to verify a signature, and a
// signature that verifies here is still REFUSED -- with
// ErrMembershipApprovalDigestVersion, which says what actually happened. That is
// the whole fix for review §1/M6: the coverage change is now DETECTABLE, so a
// mixed-version round produces a named refusal instead of the opaque "did not
// sign this admission", and an operator is told to re-run the round once every
// validator is on the current binary.
//
// The wire shape is its OWN struct (membershipAdmissionV1, legacyMemberV1)
// rather than the shared membershipAdmission with FIPSNpub cleared: the shared
// type now also carries the mint, and rebuilding v1 by blanking fields of a
// type that keeps growing is exactly how a coverage version silently drifts.
func (c *MembershipFactContent) legacyAdmissionDigest() ([]byte, error) {
	members := make([]legacyMemberV1, len(c.Members))
	for i, m := range c.Members {
		members[i] = legacyMemberV1{Pubkey: m.Pubkey, Name: m.Name, Index: m.Index, ConsensusPubkey: m.ConsensusPubkey}
	}
	body, err := json.Marshal(membershipAdmissionV1{
		Schema:      MembershipFactSchema,
		CohortID:    c.CohortID,
		Members:     members,
		Threshold:   c.Threshold,
		Max:         c.Max,
		GroupKey:    c.GroupKey,
		FrostPublic: c.FrostPublic,
		RequestID:   c.RequestID,
	})
	if err != nil {
		return nil, err
	}
	return digestUnder(legacyMembershipApprovalDomain, body), nil
}

// legacyV2AdmissionDigest is the digest a validator from BEFORE the mint joined
// the coverage computed: the same declared field list in the same order, with
// members as full ValidatorKey (so `fipsNpub` IS covered) and NO mint, under the
// `v2` tag.
//
// It exists for the same reason as legacyAdmissionDigest: to NAME a
// mixed-version round, never to accept one. A signature over it is refused with
// ErrMembershipApprovalDigestVersion.
func (c *MembershipFactContent) legacyV2AdmissionDigest() ([]byte, error) {
	body, err := json.Marshal(membershipAdmissionV2{
		Schema:      MembershipFactSchema,
		CohortID:    c.CohortID,
		Members:     c.Members,
		Threshold:   c.Threshold,
		Max:         c.Max,
		GroupKey:    c.GroupKey,
		FrostPublic: c.FrostPublic,
		RequestID:   c.RequestID,
	})
	if err != nil {
		return nil, err
	}
	return digestUnder(legacyV2MembershipApprovalDomain, body), nil
}

// digestUnder hashes body under a domain tag: the one place the digest's wire
// shape is defined, so the current and the legacy digests cannot diverge in how
// they tag or hash.
func digestUnder(domain string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(body)
	return h.Sum(nil)
}

// legacyApprovalDigest is one older coverage's digest, paired with the domain
// tag that names it.
type legacyApprovalDigest struct {
	Tag    string
	Digest []byte
}

// legacyApprovalDigests returns the older coverage digests NEWEST FIRST (v2
// before v1), each with its tag, for naming a mixed-version refusal. A digest
// that cannot be computed is skipped: it is only ever used to EXPLAIN a
// verification failure, never to accept anything.
func (c *MembershipFactContent) legacyApprovalDigests() []legacyApprovalDigest {
	out := make([]legacyApprovalDigest, 0, 2)
	if d, err := c.legacyV2AdmissionDigest(); err == nil {
		out = append(out, legacyApprovalDigest{Tag: legacyV2MembershipApprovalDomain, Digest: d})
	}
	if d, err := c.legacyAdmissionDigest(); err == nil {
		out = append(out, legacyApprovalDigest{Tag: legacyMembershipApprovalDomain, Digest: d})
	}
	return out
}

// membershipAdmission is the EXACT set of fields one approval authorises: the
// fact's payload, and deliberately NOT its anchor. This type is the coverage
// rule -- see admissionDigest for why an explicit field list replaced
// "marshal the content and hope nothing new is added later".
//
// The JSON tags and their order ARE the digest's wire encoding (two validators
// hash the bytes this produces), so neither may be reordered or renamed.
//
// COVERAGE OF ValidatorKey IS DELIBERATE. Every field of a member is signed --
// pubkey, name, index, consensusPubkey and fipsNpub -- because a member is one
// committed value and a field excluded here would be a field a submitter could
// swap after the approvals. `fipsNpub` in particular is the identity the mesh
// admission consumes (fipsadmission.go): signing the member while leaving it
// out would let a submitter redirect an approved admission to a different FIPS
// key. Adding a field to ValidatorKey therefore extends this digest ON PURPOSE;
// that is the one place the "explicit field list" rule is satisfied by the
// member type rather than by a field named here.
//
// COVERAGE OF Mint IS PRESENCE-SENSITIVE. It is a pointer with omitempty, so a
// nil bundle and a non-nil one marshal to different bytes: presence itself is
// inside the digest, and a submitter can neither ADD a mint to an approved
// non-rotation fact nor STRIP the mint out of an approved rotation without
// invalidating every signature. That is the whole point of an explicit rotation
// signal -- see MembershipFactContent.Mint.
type membershipAdmission struct {
	Schema      string          `json:"schema"`
	CohortID    string          `json:"cohortId"`
	Members     []ValidatorKey  `json:"members"`
	Threshold   int             `json:"threshold"`
	Max         int             `json:"max"`
	GroupKey    string          `json:"groupKey"`
	FrostPublic json.RawMessage `json:"frostPublic"`
	RequestID   string          `json:"requestId"`
	Mint        *MintBundle     `json:"mint,omitempty"`
}

// legacyMemberV1 is ValidatorKey as it was BEFORE `fipsNpub` existed. It is its
// own type, not ValidatorKey with a field blanked, so a field added to
// ValidatorKey later cannot leak into the v1 coverage by accident.
type legacyMemberV1 struct {
	Pubkey          string `json:"pubkey"`
	Name            string `json:"name"`
	Index           int    `json:"index"`
	ConsensusPubkey string `json:"consensusPubkey,omitempty"`
}

// membershipAdmissionV1 is the v1 coverage: the declared field list with no
// mint, and members carrying no `fipsNpub`.
type membershipAdmissionV1 struct {
	Schema      string           `json:"schema"`
	CohortID    string           `json:"cohortId"`
	Members     []legacyMemberV1 `json:"members"`
	Threshold   int              `json:"threshold"`
	Max         int              `json:"max"`
	GroupKey    string           `json:"groupKey"`
	FrostPublic json.RawMessage  `json:"frostPublic"`
	RequestID   string           `json:"requestId"`
}

// membershipAdmissionV2 is the v2 coverage: members as full ValidatorKey (so
// `fipsNpub` IS covered) and NO mint.
type membershipAdmissionV2 struct {
	Schema      string          `json:"schema"`
	CohortID    string          `json:"cohortId"`
	Members     []ValidatorKey  `json:"members"`
	Threshold   int             `json:"threshold"`
	Max         int             `json:"max"`
	GroupKey    string          `json:"groupKey"`
	FrostPublic json.RawMessage `json:"frostPublic"`
	RequestID   string          `json:"requestId"`
}

// MembershipFactContent is the exact content JSON of a kind-1453 membership
// fact.
type MembershipFactContent struct {
	Schema      string               `json:"schema"`
	CohortID    string               `json:"cohortId"`
	Members     []ValidatorKey       `json:"members"`
	Threshold   int                  `json:"threshold"`
	Max         int                  `json:"max"`
	GroupKey    string               `json:"groupKey"`
	FrostPublic json.RawMessage      `json:"frostPublic"`
	RequestID   string               `json:"requestId"`
	Approvals   []MembershipApproval `json:"approvals"`
	Height      int64                `json:"height"`
	BlockHash   string               `json:"blockHash"`
	// Mint, when non-nil, is an explicit ROTATION: the chain's committed mint
	// bundle for NEW cohorts becomes this value. nil means "the mint is
	// UNCHANGED" and is the only encoding of that statement.
	//
	// WHY PRESENCE AND NOT AN EQUALITY CHECK. If the mint fields were
	// unconditionally required, a roster-only fact would have to restate the
	// current tuple, and a STALE restatement (copied before an earlier
	// rotation) is by construction unequal to the current one -- so an
	// equality rule would read exactly the dangerous case as a legitimate
	// rotation and move the mint BACKWARDS, a money redirect via a fact that is
	// not a mint change at all. A pointer makes "unchanged" the zero value, so
	// the hazard is unrepresentable rather than merely forbidden, and it
	// mirrors Cohort.Mint so one idiom covers both sides. omitempty makes a
	// roster-only fact's encoding byte-distinguishable from a rotation's, and
	// the pointer is inside the admission digest, so presence itself is signed.
	//
	// Appended LAST, matching the convention every other omitempty field on
	// committed state follows (MembershipFactContent is not committed state, so
	// there is no re-encode constraint here; the position only has to be
	// stable).
	Mint *MintBundle `json:"mint,omitempty"`
}

// BuildMembershipFactEvent builds a signed kind-1453 membership fact. The
// schema is fixed here; the anchor and the roster identity ride in the tags
// exactly as every other fact carries them.
func BuildMembershipFactEvent(sk *btcec.PrivateKey, c MembershipFactContent, at int64) (*Event, error) {
	c.Schema = MembershipFactSchema
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	tags := [][]string{
		{"d", c.CohortID},
		{"height", strconv.FormatInt(c.Height, 10)},
		{"hash", c.BlockHash},
		{"p", NostrPubkeyHex(sk)},
	}
	return SignEvent(sk, KindMembership, string(body), tags, at)
}

// ParseMembershipFact reads a kind-1453 membership fact as a reader would: the
// kind, the signature, the schema, the tags cross-checked against the content,
// the member list, the threshold arithmetic, the public key package and the
// approval set. roster is the PRE-CHANGE roster (nil: no roster check, which is
// the shared predicate's documented behaviour).
//
// Everything here is a pure function of the event and the roster: nothing in
// this function knows the chain's current state. The state-dependent refusals
// (a duplicate cohort id, a colliding group key, the anchor) are in
// checkMembershipAgainstState.
func ParseMembershipFact(ev *Event, roster map[string]ValidatorKey) (*MembershipFactContent, error) {
	if ev == nil || ev.Kind != KindMembership {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not a membership fact (kind %d)", ErrMembershipBadSchema, kind)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMembershipBadSchema, err)
	}
	var c MembershipFactContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMembershipBadSchema, err)
	}
	if c.Schema != MembershipFactSchema {
		return nil, fmt.Errorf("%w: schema %q", ErrMembershipBadSchema, c.Schema)
	}
	if c.CohortID == "" {
		return nil, fmt.Errorf("%w: the fact names no cohort", ErrMembershipBadSchema)
	}

	// The tags are the anchor and the roster identity, and every one of them is
	// cross-checked against the content (mirroring lotevents.go:338-340).
	tagCohort, okD := tagValue(ev.Tags, "d")
	tagHeight, okH := tagValue(ev.Tags, "height")
	tagHash, okHash := tagValue(ev.Tags, "hash")
	tagPub, okP := tagValue(ev.Tags, "p")
	if !okD || !okP {
		return nil, fmt.Errorf("%w: the fact must carry d and p tags", ErrMembershipBadSchema)
	}
	if !okH || !okHash {
		return nil, fmt.Errorf("%w: the fact must carry height and hash tags", ErrFactUnanchored)
	}
	if tagCohort != c.CohortID {
		return nil, fmt.Errorf("%w: d tag names %s, content names %s", ErrMembershipBadSchema, tagCohort, c.CohortID)
	}
	if tagPub != ev.Pubkey {
		return nil, fmt.Errorf("%w: p tag names %s, the fact is signed by %s", ErrMembershipBadSchema, tagPub, ev.Pubkey)
	}
	if tagHeight != strconv.FormatInt(c.Height, 10) || tagHash != c.BlockHash {
		return nil, fmt.Errorf("%w: tags name height %s hash %s, content names %d %s",
			ErrFactAnchorMismatch, tagHeight, tagHash, c.Height, c.BlockHash)
	}

	// (1) the signer must be in the PRE-CHANGE roster -- the shared predicate,
	// whose nil-roster default is "no membership check".
	if !factSignerAllowed(ev, roster) {
		return nil, fmt.Errorf("%w: %s", ErrMembershipNotRoster, ev.Pubkey)
	}
	// (2a) the anchor must be present and sensical. Whether it can be RESOLVED
	// is not decided here: that is the seam's business (BindFactAnchor).
	if c.Height <= 0 || c.BlockHash == "" {
		return nil, fmt.Errorf("%w: height %d hash %q", ErrFactUnanchored, c.Height, c.BlockHash)
	}
	if !lowerHex(c.BlockHash, 64) {
		return nil, fmt.Errorf("%w: block hash %q is not 64 lowercase hex", ErrFactUnanchored, c.BlockHash)
	}
	if !lowerHex(c.RequestID, 64) {
		return nil, fmt.Errorf("%w: requestId %q is not 64 lowercase hex", ErrMembershipBadSchema, c.RequestID)
	}
	// The cohort's own group key must be a REAL compressed point before anything
	// compares it (review FIX 3). groupKeyX (frost.go:190-196) strips the first
	// two bytes of any 66-char string, so without this a key whose parity byte is
	// 0xff -- which no encoder produces -- was faithful to every x-only
	// comparison and was committed as the chain's group key. Every other entry
	// point for a group key (`arena init -group-key`, genesis) validates a
	// 66-hex 02/03 compressed point, and a malformed field of the fact is
	// ErrMembershipBadSchema, as a non-64-hex requestId already is.
	if !isPubHex(c.GroupKey) {
		return nil, fmt.Errorf("%w: groupKey %q is not a compressed secp256k1 point", ErrMembershipBadSchema, c.GroupKey)
	}
	if err := c.checkMembers(); err != nil {
		return nil, err
	}
	if err := c.checkFrostPublic(); err != nil {
		return nil, err
	}
	// The optional mint ROTATION is validated BEFORE the approvals, so a
	// malformed mint is named as such rather than surfacing as an approval
	// failure. Skipped entirely when the fact says nothing about the mint.
	if err := c.checkMint(); err != nil {
		return nil, err
	}
	if err := c.checkApprovals(roster); err != nil {
		return nil, err
	}
	return &c, nil
}

// checkPayload validates the PAYLOAD of a fact -- the fields the admission
// digest covers -- without an event, a roster or a state.
//
// It exists for the operator CLI: `arena joindigest` and `arena joinsign` must
// refuse a malformed payload BEFORE a validator signs it, because a signature
// over a payload the chain will refuse is time spent by every operator on the
// round. It deliberately reuses checkMembers and checkFrostPublic, so the
// payload rules cannot drift from the fact's.
//
// It does NOT decide the state-dependent refusals (a duplicate cohort id, a
// colliding group key, the anchor): those need committed state and belong to
// checkMembershipAgainstState. A payload that passes here can still be refused
// by the chain, and the runbook says so.
func (c *MembershipFactContent) checkPayload() error {
	if c.Schema != MembershipFactSchema {
		return fmt.Errorf("%w: schema %q, want %q", ErrMembershipBadSchema, c.Schema, MembershipFactSchema)
	}
	if c.CohortID == "" {
		return fmt.Errorf("%w: the payload names no cohort", ErrMembershipBadSchema)
	}
	if !isPubHex(c.GroupKey) {
		return fmt.Errorf("%w: groupKey %q is not a compressed secp256k1 point", ErrMembershipBadSchema, c.GroupKey)
	}
	if !lowerHex(c.RequestID, 64) {
		return fmt.Errorf("%w: requestId %q is not 64 lowercase hex", ErrMembershipBadSchema, c.RequestID)
	}
	if err := c.checkMembers(); err != nil {
		return err
	}
	if err := c.checkFrostPublic(); err != nil {
		return err
	}
	// The operator CLI refuses a malformed mint ROTATION before anyone signs
	// it, so a payload the chain will refuse does not cost every operator a
	// signature round.
	return c.checkMint()
}

// checkMint validates the fact's OPTIONAL mint bundle -- the explicit rotation
// signal. It is a PURE function of the payload (nothing about it needs
// committed state), so both the operator CLI (checkPayload) and the chain
// (ParseMembershipFact) call it, and neither can drift from the other. A nil
// bundle is not a rotation and is accepted untouched.
//
// The RULES live in MintBundle.validate -- the SAME validator the cohort
// resolver (mintBundleFor) applies -- so a bundle the chain will resolve is
// exactly a bundle a rotation may commit. This adds the ONE rule the resolver
// must not impose: CANONICITY. A fact is the only place a mint URL enters the
// chain from the network, so a non-canonical spelling (a trailing slash) is
// refused HERE, before it is committed; the resolver reads a URL the chain has
// already committed verbatim (a genesis `-mint .../`), and refusing to
// re-normalise it there is what keeps that chain usable.
//
// WHAT IT DELIBERATELY DOES NOT CHECK: that the keyset belongs to the mint,
// that the mint advertises NUT-10/NUT-11, that the keys match the keyset id.
// All three are NETWORK facts and cannot enter a deterministic transition
// (mintcaps.go); the startup gate is what makes them operational facts, and
// the runbook states the residual risk.
func (c *MembershipFactContent) checkMint() error {
	if c.Mint == nil {
		return nil
	}
	if err := c.Mint.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrMembershipBadMint, err)
	}
	if normalizeMint(c.Mint.MintURL) != c.Mint.MintURL {
		return fmt.Errorf("%w: mint url %q is not a canonical mint url", ErrMembershipBadMint, c.Mint.MintURL)
	}
	return nil
}

// checkMembers enforces the member list and the threshold arithmetic: 64
// lowercase hex pubkeys, indices a dense 1..Max permutation with no duplicate
// pubkey or index, and 2 <= Threshold <= Max <= 16 with Max == len(Members).
//
// The density of the indices is what makes a below-threshold cohort impossible
// as a fact: one index per member and Threshold <= Max together mean
// len(Members) >= Threshold always holds. That is why there is no
// below-threshold refusal here -- it belongs to removal.
func (c *MembershipFactContent) checkMembers() error {
	if len(c.Members) == 0 {
		return fmt.Errorf("%w: the fact names no members", ErrMembershipBadMember)
	}
	if c.Max != len(c.Members) {
		return fmt.Errorf("%w: max %d but %d members", ErrMembershipBadThreshold, c.Max, len(c.Members))
	}
	if c.Max > membershipMaxMembers {
		return fmt.Errorf("%w: max %d exceeds the FROST ceiling of %d", ErrMembershipBadThreshold, c.Max, membershipMaxMembers)
	}
	if c.Threshold < membershipMinThreshold || c.Threshold > c.Max {
		return fmt.Errorf("%w: threshold %d is outside %d..%d", ErrMembershipBadThreshold, c.Threshold, membershipMinThreshold, c.Max)
	}
	seenPub := make(map[string]bool, len(c.Members))
	seenIndex := make(map[int]bool, len(c.Members))
	seenConsensus := make(map[string]bool, len(c.Members))
	seenFIPS := make(map[string]bool, len(c.Members))
	for i, m := range c.Members {
		if !lowerHex(m.Pubkey, 64) {
			return fmt.Errorf("%w: member %d pubkey %q is not 64 lowercase hex", ErrMembershipBadMember, i, m.Pubkey)
		}
		// STAGE F: the consensus key travels in the member list because it is
		// the roster's statement of WHO produces this seat's blocks. It is
		// inside the admission digest (membershipAdmission embeds
		// []ValidatorKey), so every pre-change validator signs it.
		if m.ConsensusPubkey != "" {
			key := strings.ToLower(strings.TrimSpace(m.ConsensusPubkey))
			if !lowerHex(key, 64) {
				return fmt.Errorf("%w: member %d consensusPubkey %q is not 64 lowercase hex", ErrMembershipBadMember, i, m.ConsensusPubkey)
			}
			if seenConsensus[key] {
				return fmt.Errorf("%w: consensus key %s is named by more than one member", ErrMembershipBadMember, shortHex(key))
			}
			seenConsensus[key] = true
		}
		// The FIPS identity is COMMITTED here and ridden into the admission
		// digest through membershipAdmission.Members, so every pre-change
		// validator signs it. It must be a real npub (bech32 + secp256k1
		// x-only point) before the chain can ever admit it to a mesh, and one
		// identity may not name two members.
		if m.FIPSNpub != "" {
			if err := validateNPub(m.FIPSNpub); err != nil {
				return fmt.Errorf("%w: member %d: %v", ErrMembershipBadMember, i, err)
			}
			if seenFIPS[m.FIPSNpub] {
				return fmt.Errorf("%w: fips npub %s is named by more than one member", ErrMembershipBadMember, m.FIPSNpub)
			}
			seenFIPS[m.FIPSNpub] = true
		}
		if m.Index < 1 || m.Index > c.Max {
			return fmt.Errorf("%w: member %s index %d is outside 1..%d", ErrMembershipBadMember, m.Pubkey, m.Index, c.Max)
		}
		if seenPub[m.Pubkey] {
			return fmt.Errorf("%w: member %s is listed twice", ErrMembershipBadMember, m.Pubkey)
		}
		if seenIndex[m.Index] {
			return fmt.Errorf("%w: index %d is used twice", ErrMembershipBadMember, m.Index)
		}
		seenPub[m.Pubkey] = true
		seenIndex[m.Index] = true
	}
	return nil
}

// frostParticipantID renders a FROST participant index the way the ceremony's
// public key package keys its own shares: the index as 32 bytes of big-endian
// hex. `arena dkg` builds ids 1..=max (frost/src/main.rs:35-39,
// Identifier::try_from) and the packages the tool emits key their shares
// "000...001".."000...00N", so this is the encoding the chain is looking for.
func frostParticipantID(i int) string {
	return fmt.Sprintf("%064x", i)
}

// checkFrostPublic refuses a fact whose public key package does not describe the
// group key the fact claims (compared x-only), or whose shares are not
// structurally sound. The package is the ONLY source of the new cohort's
// Cohort.FrostPublic: without it the aggregate cannot be produced and the cohort
// can never sign.
//
// STRUCTURE OF verifying_shares (review FIX 4, option (a)). The check used to
// read verifying_key alone, so a package whose shares belonged to something else
// -- or did not exist -- was committed verbatim and could never aggregate, which
// is the exact failure this check exists to prevent. The chain does not need
// FROST arithmetic for this half: "one share per member, each a real compressed
// point, keyed by the cohort's participant ids" is a structural property of the
// package and of the fact's own Max.
//
// RESIDUAL RISK, stated rather than left silent (FIX 4, option (b)). The chain
// still cannot prove that the shares INTERPOLATE to the verifying key: a FROST
// public key package carries no polynomial commitments, so the only way to test
// it is to reconstruct shares the chain does not have and must never hold. A
// package whose shares are individually well-formed but were produced for a
// DIFFERENT group therefore still passes here and would still fail to aggregate.
// That gap is closed operationally, not here: the ceremony's receipts are
// exchanged and verified before the fact is submitted (spec Item 6 step 6 / §4
// of the handover), and the fact is submitted by a validator who ran it.
//
// checkMembers has already established Max == len(Members) >= 1.
func (c *MembershipFactContent) checkFrostPublic() error {
	if len(c.FrostPublic) == 0 {
		return fmt.Errorf("%w: the fact carries no frostPublic", ErrMembershipBadPublicKeyPackage)
	}
	var pkg struct {
		VerifyingKey    string            `json:"verifying_key"`
		VerifyingShares map[string]string `json:"verifying_shares"`
	}
	if err := json.Unmarshal(c.FrostPublic, &pkg); err != nil {
		return fmt.Errorf("%w: frostPublic is not a public key package: %v", ErrMembershipBadPublicKeyPackage, err)
	}
	if !isPubHex(pkg.VerifyingKey) {
		return fmt.Errorf("%w: verifying_key %q is not a compressed secp256k1 point", ErrMembershipBadPublicKeyPackage, pkg.VerifyingKey)
	}
	if groupKeyX(pkg.VerifyingKey) != groupKeyX(c.GroupKey) {
		return fmt.Errorf("%w: the package's verifying key %s is not the cohort's group key %s",
			ErrMembershipBadPublicKeyPackage, groupKeyX(pkg.VerifyingKey), groupKeyX(c.GroupKey))
	}
	// One share per member: a package with N members must key exactly ids 1..N.
	// len == Max together with every id 1..Max present means the id set is
	// exactly the cohort's, so an extra, foreign share is refused too.
	if len(pkg.VerifyingShares) != c.Max {
		return fmt.Errorf("%w: the package carries %d verifying shares for a cohort of %d members",
			ErrMembershipBadPublicKeyPackage, len(pkg.VerifyingShares), c.Max)
	}
	for i := 1; i <= c.Max; i++ {
		share, ok := pkg.VerifyingShares[frostParticipantID(i)]
		if !ok {
			return fmt.Errorf("%w: the package has no verifying share for participant %d", ErrMembershipBadPublicKeyPackage, i)
		}
		if !isPubHex(share) {
			return fmt.Errorf("%w: the verifying share for participant %d (%q) is not a compressed secp256k1 point",
				ErrMembershipBadPublicKeyPackage, i, share)
		}
	}
	return nil
}

// checkApprovals refuses an approval set that is not exactly one valid
// signature from each member of the PRE-CHANGE roster over the fact's ADMISSION
// DIGEST (admissionDigest). A partial set is refused: completeness is the whole
// point of carrying the set in the fact. The digest is what binds the approval
// to the payload it authorises -- see admissionDigest for the break that made
// that necessary.
//
// A SIGNATURE OVER A DIFFERENT COVERAGE VERSION IS REFUSED BY NAME. The digest
// is versioned (membershipApprovalDomain) and its coverage changed when
// `fipsNpub` joined ValidatorKey, so an approval from an older binary does not
// verify here. Rather than report that as a bare "did not sign this admission",
// the check recomputes the previous coverage's digest and, when the signature
// verifies over THAT, refuses with ErrMembershipApprovalDigestVersion -- which
// names the cause and tells the operator to re-run the round. Fail-closed
// either way: the legacy digest is never an acceptance path.
func (c *MembershipFactContent) checkApprovals(roster map[string]ValidatorKey) error {
	if len(roster) == 0 {
		if len(c.Approvals) != 0 {
			return fmt.Errorf("%w: %d approvals for a chain with no roster", ErrMembershipApprovalIncomplete, len(c.Approvals))
		}
		return nil
	}
	if len(c.Approvals) != len(roster) {
		return fmt.Errorf("%w: %d approvals for %d roster members", ErrMembershipApprovalIncomplete, len(c.Approvals), len(roster))
	}
	digest, err := c.admissionDigest()
	if err != nil {
		return fmt.Errorf("%w: the admission digest cannot be computed: %v", ErrMembershipBadSchema, err)
	}
	seen := make(map[string]bool, len(roster))
	for _, a := range c.Approvals {
		if _, ok := roster[a.Pubkey]; !ok {
			return fmt.Errorf("%w: an approval from %s, who is not in the pre-change roster", ErrMembershipApprovalIncomplete, a.Pubkey)
		}
		if seen[a.Pubkey] {
			return fmt.Errorf("%w: %s approved twice", ErrMembershipApprovalIncomplete, a.Pubkey)
		}
		if !schnorrVerifyHash(digest, a.Pubkey, a.Sig) {
			// NAME THE MIXED-VERSION CASE. A signature that does not verify
			// over THIS coverage may still verify over an OLDER coverage --
			// which is not a bad signature but a validator on an older binary.
			// The older digests are computed only to SAY SO, newest first so
			// the message names the binary most likely in play; they are never
			// an acceptance path, and a signature over one is REFUSED (review
			// §1/M6: the coverage change must be detectable, not silent).
			for _, l := range c.legacyApprovalDigests() {
				if schnorrVerifyHash(l.Digest, a.Pubkey, a.Sig) {
					return fmt.Errorf("%w: approval from %s was made over the %s admission digest; this node requires %s, so a validator is running an older binary and the round must be re-run (request %s)",
						ErrMembershipApprovalDigestVersion, a.Pubkey, l.Tag, membershipApprovalDomain, c.RequestID)
				}
			}
			return fmt.Errorf("%w: %s did not sign this admission (request %s)", ErrMembershipApprovalIncomplete, a.Pubkey, c.RequestID)
		}
		seen[a.Pubkey] = true
	}
	for pubkey := range roster {
		if !seen[pubkey] {
			return fmt.Errorf("%w: no approval from %s", ErrMembershipApprovalIncomplete, pubkey)
		}
	}
	return nil
}

// membershipEnv is what each of the two gates can supply. Admission (CheckTx)
// has no height of its own -- a.st.Height is H-1 -- so it passes nothing and
// Resolve=false; delivery (FinalizeBlock) knows the height it is finalising and
// resolves the anchor against the PARENT block.
//
// IT CARRIES NO NODE-LOCAL INPUT, and that is the fix rather than an accident
// (spec §7.5, settled 2026-12-05). It used to carry the node's retained block
// window (-retain-blocks), which made the state transition a function of a
// per-node setting: two validators with different windows accepted and refused
// the same fact at the same height and ended with DIFFERENT state -- a
// consensus split. The anchor is now the parent of the block being finalised,
// which every node holds and which can never be pruned, so there is nothing
// node-local left to pass in and no such divergence can exist.
type membershipEnv struct {
	// Height is the block being finalised (delivery). Zero when unknown, which
	// is admission: the anchor is NOT decided there.
	Height int64
	// Resolve asks for the anchor to be bound to a committed block through the
	// one seam (BindFactAnchor). Admission must never set it: an unresolvable
	// anchor at admission would drop the fact terminally instead of deciding it
	// at delivery.
	Resolve bool
}

// membershipCheck runs EVERY refusal against the pre-change state and mutates
// nothing. It is the whole of admission (CheckTx) and the first half of
// delivery.
func (s *State) membershipCheck(ev *Event, env membershipEnv) (*MembershipFactContent, error) {
	// The roster is read from the PRE-CHANGE Params: the applier never repoints
	// anything before the last refusal has passed, so this is the set the fact
	// must be signed and approved by. Roster() is never nil, so a chain with no
	// committed validators cannot accept a membership fact at all.
	c, err := ParseMembershipFact(ev, s.Params.Roster())
	if err != nil {
		return nil, err
	}
	if err := s.checkMembershipAgainstState(c, env); err != nil {
		return nil, err
	}
	return c, nil
}

// checkMembershipAgainstState is the state-dependent half of the validation:
// the cohort id, the group key and the anchor.
func (s *State) checkMembershipAgainstState(c *MembershipFactContent, env membershipEnv) error {
	p := s.Params
	// (3) the cohort id must be new. Params.Cohorts is append-only and an id is
	// never reused.
	if c.CohortID == legacyCohortID {
		// The legacy id is reserved: applying any fact materialises the
		// pre-change set as cohort-1 (Item 1 rule 3), so a fact naming it would
		// collide with the entry it is about to create.
		return fmt.Errorf("%w: %s is the reserved legacy id", ErrMembershipDuplicateCohort, c.CohortID)
	}
	for _, cohort := range p.Cohorts {
		if cohort.ID == c.CohortID {
			return fmt.Errorf("%w: %s", ErrMembershipDuplicateCohort, c.CohortID)
		}
	}
	// (4) the group key must be new, compared x-only, against every existing
	// cohort AND against the legacy top-level key.
	x := groupKeyX(c.GroupKey)
	for _, cohort := range p.Cohorts {
		if groupKeyX(cohort.GroupKey) == x {
			return fmt.Errorf("%w: %s is already the key of %s", ErrMembershipKeyCollision, x, cohort.ID)
		}
	}
	if groupKeyX(p.GroupKey) == x {
		return fmt.Errorf("%w: %s is the chain's current (pre-change) key", ErrMembershipKeyCollision, x)
	}
	// STAGE F: the consensus half. An addition must leave the roster and the
	// CometBFT validator set equal, so every new member has to name its
	// block-producing key once the chain binds them, and no existing member's
	// key may move. Evaluated HERE, before anything mutates, so a refusal
	// leaves Params byte-identical.
	if err := checkConsensusBinding(c, p.Validators); err != nil {
		return err
	}
	return checkMembershipAnchor(c, env)
}

// checkMembershipAnchor decides what can be decided about the anchor without a
// block hash, and (only at delivery) binds it through the seam.
//
// THE ANCHOR IS THE PARENT BLOCK (spec §7.5, settled 2026-12-05): the fact must
// name the block IMMEDIATELY PRECEDING the one being finalised, so the rule is
// `height == env.Height - 1` -- EQUALITY, never `height < env.Height`. The old
// rule bounded the anchor to the node's retained window (App.retain,
// -retain-blocks, default 100000). That window is NODE-LOCAL CONFIGURATION, and
// a fact inside one validator's window and outside another's was accepted on
// one and refused on the other, leaving the two app hashes different: a
// node-local input inside a state transition is a consensus split.
//
// Removing the retention inequality is the whole fix. No node-local value reaches
// this function any more, so the outcome is a function of the block being
// finalised and of nothing else.
//
// WHY THIS COSTS NOTHING. Every node holds the parent, and it CAN NEVER BE
// PRUNED: blocks are pruned only below `snap.lastHeight() - retain` (app.go
// Commit, which answers with RetainHeight), and `snap.lastHeight()` is at most
// `env.Height-1`, so the retained height is at most `env.Height-1-retain` and
// the block at `env.Height-1` is always at or above it. The hash comes from the
// one seam (BindFactAnchor -> blockHashLookup -> the block store through
// blockHashFromStore, node.go), asked for exactly the anchor height. A failure
// there is therefore a NODE FAULT -- no seam wired, or a damaged store -- and
// not an input condition of the fact, which is why ErrAnchorLookupUnavailable
// stays the name for the unwired case rather than being reported as a bad fact.
//
// COMPARISON CASE. A block hash only ever reaches this function already
// lower-case: ParseMembershipFact refuses one that is not 64 lower-case hex, and
// the seam lower-cases what the block store prints in UPPER case
// (blockHashFromStore; verdictpublish.go:741-745). BindFactAnchor then compares
// the two strings, so a well-formed fact is never refused as "anchored to a
// different block" over case.
func checkMembershipAnchor(c *MembershipFactContent, env membershipEnv) error {
	if c.Height <= 0 || c.BlockHash == "" {
		return fmt.Errorf("%w: height %d hash %q", ErrFactUnanchored, c.Height, c.BlockHash)
	}
	if !env.Resolve {
		// ADMISSION: structural only, and never a decision on the anchor.
		// CheckTx has no height of its own, and a rejection there is terminal
		// for the loopback fan-out (relaysubmit.go:53-58), so an anchor that
		// cannot be resolved YET must be admitted and decided at delivery
		// rather than dropped here.
		return nil
	}
	if env.Height <= 0 {
		// Delivery always knows the block it is finalising (FinalizeBlock sets
		// s.Height = req.Height before the applier runs), so a zero here is a
		// CALLER fault, not an input condition: refuse rather than wave it
		// through.
		return fmt.Errorf("%w: height %d hash %q: the block being finalised is unknown",
			ErrFactUnanchored, c.Height, c.BlockHash)
	}
	if c.Height != env.Height-1 {
		return fmt.Errorf("%w: anchor height %d is not the parent of the block being finalised (%d)",
			ErrFactUnanchored, c.Height, env.Height)
	}
	return BindFactAnchor(c.Height, c.BlockHash)
}

// applyMembershipFact is the applier: it runs every refusal against the
// pre-change state and, ONLY then, mutates. On a refusal nothing has been
// written, so Params is byte-identical -- which is what makes a Code 2 rejection
// a non-event consensus-wise.
func (s *State) applyMembershipFact(ev *Event, env membershipEnv) error {
	c, err := s.membershipCheck(ev, env)
	if err != nil {
		return err
	}
	return s.applyMembership(c)
}

// applyMembership writes the new cohort, in the order the handover pins:
//
//  1. read the mint bundle the new cohort will carry -- the fact's own ROTATION
//     when it names one, else the bundle the chain is on NOW (inheritance);
//  2. materialise the PRE-CHANGE set as a durable Cohorts entry (Item 1 rule 3)
//     -- idempotent by key, so a chain `arena init` already gave cohort-1
//     reuses it instead of appending a second entry with the same key;
//  3. append the new cohort, Max = len(Members), CreatedH = the fact's anchor,
//     Mint = the bundle from step 1;
//  4. repoint the top-level fields at it -- including the mint, but ONLY when
//     the fact named one.
//
// It never removes or rewrites a Cohorts entry: the list is the durable history
// and the top-level fields are the current set.
//
// ORDERING IS THE WHOLE COMPOSITION. The bundle is read BEFORE
// MaterialiseLegacyCohort freezes the pre-change set: repointing first would
// capture the NEW mint into cohort-1, which is the exact defect D1 removes, one
// level up. And the repoint happens only for a fact that NAMED a mint, so a
// roster-only fact inherits the mint and cannot move it at all.
//
// The fact's own bundle was already validated (checkMint, reached through
// membershipCheck) before this function is called, so a rotation that reaches
// here is well formed; a REFUSED fact never reaches here and leaves Params
// byte-identical.
func (s *State) applyMembership(c *MembershipFactContent) error {
	anchorH := c.Height
	// Step 1: the new cohort's mint bundle. A non-nil c.Mint is an explicit
	// rotation; nil is "the mint is UNCHANGED" and the new cohort inherits the
	// bundle the chain is on now. A chain whose committed mint cannot be
	// resolved is refused with ErrCohortNoMint -- fail closed, never a cohort
	// that cannot settle.
	var bundle MintBundle
	if c.Mint != nil {
		bundle = *c.Mint
	} else {
		b, err := s.Params.currentMintBundle()
		if err != nil {
			return fmt.Errorf("%w: the chain's committed mint cannot be inherited: %v", ErrCohortNoMint, err)
		}
		bundle = b
	}
	// Lineage (spec Item 7): the digest of the Params this transition
	// SUPERSEDES. It is taken BEFORE anything here mutates state -- before
	// MaterialiseLegacyCohort appends the legacy entry and before the top-level
	// fields move -- because that pre-transition Params is what the kind-1448
	// event last published and therefore what a client can actually hold.
	// Taking it after either step would name a digest that never appeared on
	// the wire, and the app's "is the new generation linked to mine?" check
	// could never match.
	//
	// The limitation is the field's own (app.go: PrevParamsVersion): the same
	// roster writes this link and signs the event, so a hostile generation that
	// knows the digest can forge it. It makes adoption traceable, not trusted.
	prev := paramsVersion(s.Params)
	if _, err := s.MaterialiseLegacyCohort(anchorH); err != nil {
		return err
	}
	// Order the members by their explicit index: identity is the index, not the
	// array position, and two encodings of one cohort must produce one state.
	members := append([]ValidatorKey(nil), c.Members...)
	sort.Slice(members, func(i, j int) bool { return members[i].Index < members[j].Index })
	names := make([]string, 0, len(members))
	for _, m := range members {
		names = append(names, m.Name)
	}
	s.Params.Cohorts = append(s.Params.Cohorts, Cohort{
		ID:          c.CohortID,
		Members:     members,
		Threshold:   c.Threshold,
		Max:         len(members),
		GroupKey:    c.GroupKey,
		FrostPublic: c.FrostPublic,
		CreatedH:    anchorH,
		Mint:        &bundle,
	})
	// The repoint. PrevParamsVersion is written in the SAME transition that
	// moves GroupKey, and it names the state left behind -- never the new one.
	s.Params.PrevParamsVersion = prev
	s.Params.GroupKey = c.GroupKey
	s.Params.FrostPublic = c.FrostPublic
	s.Params.Threshold = c.Threshold
	s.Params.Validators = members
	s.Params.ValidatorNames = names
	if c.Mint != nil {
		// A ROTATION moves the committed mint for NEW work only. The old
		// cohorts keep their own bundle, so every committed escrow still
		// resolves the mint it was admitted under; only the top-level fields
		// -- read solely by new bids (currentMintBundle) and new creates
		// (checkCreateMintAndRelays) -- move.
		s.repointMint(bundle)
	}
	return nil
}
