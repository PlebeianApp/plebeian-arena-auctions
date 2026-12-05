package main

// The join layer (spec §1 ITEM 5): the join REQUEST (kind 1455), the APPROVAL
// (kind 1456), and the store-but-never-submit view the validators read them
// through.
//
// WHY THESE ARE NOT CHAIN KINDS. A non-validator has no submission path to the
// chain at all: the transaction route is bound to loopback (node.go), so the
// only first contact a stranger can make is the relay. That is a property of
// the RPC binding, not of FIPS membership. So both events ride the relay and
// NEITHER is ever a transaction: decodeTx refuses both (app.go), and the
// observer retains them without ever reaching its submitter (see StoreKinds in
// relayobserve.go). They are deliberately absent from nostr.go's kind map and
// from AuctionKinds -- only the membership fact (kind 1453) is a chain kind.
//
// THE TWO DIGESTS, AND WHY THERE ARE TWO (stated here because this is the one
// place the two source documents pull apart). The relay approval authorises the
// REQUEST: it is signed by a validator's own key and its content names the
// request id AND the SHA-256 of the request's canonical content, so an approval
// can only ever authorise the request it was made for -- the Item 2 defect
// class ("a value the caller chooses is treated as authority": there, the free
// request id), closed at the relay layer. The membership fact then carries Item
// 2's approval SET, which is verified over the ADMISSION digest
// (admissionDigest, membershipfact.go) -- the fact's payload INCLUDING the new
// cohort's group key and public key package. Those do not exist until the
// ceremony has run, and the ceremony comes AFTER the approval (spec §1 ITEM 5:
// request -> approve -> every validator opens its ACL -> arena dkg -> the fact).
// So the relay round is collected BEFORE the ceremony and the fact's approval
// set is produced after it, over a strictly larger payload. PendingJoin.BindsFact
// is the join between the two and it is a SUBMIT-TIME check on the submitting
// validator, never part of the state transition: "which requests this node has
// seen on the relay" is node-local, and a node-local input inside a transition
// is the consensus split LESSONS §2 records.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// KindJoinRequest is the join request: a RELAY-ONLY event a stranger
	// publishes to ask to join, signed by the joiner's OWN key. There is no
	// roster check on it -- a stranger asking is the whole point. Named here
	// and not in nostr.go: it is not a chain kind, so it must never appear in
	// the chain's published kind map (spec §3.5).
	KindJoinRequest = 1455
	// KindJoinApprove is one validator's approval of one join request: also
	// RELAY-ONLY, signed by that validator's own key, and it names the request
	// id and the hash of the request's own content. It is never a transaction:
	// the fact (kind 1453) is the only thing that changes Params, and it is
	// submitted by a validator that already can.
	KindJoinApprove = 1456
)

// JoinKinds are the relay-only join-layer kinds, in one place so the observer's
// subscription and the diagnostics cannot disagree.
var JoinKinds = []int{KindJoinRequest, KindJoinApprove}

const (
	// JoinRequestSchema is the version tag every join request carries.
	JoinRequestSchema = "arena.join.request.v1"
	// JoinApproveSchema is the version tag every approval carries.
	JoinApproveSchema = "arena.join.approve.v1"
	// joinRequestDomain separates the request-content hash from every other
	// 32-byte value in the protocol, so a hash made here can never be replayed
	// as a hash made elsewhere.
	joinRequestDomain = "arena.join.request.v1"
)

var (
	// ErrJoinBadSchema: the event is not a well-formed care of the join layer
	// at all -- wrong kind, unparseable content, wrong schema tag, a missing or
	// inconsistent field. The event signature is verified before this parser
	// decides anything.
	ErrJoinBadSchema = errors.New("join_bad_schema")
	// ErrJoinBadRequestKey: the request's roster_pubkey is not a 64-character
	// lowercase hex Nostr pubkey. It is the identity the chain will look for in
	// the new cohort's member list, so a malformed one strands the joiner.
	ErrJoinBadRequestKey = errors.New("join_bad_roster_key")
	// ErrJoinBadFIPSPubkey: the request's fips_pubkey is not a 64-character
	// lowercase hex secp256k1 x-only key. The wire carries HEX, not the
	// operator's bech32 npub, because a bare npub in content is a reference
	// every relay running RejectUnprefixedNostrReferences refuses -- see the
	// file comment above BuildJoinRequestEvent. Without a usable key the mesh
	// step cannot run at all, so it is refused rather than passed on for a
	// human to mistype into a firewall rule.
	ErrJoinBadFIPSPubkey = errors.New("join_bad_fips_pubkey")
	// ErrJoinApprovalRequestMismatch: the approval does not bind to this
	// request -- a different request id, or the same id over different content.
	// This is the refusal that stops one approval round authorising another
	// request.
	ErrJoinApprovalRequestMismatch = errors.New("join_approval_request_mismatch")
	// ErrJoinNotRoster: the approval's signer is not in the chain's committed
	// roster. Refused, never waved through: an approval's whole content is "a
	// validator said yes".
	ErrJoinNotRoster = errors.New("join_not_roster")
	// ErrJoinRequestKeyMismatch: the request's roster_pubkey is not the key
	// that signed the event. THE SIGNATURE IS THE AUTHORITY: roster_pubkey is
	// a value the signer chooses, so without this binding any key can open a
	// round on behalf of any roster identity -- and the operator, who opens a
	// FIPS ACL for the npub in the request, would have no cryptographic basis
	// for "this person asked" (LESSONS §1, the fourth instance).
	ErrJoinRequestKeyMismatch = errors.New("join_request_key_mismatch")
	// ErrJoinContentTooLarge: the event's content is over
	// joinContentMaxBytes. The content length is attacker-controlled (unknown
	// JSON fields are ignored), so it is bounded before it is parsed; a 4 MiB
	// request would otherwise be retained by every validator.
	ErrJoinContentTooLarge = errors.New("join_content_too_large")
	// ErrJoinFactRequestMismatch: the membership fact does not name this
	// request, or does not admit its joiner. A SUBMIT-TIME refusal on the
	// validator assembling the fact -- it is never raised inside the state
	// transition (see the file comment).
	ErrJoinFactRequestMismatch = errors.New("join_fact_request_mismatch")
)

// joinContentMaxBytes bounds a join event's content. The request's five fields
// total under 220 bytes and an approval's five the same, so 4 KiB leaves 20x
// headroom for a field added later while making an attacker-sized payload
// impossible to retain. Refused by name (ErrJoinContentTooLarge) BEFORE the
// content is unmarshalled.
const joinContentMaxBytes = 4 << 10

// JoinRequestContent is the exact content JSON of a kind-1455 join request. It
// carries the joiner's ROSTER identity (the pubkey the new cohort's member list
// must contain) and its FIPS x-only key in HEX (what the operator adds to every
// validator's peer ACL after deriving the npub), and nothing else.
//
// WHY HEX AND NOT THE npub THE OPERATOR TYPES. `fips_pubkey` is a key the
// validators ACT ON (they add it to the mesh ACL), so it must not be mistakable
// for a mention; and a bech32 string in content is exactly what a relay running
// policies.RejectUnprefixedNostrReferences blocks. A 64-hex field removes both
// problems at the root. The CLI converts the operator's npub at the boundary;
// see fipsKeyHexFromNpub.
type JoinRequestContent struct {
	Schema       string `json:"schema"`
	RosterPubkey string `json:"roster_pubkey"`
	FIPSPubkey   string `json:"fips_pubkey"`
	At           int64  `json:"at"`
}

// joinRequestBinding is the EXACT set of fields the request-content hash
// covers. It is an explicit struct for the reason membershipAdmission is: a
// hash taken over "whatever the content happens to hold" silently admits every
// field added later. schema is normalised to the one value the parser accepts,
// so an approver that hashes a content whose Schema happens to be empty still
// gets the hash the chain will check.
//
// The JSON tags and their order ARE the hash's wire encoding, so neither may be
// reordered or renamed.
type joinRequestBinding struct {
	Schema       string `json:"schema"`
	RosterPubkey string `json:"roster_pubkey"`
	FIPSPubkey   string `json:"fips_pubkey"`
	At           int64  `json:"at"`
}

// requestDigest is the 32 bytes that bind an approval to the request's own
// content: SHA-256 over a domain separator and the canonical encoding of the
// request's four fields. It is NOT the request id and must never be treated as
// one -- the id is the event hash, which commits to the signature and the time
// as well; this commits to the content a validator is asked to authorise, so
// "approvals gathered for request A must not authorise request B" is true of
// the content and not merely of an identifier.
func (c JoinRequestContent) requestDigest() []byte {
	body, err := json.Marshal(joinRequestBinding{
		Schema:       JoinRequestSchema,
		RosterPubkey: c.RosterPubkey,
		FIPSPubkey:   c.FIPSPubkey,
		At:           c.At,
	})
	if err != nil {
		// The four fields are strings and an int64; json.Marshal cannot fail.
		// Returning a fixed sentinel rather than panicking keeps a hostile
		// content from taking a validator down.
		return nil
	}
	h := sha256.New()
	h.Write([]byte(joinRequestDomain))
	h.Write(body)
	return h.Sum(nil)
}

// JoinRequest is a parsed, signature-verified join request. ID is the request
// id every approval names, and it is the event id -- one string, no second
// identifier to get out of step. FIPSPubkey is the wire's 64 lowercase hex;
// FIPSNpub derives the bech32 form the operator and fips-allow-peer consume.
type JoinRequest struct {
	ID string
	// Signer is the event's own pubkey: the key that signed the request, and
	// -- because ParseJoinRequest refuses a mismatch -- always equal to
	// RosterPubkey. It is carried separately so the operator view can say WHO
	// ASKED rather than only what the content claims.
	Signer       string
	RosterPubkey string
	FIPSPubkey   string
	At           int64
	Event        Event
}

// FIPSNpub renders the request's hex key as the npub the operator adds to the
// mesh ACL. This is the validators' conversion point: the pending view calls it
// (PendingJoin.FIPSNpub), so the npub never has to be recomputed by hand.
func (r *JoinRequest) FIPSNpub() (string, error) {
	return fipsNpubFromKeyHex(r.FIPSPubkey)
}

// RequestHash is the hex of requestDigest: what an approval's request_hash must
// equal. Exported because the operator's tooling prints it beside the request.
func (r *JoinRequest) RequestHash() string {
	return hex.EncodeToString(JoinRequestContent{
		RosterPubkey: r.RosterPubkey,
		FIPSPubkey:   r.FIPSPubkey,
		At:           r.At,
	}.requestDigest())
}

// BuildJoinRequestEvent builds and signs a kind-1455 join request under the
// joiner's OWN key. Every field is validated here as well as in the parser, so
// a malformed request cannot be built at all: the failure belongs at the
// joiner, not on the relay and not in four validators' logs.
//
// fipsNpub is the OPERATOR's bech32 key; it is converted to 64 lowercase hex
// before it reaches the content. That boundary is the whole fix for the relay
// incompatibility (see JoinRequestContent): the operator keeps the UX, the
// wire carries a value no reference policy can block.
func BuildJoinRequestEvent(sk *btcec.PrivateKey, rosterPubkey, fipsNpub string, at int64) (*Event, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: no signing key", ErrJoinBadSchema)
	}
	// The builder refuses the shape the parser refuses: a request is signed by
	// the joiner's OWN key, so it cannot be built naming somebody else's.
	if signer := NostrPubkeyHex(sk); rosterPubkey != signer {
		return nil, fmt.Errorf("%w: roster_pubkey %q is not the signing key %q", ErrJoinRequestKeyMismatch, rosterPubkey, signer)
	}
	fipsPubkey, err := fipsKeyHexFromNpub(fipsNpub)
	if err != nil {
		return nil, err
	}
	if err := checkJoinRequestFields(rosterPubkey, fipsPubkey, at); err != nil {
		return nil, err
	}
	c := JoinRequestContent{Schema: JoinRequestSchema, RosterPubkey: rosterPubkey, FIPSPubkey: fipsPubkey, At: at}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return SignEvent(sk, KindJoinRequest, string(body), nil, at)
}

// ParseJoinRequest reads a kind-1455 join request as the observer would: the
// kind, the signature, the schema, the roster pubkey, the FIPS npub and the
// time. There is deliberately NO roster check: a stranger asking is the whole
// purpose of the kind, and the only things that authorise an admission are the
// approvals and the fact.
func ParseJoinRequest(ev *Event) (*JoinRequest, error) {
	if ev == nil || ev.Kind != KindJoinRequest {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not a join request (kind %d)", ErrJoinBadSchema, kind)
	}
	// Bound the work and the retained payload BEFORE unmarshalling: the content
	// length is the signer's to choose and unknown fields are ignored, so a
	// 4 MiB request would otherwise cost every validator 4 MiB of heap.
	if len(ev.Content) > joinContentMaxBytes {
		return nil, fmt.Errorf("%w: content is %d bytes, over the %d-byte limit", ErrJoinContentTooLarge, len(ev.Content), joinContentMaxBytes)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJoinBadSchema, err)
	}
	var c JoinRequestContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJoinBadSchema, err)
	}
	if c.Schema != JoinRequestSchema {
		return nil, fmt.Errorf("%w: schema %q", ErrJoinBadSchema, c.Schema)
	}
	if err := checkJoinRequestFields(c.RosterPubkey, c.FIPSPubkey, c.At); err != nil {
		return nil, err
	}
	// THE BINDING. roster_pubkey must be the key that signed the event, or the
	// content is merely a claim the signer chose and any key could ask on
	// behalf of any roster identity. This is the same check the approval makes
	// on its approver field (ParseJoinApproval), applied to the request.
	if c.RosterPubkey != ev.Pubkey {
		return nil, fmt.Errorf("%w: the request names roster key %q but was signed by %q",
			ErrJoinRequestKeyMismatch, c.RosterPubkey, ev.Pubkey)
	}
	return &JoinRequest{
		ID: ev.ID, Signer: ev.Pubkey, RosterPubkey: c.RosterPubkey, FIPSPubkey: c.FIPSPubkey, At: c.At, Event: *ev,
	}, nil
}

// checkJoinRequestFields is the one place the request's field rules live, so
// the builder and the parser cannot drift.
func checkJoinRequestFields(rosterPubkey, fipsPubkey string, at int64) error {
	if !lowerHex(rosterPubkey, 64) {
		return fmt.Errorf("%w: roster_pubkey %q is not 64 lowercase hex", ErrJoinBadRequestKey, rosterPubkey)
	}
	if _, err := decodeFIPSKeyHex(fipsPubkey); err != nil {
		return err
	}
	if at <= 0 {
		return fmt.Errorf("%w: the request names no time (at %d)", ErrJoinBadSchema, at)
	}
	return nil
}

// JoinApprovalContent is the exact content JSON of a kind-1456 approval.
//
// WHAT THE APPROVAL'S SIGNATURE COVERS, stated exactly: the approval is a Nostr
// event, so its signature is the BIP-340 signature over the event id, and the
// event id is SHA-256 over [0, pubkey, created_at, kind, tags, content]. The
// content is the four fields below, so the signature commits to
//
//	the approver's own pubkey, the request id, the SHA-256 of the REQUEST'S OWN
//	CONTENT (request_hash), and the approval time
//
// and request_hash is in turn SHA-256 over the request's schema, roster pubkey,
// FIPS npub and time. The interior of the binding is therefore the request's
// content, not a free-standing nonce: there is no value here that a caller can
// choose and have treated as authority (LESSONS §1). An approval made for one
// request cannot be attached to another -- Verify checks both the id and the
// content hash against the request it is given -- and it cannot be lifted to a
// different payload, because the payload is what the hash is over.
type JoinApprovalContent struct {
	Schema      string `json:"schema"`
	RequestID   string `json:"request_id"`
	RequestHash string `json:"request_hash"`
	Approver    string `json:"approver"`
	At          int64  `json:"at"`
}

// JoinApproval is a parsed, signature-verified approval.
type JoinApproval struct {
	ID          string
	RequestID   string
	RequestHash string
	Approver    string
	At          int64
	Event       Event
}

// BuildJoinApprovalEvent builds and signs one validator's approval of request,
// under THAT validator's own key.
func BuildJoinApprovalEvent(sk *btcec.PrivateKey, request *JoinRequest, at int64) (*Event, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: no signing key", ErrJoinBadSchema)
	}
	if request == nil || !lowerHex(request.ID, 64) {
		return nil, fmt.Errorf("%w: the approval needs the request it authorises", ErrJoinBadSchema)
	}
	// The hash this approval WRITES is validated, not trusted: it binds the
	// approval to the request's content, so writing an unusable one would
	// produce an event that can never verify against any request.
	if err := checkJoinRequestFields(request.RosterPubkey, request.FIPSPubkey, request.At); err != nil {
		return nil, err
	}
	hash := request.RequestHash()
	if !lowerHex(hash, 64) {
		return nil, fmt.Errorf("%w: the request hash %q is not 64 lowercase hex", ErrJoinBadSchema, hash)
	}
	if at <= 0 {
		return nil, fmt.Errorf("%w: the approval names no time (at %d)", ErrJoinBadSchema, at)
	}
	c := JoinApprovalContent{
		Schema:      JoinApproveSchema,
		RequestID:   request.ID,
		RequestHash: hash,
		Approver:    NostrPubkeyHex(sk),
		At:          at,
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return SignEvent(sk, KindJoinApprove, string(body), nil, at)
}

// ParseJoinApproval reads a kind-1456 approval: the kind, the signature, the
// schema, the two hex fields and the approver. The approver field must name the
// event's own signer -- a content field that could name somebody else would be
// exactly the "caller-chosen value used as authority" defect.
func ParseJoinApproval(ev *Event) (*JoinApproval, error) {
	if ev == nil || ev.Kind != KindJoinApprove {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not an approval (kind %d)", ErrJoinBadSchema, kind)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJoinBadSchema, err)
	}
	if len(ev.Content) > joinContentMaxBytes {
		return nil, fmt.Errorf("%w: content is %d bytes, over the %d-byte limit", ErrJoinContentTooLarge, len(ev.Content), joinContentMaxBytes)
	}
	var c JoinApprovalContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJoinBadSchema, err)
	}
	if c.Schema != JoinApproveSchema {
		return nil, fmt.Errorf("%w: schema %q", ErrJoinBadSchema, c.Schema)
	}
	if !lowerHex(c.RequestID, 64) {
		return nil, fmt.Errorf("%w: request_id %q is not 64 lowercase hex", ErrJoinBadSchema, c.RequestID)
	}
	if !lowerHex(c.RequestHash, 64) {
		return nil, fmt.Errorf("%w: request_hash %q is not 64 lowercase hex", ErrJoinBadSchema, c.RequestHash)
	}
	if !lowerHex(c.Approver, 64) {
		return nil, fmt.Errorf("%w: approver %q is not 64 lowercase hex", ErrJoinBadSchema, c.Approver)
	}
	if c.Approver != ev.Pubkey {
		return nil, fmt.Errorf("%w: approver %q is not the signer %q", ErrJoinBadSchema, c.Approver, ev.Pubkey)
	}
	if c.At <= 0 {
		return nil, fmt.Errorf("%w: the approval names no time (at %d)", ErrJoinBadSchema, c.At)
	}
	return &JoinApproval{
		ID: ev.ID, RequestID: c.RequestID, RequestHash: c.RequestHash, Approver: c.Approver, At: c.At, Event: *ev,
	}, nil
}

// Verify checks that this approval binds to request and that its signer is a
// member of roster, returning a NAMED refusal for each case.
//
// THE ROSTER IS REQUIRED. factSignerAllowed fails OPEN on a nil roster (it is
// shared with parsers that have no chain state to hand); this does not. An
// approval is a claim about the validator set, so "no roster to check against"
// means the claim cannot be checked, and an uncheckable approval is refused
// rather than counted.
func (a *JoinApproval) Verify(request *JoinRequest, roster map[string]ValidatorKey) error {
	if a == nil || request == nil || request.ID == "" {
		return fmt.Errorf("%w: nothing to bind an approval to", ErrJoinBadSchema)
	}
	if a.RequestID != request.ID {
		return fmt.Errorf("%w: the approval names request %s, this is %s", ErrJoinApprovalRequestMismatch, a.RequestID, request.ID)
	}
	if a.RequestHash != request.RequestHash() {
		return fmt.Errorf("%w: the approval signed %s, this request hashes to %s",
			ErrJoinApprovalRequestMismatch, a.RequestHash, request.RequestHash())
	}
	if roster == nil {
		return fmt.Errorf("%w: the approval cannot be checked without a roster", ErrJoinNotRoster)
	}
	if _, ok := roster[a.Approver]; !ok {
		return fmt.Errorf("%w: %s is not in the chain's roster", ErrJoinNotRoster, a.Approver)
	}
	return nil
}

// JoinApprovalRecord is one line of the round: an approver, and -- for a
// rejected line -- the NAMED refusal that rejected it.
type JoinApprovalRecord struct {
	Approver string `json:"approver"`
	Reason   string `json:"reason,omitempty"`
}

// PendingJoin is one row of the validators' pending list: a request seen on the
// relay, WHO SIGNED IT, the approvals collected for it, and what is still
// missing.
type PendingJoin struct {
	RequestID string `json:"requestId"`
	// Signer is the request event's own pubkey. ParseJoinRequest refuses a
	// request whose roster_pubkey is not its signer, so today the two are equal
	// by construction; the field is reported separately so the operator sees
	// who asked, not only what the content claims.
	Signer       string `json:"signer"`
	RosterPubkey string `json:"rosterPubkey"`
	// FIPSPubkey is the WIRE form: 64 lowercase hex, as the event carries it.
	// The operator-facing npub is FIPSNpub below; the ACL step consumes that.
	FIPSPubkey string `json:"fipsPubkey"`
	// FIPSNpub is derived from FIPSPubkey by the same decoder the parser used,
	// so fips-allow-peer can be handed a row without an operator re-encoding
	// the key by hand (and mistyping it).
	FIPSNpub string `json:"fipsNpub"`
	// RequestHash is SHA-256 over the request's own content (requestDigest),
	// and it is the value a kind-1456 approval must name. The operator CLI
	// prints it so an approver can bind to the content instead of to an id
	// somebody relayed to them; it is a pure function of the four fields above
	// and the request time, so the raw and cached views agree byte for byte.
	RequestHash string               `json:"requestHash"`
	At          int64                `json:"at"`
	Approvals   []JoinApprovalRecord `json:"approvals"`
	Missing     []string             `json:"missing"`
	Rejected    []JoinApprovalRecord `json:"rejected"`
	Complete    bool                 `json:"complete"`
}

// joinEventSet is the parsed, verified input of the pending view: the one shape
// both entry points produce. The raw-event path parses here; the observer's
// stored path carries the parse it already made when the event was retained.
type joinEventSet struct {
	requests  []JoinRequest
	approvals []JoinApproval
}

func (set *joinEventSet) addEvent(ev Event) {
	switch ev.Kind {
	case KindJoinRequest:
		if r, err := ParseJoinRequest(&ev); err == nil {
			set.requests = append(set.requests, *r)
		}
	case KindJoinApprove:
		if a, err := ParseJoinApproval(&ev); err == nil {
			set.approvals = append(set.approvals, *a)
		}
	}
}

func (set *joinEventSet) addStored(item StoredJoin) {
	if item.Request != nil {
		set.requests = append(set.requests, *item.Request)
	}
	if item.Approval != nil {
		set.approvals = append(set.approvals, *item.Approval)
	}
}

// PendingJoins is the validators' pending list over raw relay events. It is a
// PURE FUNCTION OF THE EVENT SET: requests are ordered by (created_at, id) and
// the candidate approvals for one approver are ordered the same way, so neither
// the slice order a caller happened to deliver nor a map's iteration order can
// change a byte of the result. It is an OPERATOR VIEW, never committed state --
// nothing in this file writes Params, and the only thing that can admit
// anybody is a membership fact carrying a complete approval set over the
// admission digest.
//
// WHY A STORE AND NOT A RELAY RE-READ. The store is this node's own view of the
// join layer, and a re-read would add a second network dependency to an
// operator's admin path. A restart does NOT rebuild it from the auction cursor
// (that cursor advances on unrelated create/bid traffic, so it can sit past a
// request this node retained before that traffic committed). It rebuilds from
// the STORE'S OWN retention window instead -- storeTTL in relayobserve.go -- so
// every request the store could still hold is inside the window the restart
// asks for. See ObserverConfig.StoreKinds.
func PendingJoins(seen []Event, p Params) []PendingJoin {
	var set joinEventSet
	for _, ev := range seen {
		set.addEvent(ev)
	}
	return pendingJoinRows(set, p)
}

// PendingJoinsStored is PendingJoins over the observer's retained records. The
// parse -- and the signature verification inside it -- happened ONCE, in the
// observer's retain path, on the same bytes it stored. A GET therefore does no
// cryptography, and the cached record is not a caller asserting "this was
// verified": it is the verified result itself.
func PendingJoinsStored(stored []StoredJoin, p Params) []PendingJoin {
	var set joinEventSet
	for _, item := range stored {
		set.addStored(item)
	}
	return pendingJoinRows(set, p)
}

// pendingJoinRows is the one builder behind both entry points, so the raw and
// the cached path cannot drift.
func pendingJoinRows(set joinEventSet, p Params) []PendingJoin {
	roster := p.Roster()
	requests := map[string]JoinRequest{}
	for _, r := range set.requests {
		if existing, dup := requests[r.ID]; dup {
			// The id is the event hash, so two events sharing one id are the
			// same event; keep the fixed-order first anyway rather than depend
			// on arrival order.
			if joinRequestBefore(r, existing) {
				requests[r.ID] = r
			}
			continue
		}
		requests[r.ID] = r
	}
	// EVERY candidate per (request, approver) is kept: the runbook requires
	// hand-signing the approval content, so a mistyped request_hash is expected
	// and a later correction must be able to supersede it. The list is sorted
	// so choosing from it is a pure function of the set.
	candidates := map[string]map[string][]JoinApproval{}
	for _, a := range set.approvals {
		if candidates[a.RequestID] == nil {
			candidates[a.RequestID] = map[string][]JoinApproval{}
		}
		candidates[a.RequestID][a.Approver] = append(candidates[a.RequestID][a.Approver], a)
	}
	for _, byApprover := range candidates {
		for _, list := range byApprover {
			sort.Slice(list, func(i, j int) bool { return joinApprovalBefore(list[i], list[j]) })
		}
	}

	// Requests in a committed order: by the request's own time, then by id, so
	// a relay that delivers them in another order yields the same list.
	ids := make([]string, 0, len(requests))
	for id := range requests {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if requests[ids[i]].At != requests[ids[j]].At {
			return requests[ids[i]].At < requests[ids[j]].At
		}
		return ids[i] < ids[j]
	})

	out := make([]PendingJoin, 0, len(ids))
	for _, id := range ids {
		r := requests[id]
		if isCommittedValidator(p, r.RosterPubkey) {
			// Already admitted: the committed fact set is the other half of
			// the pending list, and a member of any cohort is not pending.
			continue
		}
		// The npub is a pure re-encoding of a key the parser already accepted
		// as a curve point, so this cannot fail for a row that reached here;
		// an empty value would mean the row was built by something other than
		// ParseJoinRequest.
		fipsNpub, _ := r.FIPSNpub()
		row := PendingJoin{
			RequestID: r.ID, Signer: r.Signer, RosterPubkey: r.RosterPubkey,
			FIPSPubkey: r.FIPSPubkey, FIPSNpub: fipsNpub,
			RequestHash: r.RequestHash(),
			At:          r.At,
			Approvals:   []JoinApprovalRecord{}, Missing: []string{}, Rejected: []JoinApprovalRecord{},
		}
		// Approvers in a fixed order, so a rejection list is never "whichever
		// key the map yielded first" -- an error string that escapes into a
		// message must be a pure function of the inputs (LESSONS §2).
		approvers := make([]string, 0, len(candidates[id]))
		for pubkey := range candidates[id] {
			approvers = append(approvers, pubkey)
		}
		sort.Strings(approvers)
		counted := map[string]bool{}
		for _, pubkey := range approvers {
			if err := chooseApproval(candidates[id][pubkey], &r, roster); err != nil {
				row.Rejected = append(row.Rejected, JoinApprovalRecord{Approver: pubkey, Reason: err.Error()})
				continue
			}
			row.Approvals = append(row.Approvals, JoinApprovalRecord{Approver: pubkey})
			counted[pubkey] = true
		}
		// Missing in a fixed order -- pubkey ascending, not roster position --
		// so the list is a pure function of committed facts and cannot inherit
		// an accidental ordering. Sorted rather than merely stable for the
		// reason LESSONS §2 gives: this text escapes into an operator's view
		// and into any message derived from it, so it must be reproducible.
		missing := make([]string, 0, len(p.Validators))
		for _, m := range p.Validators {
			if !counted[m.Pubkey] {
				missing = append(missing, m.Pubkey)
			}
		}
		sort.Strings(missing)
		row.Missing = missing
		row.Complete = len(p.Validators) > 0 && len(row.Missing) == 0
		out = append(out, row)
	}
	return out
}

// chooseApproval reports whether ANY candidate for this (request, approver)
// verifies. A VALID approval is preferred over an invalid one, which is what
// makes the documented recovery from a mistyped request_hash work: the oldest
// line used to win, so publishing a correction changed nothing. When none is
// valid the refusal of the fixed-order FIRST candidate is returned, so the
// reason string is reproducible from the set alone.
func chooseApproval(list []JoinApproval, request *JoinRequest, roster map[string]ValidatorKey) error {
	var firstErr error
	for i := range list {
		err := list[i].Verify(request, roster)
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("%w: no approval to check", ErrJoinBadSchema)
	}
	return firstErr
}

// joinRequestBefore and joinApprovalBefore are the fixed orders the view
// dedupes and picks by. They are (created_at, id) in both cases: time first
// because the operator's mental model is a round in progress, id to break a
// tie reproducibly.
func joinRequestBefore(a, b JoinRequest) bool {
	if a.At != b.At {
		return a.At < b.At
	}
	return a.ID < b.ID
}

func joinApprovalBefore(a, b JoinApproval) bool {
	if a.At != b.At {
		return a.At < b.At
	}
	return a.ID < b.ID
}

// BindsFact reports whether the membership fact c is the fact for THIS pending
// request: it names the same request id and admits the request's joiner.
//
// IT IS A SUBMIT-TIME CHECK AND MUST STAY OUT OF THE STATE TRANSITION. "This
// node has seen that request on the relay" is node-local -- the relay, the
// cursor and the observer's store are not consensus inputs -- and a node-local
// value inside a transition is the consensus split LESSONS §2 records. The
// transition validates the fact on its own terms (Item 2: the roster, the
// approvals over the admission digest, the anchor, the cohort id); this is what
// the operator's tooling checks before it signs and submits, so a fact cannot
// be assembled for one request and submitted as another.
func (p PendingJoin) BindsFact(c *MembershipFactContent) error {
	if c == nil {
		return fmt.Errorf("%w: there is no fact to bind", ErrJoinFactRequestMismatch)
	}
	if c.RequestID != p.RequestID {
		return fmt.Errorf("%w: the fact names request %s, this round is for %s",
			ErrJoinFactRequestMismatch, c.RequestID, p.RequestID)
	}
	for _, m := range c.Members {
		if m.Pubkey == p.RosterPubkey {
			return nil
		}
	}
	return fmt.Errorf("%w: the fact does not admit the request's joiner %s", ErrJoinFactRequestMismatch, p.RosterPubkey)
}

// isCommittedValidator reports whether pubkey is already a validator of the
// chain's CURRENT set or of any cohort it has been on. It reads only committed
// Params.
func isCommittedValidator(p Params, pubkey string) bool {
	for _, v := range p.Validators {
		if v.Pubkey == pubkey {
			return true
		}
	}
	for _, c := range p.Cohorts {
		for _, m := range c.Members {
			if m.Pubkey == pubkey {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// The FIPS npub (bech32, BIP-173).
//
// The chain validates the npub itself rather than deferring to the operator,
// because the npub is what reaches /etc/fips/peers.allow and the derived
// firewall drop-in: a typo there is a silent hole, and the failure surfaces
// hours later as "the ceremony will not aggregate". fips-allow-peer re-derives
// and re-validates with fipsctl, so this is the first of two checks, not the
// only one.
//
// This is a local implementation and NOT go-nostr's nip19 on purpose: nip19
// lives in the same module but pulls btcsuite/btcutil into the build, which is
// not in go.mod, so importing it changes the module graph and `go mod tidy
// -diff` stops being empty. Thirty lines of BIP-173 beats a dependency change
// on a chain the owner has frozen.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Polymod is BIP-173's checksum function.
func bech32Polymod(values []byte) uint32 {
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	for _, v := range values {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				checksum ^= generator[i]
			}
		}
	}
	return checksum
}

// bech32ExpandHRP is the human-readable part's contribution to the checksum.
func bech32ExpandHRP(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// bech32Decode splits a bech32 string into its human-readable part and its
// 5-bit data symbols, with the checksum verified and stripped. It accepts
// lower case only: NIP-19 keys are written lower case, and accepting both
// spellings would give one key several encodings.
func bech32Decode(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > 90 {
		return "", nil, fmt.Errorf("bech32: length %d is outside 8..90", len(s))
	}
	if s != strings.ToLower(s) {
		return "", nil, errors.New("bech32: must be lower case")
	}
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || len(s)-sep-1 < 6 {
		return "", nil, errors.New("bech32: no separator, or no checksum")
	}
	hrp := s[:sep]
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", nil, errors.New("bech32: human-readable part out of range")
		}
	}
	data := make([]byte, 0, len(s)-sep-1)
	for i := sep + 1; i < len(s); i++ {
		idx := strings.IndexByte(bech32Charset, s[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("bech32: invalid character %q", s[i])
		}
		data = append(data, byte(idx))
	}
	if bech32Polymod(append(bech32ExpandHRP(hrp), data...)) != 1 {
		return "", nil, errors.New("bech32: checksum mismatch")
	}
	return hrp, data[:len(data)-6], nil
}

// bech32ConvertBits regroups a byte slice between bit widths, BIP-173's own
// conversion.
func bech32ConvertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	maxv := uint32(1)<<to - 1
	out := make([]byte, 0, len(data)*int(from)/int(to)+1)
	for _, v := range data {
		if uint32(v)>>from != 0 {
			return nil, errors.New("bech32: data value out of range")
		}
		acc = acc<<from | uint32(v)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(to-bits))&maxv))
		}
		return out, nil
	}
	if bits >= from || (acc<<(to-bits))&maxv != 0 {
		return nil, errors.New("bech32: incomplete group")
	}
	return out, nil
}

// decodeFIPSPubkey validates an npub and returns its 32-byte x-only key: the
// bech32 checksum is verified, the prefix must be npub, the payload must be
// exactly 32 bytes, and those bytes must be a secp256k1 x-coordinate.
func decodeFIPSPubkey(s string) ([]byte, error) {
	hrp, data, err := bech32Decode(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrJoinBadFIPSPubkey, s, err)
	}
	if hrp != "npub" {
		return nil, fmt.Errorf("%w: %q names a %q key, not an npub", ErrJoinBadFIPSPubkey, s, hrp)
	}
	raw, err := bech32ConvertBits(data, 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrJoinBadFIPSPubkey, s, err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("%w: %q carries %d bytes, want 32", ErrJoinBadFIPSPubkey, s, len(raw))
	}
	// FIPS IDENTITY KEYS ARE SECP256K1, not ed25519: the daemon links
	// libsecp256k1 and signs BIP-340 schnorr, and the npub payload is the
	// 32-byte x-only key. So a well-formed-length value can still be
	// meaningless -- about half of all 32-byte strings are not an
	// x-coordinate -- and that is exactly the hand-typed case this decoder
	// exists to catch. Lift it here, where the refusal can name the request,
	// rather than leaving fipsctl to refuse it at the ACL step hours later.
	if _, err := schnorr.ParsePubKey(raw); err != nil {
		return nil, fmt.Errorf("%w: %q is not a secp256k1 x-only point: %v", ErrJoinBadFIPSPubkey, s, err)
	}
	return raw, nil
}

// decodeFIPSKeyHex validates the WIRE form of the FIPS key: 64 lowercase hex
// characters that decode to 32 bytes forming a secp256k1 x-only point.
//
// The point check is not redundant with the length check: FIPS identity keys are
// secp256k1, and about half of all 32-byte strings are not an x-coordinate, so
// a typo'd hex value can be well-formed and still unusable. Refusing it here
// names the request rather than leaving fipsctl to refuse it at the ACL step.
func decodeFIPSKeyHex(s string) ([]byte, error) {
	if !lowerHex(s, 64) {
		return nil, fmt.Errorf("%w: fips_pubkey %q is not 64 lowercase hex", ErrJoinBadFIPSPubkey, s)
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("%w: fips_pubkey %q does not decode to 32 bytes: %v", ErrJoinBadFIPSPubkey, s, err)
	}
	if _, err := schnorr.ParsePubKey(raw); err != nil {
		return nil, fmt.Errorf("%w: fips_pubkey %q is not a secp256k1 x-only point: %v", ErrJoinBadFIPSPubkey, s, err)
	}
	return raw, nil
}

// fipsKeyHexFromNpub is the OPERATOR BOUNDARY: it accepts the bech32 npub
// `fipsctl pub` prints and yields the 64 lowercase hex the wire carries. The
// CLI and the builder call it; the parser never does, because the wire must be
// hex and accepting an npub there would reintroduce the relay-blockable form.
func fipsKeyHexFromNpub(npub string) (string, error) {
	raw, err := decodeFIPSPubkey(npub)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// fipsNpubFromKeyHex is the reverse: the validators' conversion from the wire
// hex to the npub that /etc/fips/peers.allow and fips-allow-peer consume. It
// validates the hex first, so a malformed stored row cannot produce an npub.
func fipsNpubFromKeyHex(keyHex string) (string, error) {
	raw, err := decodeFIPSKeyHex(keyHex)
	if err != nil {
		return "", err
	}
	npub, err := EncodeFIPSPubkey(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %v", ErrJoinBadFIPSPubkey, keyHex, err)
	}
	return npub, nil
}

// EncodeFIPSPubkey renders a 32-byte x-only key as an npub, the form
// fipsctl and fips-allow-peer take. It exists so tooling (and the tests) can
// produce the exact string the ACL step consumes, rather than a second,
// hand-rolled encoder drifting from the reader.
func EncodeFIPSPubkey(raw []byte) (string, error) {
	if len(raw) != 32 {
		return "", fmt.Errorf("npub: %d bytes, want 32", len(raw))
	}
	return encodeBech32("npub", raw)
}

// encodeBech32 renders raw bytes as a bech32 string under hrp (BIP-173). It is
// the ONE encoder: EncodeFIPSPubkey uses it for npub and `arena bootstrap` uses
// it for the nsec it writes to fips.key, so the two cannot drift. The checksum
// is computed over the 5-bit payload with the six zero symbols BIP-173
// reserves for it, then XORed with 1 (the bech32 constant).
func encodeBech32(hrp string, raw []byte) (string, error) {
	data, err := bech32ConvertBits(raw, 8, 5, true)
	if err != nil {
		return "", err
	}
	checksum := bech32Polymod(append(bech32ExpandHRP(hrp), append(append([]byte(nil), data...), 0, 0, 0, 0, 0, 0)...)) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range append(data, byte(checksum>>25&31), byte(checksum>>20&31), byte(checksum>>15&31),
		byte(checksum>>10&31), byte(checksum>>5&31), byte(checksum&31)) {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String(), nil
}
