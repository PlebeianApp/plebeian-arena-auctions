package main

// The pairing layer (STAGE A): kinds 1457 (announce), 1458 (pair request) and
// 1459 (pair accept), and the read view a running validator serves them
// through.
//
// WHY THIS IS NOT THE JOIN LAYER. JOIN attaches a validator to an EXISTING
// chain in a new cohort through a kind-1453 membership fact, which Stage F
// (e3181f5) emits into the CometBFT validator set at consensusPower: a joiner
// PRODUCES BLOCKS and signs, exactly like a founder (app.go:1711-1720 derives
// ValidatorUpdates from Params.Validators, which the membership fact writes;
// consensus.go:80-81 pins the one power). This comment used to say a joiner
// "never makes anybody a CometBFT validator" -- that was true when it was
// written (669f594, two hours before Stage F) and Stage F changed it without
// updating this text. PAIR is the ratified bootstrap -- "start at 2-of-2; a
// validator coming online first asks to be linked with another validator"
// (OWNER-DECISIONS-2026-12-03.md:28,38) -- where two validators CREATE a chain
// together. Nothing existed for it, so the kinds are new and the flow is
// announce -> request -> accept.
//
// LEGACY GENESIS CAVEAT: on a pre-Stage-F genesis whose members carry no
// ConsensusPubkey, a join fact that names no keys emits no update and the
// joiner is a FROST co-signer only (consensus.go:310-314 takes the legacy
// branch). checkConsensusBinding refuses that shape once the chain binds keys,
// so it is migratable in the same fact -- but confirm the deployed genesis
// before promising a third validator.
//
// RELAY-ONLY, LIKE THE JOIN LAYER. None of these kinds is a chain transaction:
// they are absent from nostr.go's published kind map, absent from RelayKinds
// (the submitted kinds), and decodeTx refuses them. The observer SUBSCRIBES and
// RETAINS them (ObserverConfig.StoreKinds, relayobserve.go) and never hands one
// to its submitter. A pairing event therefore has no chain effect at all: it is
// discovery and transport, and the chain's record of the pairing is the genesis
// the accept leads to in Stage B.
//
// 🔐 THE SIGNER BINDING, AND WHY IT IS THE POINT OF THIS FILE. Every event here
// names a roster_pubkey -- the Nostr identity the counterparty will see as "who
// is asking" and, in Stage B, the identity written into the joint genesis.
// roster_pubkey is a value the SIGNER chooses in the content, so without a
// binding any key could publish an announce on behalf of somebody else's
// identity, and a second validator would pair with a name rather than with a
// key. The parser therefore refuses, by name (ErrPairRequestKeyMismatch), any
// event whose content roster_pubkey is not the event's own signer. This is the
// programme's recurring defect class -- five prior instances, most recently
// Item 5's roster_pubkey -- and it is the sixth if it is missing. The builders
// make the mismatch unbuildable: they take only the signing key and derive
// roster_pubkey from it, so the CLI has no flag that could name another key.
//
// BOUNDED CONTENT. Content length is chosen by the signer and unknown JSON
// fields are ignored, so every parser checks pairContentMaxBytes BEFORE
// json.Unmarshal. An announce's six fields total under 300 bytes; 4 KiB leaves
// room for a field added later and makes an attacker-sized payload impossible
// to retain on every validator.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	// KindPairAnnounce is a validator announcing it is available to pair.
	// RELAY-ONLY: never a transaction (see the file comment).
	KindPairAnnounce = 1457
	// KindPairRequest is a second validator asking to be linked with an
	// announced one. It names the announce it answers (responds_to).
	KindPairRequest = 1458
	// KindPairAccept is the announced validator accepting one request. In
	// Stage B it carries (or points at) the joint genesis; Stage A carries the
	// digest the genesis must hash to.
	KindPairAccept = 1459
)

// PairKinds are the relay-only pairing kinds, in one place so the observer's
// subscription and the diagnostics cannot disagree.
var PairKinds = []int{KindPairAnnounce, KindPairRequest, KindPairAccept}

const (
	// PairAnnounceSchema is the version tag every announce carries.
	PairAnnounceSchema = "arena.pair.announce.v1"
	// PairRequestSchema is the version tag every pair request carries.
	PairRequestSchema = "arena.pair.request.v1"
	// PairAcceptSchema is the version tag every accept carries.
	PairAcceptSchema = "arena.pair.accept.v1"
)

var (
	// ErrPairBadSchema: not a well-formed care of the pairing layer at all --
	// wrong kind, unparseable content, wrong schema tag, missing time.
	ErrPairBadSchema = errors.New("pair_bad_schema")
	// ErrPairBadRosterKey: roster_pubkey is not a 64-character lowercase hex
	// Nostr pubkey.
	ErrPairBadRosterKey = errors.New("pair_bad_roster_key")
	// ErrPairRequestKeyMismatch: the content names a roster key that is not the
	// key that signed the event. THE SIGNATURE IS THE AUTHORITY. Refused by
	// name for all three kinds, not only the request the constant is named
	// after: an announce or an accept that names somebody else's identity is
	// the same authorization break.
	ErrPairRequestKeyMismatch = errors.New("pair_request_key_mismatch")
	// ErrPairBadFIPSPubkey: fips_pubkey is not a 64-hex secp256k1 x-only point.
	// The mesh step cannot run without a usable key, so it is refused here
	// rather than left for a human to mistype into a firewall rule.
	ErrPairBadFIPSPubkey = errors.New("pair_bad_fips_pubkey")
	// ErrPairBadConsensusKey: consensus_pubkey is not 64 lowercase hex. Stage B
	// writes it into the joint genesis as a CometBFT validator key, so a
	// malformed one would strand the whole pairing at the genesis step.
	ErrPairBadConsensusKey = errors.New("pair_bad_consensus_key")
	// ErrPairBadValidatorName: validator_name is empty, too long, or carries a
	// control character. It is operator-facing text and ends up in a genesis,
	// so it is bounded and printable.
	ErrPairBadValidatorName = errors.New("pair_bad_validator_name")
	// ErrPairContentTooLarge: content is over pairContentMaxBytes. Checked
	// before the content is unmarshalled (see the file comment).
	ErrPairContentTooLarge = errors.New("pair_content_too_large")
	// ErrPairInvalidRespondsTo: a request's responds_to is not a 64-hex event
	// id. It names the announce being answered.
	ErrPairInvalidRespondsTo = errors.New("pair_invalid_responds_to")
	// ErrPairInvalidRequestID: an accept's request_id is not a 64-hex event id.
	ErrPairInvalidRequestID = errors.New("pair_invalid_request_id")
	// ErrPairInvalidGenesisHash: an accept's genesis_sha256 is not 64 lowercase
	// hex. Stage B verifies the received genesis against it, so an unusable
	// value would make the genesis unverifiable.
	ErrPairInvalidGenesisHash = errors.New("pair_invalid_genesis_sha256")
	// ErrPairBadNodeID: node_id is not a CometBFT node id (40 lowercase hex).
	// peers.txt is `id@host:port`; a malformed id would be written and then
	// silently dropped by CometBFT's parser, leaving a single-node network.
	ErrPairBadNodeID = errors.New("pair_bad_node_id")
	// ErrPairBadP2PAddr: p2p_addr is not host:port. It is the address the peer's
	// CometBFT listener is dialled at, so a portless value is unusable.
	ErrPairBadP2PAddr = errors.New("pair_bad_p2p_addr")
	// ErrPairBadDKGAddr: dkg_addr is not host:port, yet it names where the peer's
	// ceremony listener is reached.
	ErrPairBadDKGAddr = errors.New("pair_bad_dkg_addr")
	// ErrPairBootFieldsMissing: a genesis that is meant to be BOOTED was asked
	// for from a request/announce that names no CometBFT node id. The genesis
	// would be formed and then the peer could never be dialled -- one machine
	// alone, producing no blocks. Refused BEFORE the genesis is written.
	ErrPairBootFieldsMissing = errors.New("pair_boot_fields_missing")
)

// pairContentMaxBytes bounds a pairing event's content, copied from Item 5's
// joinContentMaxBytes (joinrequest.go:129) for the same reason: the length is
// attacker-controlled and every validator retains what it accepts.
const pairContentMaxBytes = 4 << 10

// pairValidatorNameMax bounds validator_name. It is not a key -- it is a label
// an operator reads and a genesis carries -- so it is short, printable and
// non-empty.
const pairValidatorNameMax = 64

// ---------------------------------------------------------------------------
// Announce.

// PairBoot is the public boot information a pair must exchange for CometBFT to
// form ONE network: the machine's node id (the id peers.txt names it by), the
// address its p2p listener is dialled at, and the address its DKG listener is
// reached at. Every field is PUBLIC.
//
// WHY IT IS ON THE WIRE AT ALL. Stage B carried roster_pubkey, fips_pubkey and
// consensus_pubkey, which are enough to write a genesis and not enough to START
// a node: peers.txt is CometBFT's `id@host:port`, and neither the id nor the
// address could be derived from a consensus key. Without it two validators each
// boot a network of one and never produce a block.
//
// 🔐 It can carry no secret: the CometBFT node key and the FROST share are
// generated LOCALLY from the home (ensurePairNodeKey, runDKGSide), and only the
// public id/address leaves. A PairBoot has no private field.
type PairBoot struct {
	NodeID  string
	P2PAddr string
	DKGAddr string
}

// PairAnnounceContent is the exact content JSON of a kind-1457 announce.
//
// fips_pubkey and consensus_pubkey are PUBLIC keys in hex: the joiner
// generates its own consensus keypair LOCALLY and publishes only the public
// half. No private key ever crosses the wire, and there is no field here that
// could carry one.
type PairAnnounceContent struct {
	Schema          string `json:"schema"`
	RosterPubkey    string `json:"roster_pubkey"`
	FIPSPubkey      string `json:"fips_pubkey"`
	ConsensusPubkey string `json:"consensus_pubkey"`
	ValidatorName   string `json:"validator_name"`
	// NodeID, P2PAddr and DKGAddr are STAGE E's boot information (PairBoot).
	// They are optional on the wire so a Stage A announce still parses, but a
	// genesis meant to be booted REFUSES a request that carries none of them.
	NodeID  string `json:"node_id,omitempty"`
	P2PAddr string `json:"p2p_addr,omitempty"`
	DKGAddr string `json:"dkg_addr,omitempty"`
	At      int64  `json:"at"`
}

// PairAnnounce is a parsed, signature-verified announce. Signer is the event's
// own pubkey and -- because ParsePairAnnounce refuses a mismatch -- always
// equal to RosterPubkey; it is carried separately so an operator view can say
// who announced rather than only what the content claims.
type PairAnnounce struct {
	ID              string
	Signer          string
	RosterPubkey    string
	FIPSPubkey      string
	ConsensusPubkey string
	ValidatorName   string
	NodeID          string
	P2PAddr         string
	DKGAddr         string
	At              int64
	Event           Event
}

// Boot renders the announce's boot information.
func (a *PairAnnounce) Boot() PairBoot {
	return PairBoot{NodeID: a.NodeID, P2PAddr: a.P2PAddr, DKGAddr: a.DKGAddr}
}

// FIPSNpub renders the wire hex as the npub an operator adds to a mesh ACL.
func (a *PairAnnounce) FIPSNpub() (string, error) {
	return fipsNpubFromKeyHex(a.FIPSPubkey)
}

// BuildPairAnnounceEvent builds and signs a kind-1457 announce under the
// announcer's OWN key. There is deliberately no roster-pubkey parameter: the
// identity is the signing key, and the parser refuses any content that says
// otherwise, so the builder cannot produce the shape the parser rejects.
//
// fipsNpub is the operator's bech32 key; it is converted to 64 lowercase hex
// before it reaches the content, for the same relay-policy reason as
// BuildJoinRequestEvent (a bare npub in content is blockable).
func BuildPairAnnounceEvent(sk *btcec.PrivateKey, fipsNpub, consensusPubkey, validatorName string, at int64) (*Event, error) {
	return BuildPairAnnounceEventWithBoot(sk, fipsNpub, consensusPubkey, validatorName, PairBoot{}, at)
}

// BuildPairAnnounceEventWithBoot is Stage A's announce plus STAGE E's boot
// information. The node id and addresses are PUBLIC; the signing key is the
// only key this function touches.
func BuildPairAnnounceEventWithBoot(sk *btcec.PrivateKey, fipsNpub, consensusPubkey, validatorName string, boot PairBoot, at int64) (*Event, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: no signing key", ErrPairBadSchema)
	}
	fipsPubkey, err := fipsKeyHexFromNpub(fipsNpub)
	if err != nil {
		return nil, err
	}
	rosterPubkey := NostrPubkeyHex(sk)
	if err := checkPairFieldSet(rosterPubkey, fipsPubkey, consensusPubkey, validatorName, at); err != nil {
		return nil, err
	}
	if err := checkPairBoot(boot); err != nil {
		return nil, err
	}
	c := PairAnnounceContent{
		Schema: PairAnnounceSchema, RosterPubkey: rosterPubkey, FIPSPubkey: fipsPubkey,
		ConsensusPubkey: consensusPubkey, ValidatorName: validatorName,
		NodeID: boot.NodeID, P2PAddr: boot.P2PAddr, DKGAddr: boot.DKGAddr, At: at,
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return SignEvent(sk, KindPairAnnounce, string(body), nil, at)
}

// ParsePairAnnounce reads a kind-1457 announce as the observer would: kind,
// size, signature, schema, fields, and THE BINDING of roster_pubkey to the
// signer. There is no roster/chain check: the whole point of an announce is
// that the announcing validator may be the only validator of a chain that does
// not exist yet.
func ParsePairAnnounce(ev *Event) (*PairAnnounce, error) {
	if ev == nil || ev.Kind != KindPairAnnounce {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not a pair announce (kind %d)", ErrPairBadSchema, kind)
	}
	if len(ev.Content) > pairContentMaxBytes {
		return nil, fmt.Errorf("%w: content is %d bytes, over the %d-byte limit", ErrPairContentTooLarge, len(ev.Content), pairContentMaxBytes)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	var c PairAnnounceContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	if c.Schema != PairAnnounceSchema {
		return nil, fmt.Errorf("%w: schema %q, want %q", ErrPairBadSchema, c.Schema, PairAnnounceSchema)
	}
	if !lowerHex(c.RosterPubkey, 64) {
		return nil, fmt.Errorf("%w: roster_pubkey %q is not 64 lowercase hex", ErrPairBadRosterKey, c.RosterPubkey)
	}
	// THE BINDING IS CHECKED BEFORE THE REMAINING FIELD RULES. A hand-crafted
	// content is often malformed in more than one way; the refusal an operator
	// most needs to see is "this names an identity it was not signed by", so
	// that is the name the parser reports whenever the roster key itself is
	// well-formed.
	if err := checkPairSigner(c.RosterPubkey, ev.Pubkey); err != nil {
		return nil, err
	}
	if err := checkPairFieldSet(c.RosterPubkey, c.FIPSPubkey, c.ConsensusPubkey, c.ValidatorName, c.At); err != nil {
		return nil, err
	}
	if err := checkPairBoot(PairBoot{NodeID: c.NodeID, P2PAddr: c.P2PAddr, DKGAddr: c.DKGAddr}); err != nil {
		return nil, err
	}
	return &PairAnnounce{
		ID: ev.ID, Signer: ev.Pubkey, RosterPubkey: c.RosterPubkey, FIPSPubkey: c.FIPSPubkey,
		ConsensusPubkey: c.ConsensusPubkey, ValidatorName: c.ValidatorName,
		NodeID: c.NodeID, P2PAddr: c.P2PAddr, DKGAddr: c.DKGAddr, At: c.At, Event: *ev,
	}, nil
}

// checkPairBoot validates the Stage E boot fields. An announce/request may omit
// all of them (Stage A still parses), but a value that IS present must be
// usable: a malformed node id or a portless address would be written into
// peers.txt and then silently dropped by CometBFT, which is a single-node
// network that looks like a pairing that worked.
func checkPairBoot(b PairBoot) error {
	if b.NodeID == "" && b.P2PAddr == "" {
		return nil // Stage A shape: no boot information
	}
	if !lowerHex(b.NodeID, 40) {
		return fmt.Errorf("%w: node_id %q is not a CometBFT node id (40 lowercase hex)", ErrPairBadNodeID, b.NodeID)
	}
	if err := checkPairHostPort(b.P2PAddr); err != nil {
		return fmt.Errorf("%w: p2p_addr %q: %v", ErrPairBadP2PAddr, b.P2PAddr, err)
	}
	if b.DKGAddr != "" {
		if err := checkPairHostPort(b.DKGAddr); err != nil {
			return fmt.Errorf("%w: dkg_addr %q: %v", ErrPairBadDKGAddr, b.DKGAddr, err)
		}
	}
	return nil
}

// checkPairHostPort demands host:port with a numeric port. A host-only value is
// refused rather than defaulted: the peer's port is a fact about ITS listener,
// and inventing one here would dial a port nobody chose.
func checkPairHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("not host:port")
	}
	if host == "" {
		return errors.New("names no host")
	}
	if !allDigits(port) {
		return errors.New("port must be digits only")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("port is not a number between 1 and 65535")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Request.

// PairRequestContent is the exact content JSON of a kind-1458 pair request.
// responds_to is the announce's EVENT ID -- the id is a hash over the
// announce's signature and time as well as its content, so a request can only
// ever answer the exact announce it was made for.
type PairRequestContent struct {
	Schema          string `json:"schema"`
	RespondsTo      string `json:"responds_to"`
	RosterPubkey    string `json:"roster_pubkey"`
	FIPSPubkey      string `json:"fips_pubkey"`
	ConsensusPubkey string `json:"consensus_pubkey"`
	ValidatorName   string `json:"validator_name"`
	// STAGE E boot information (PairBoot), public and optional for Stage A.
	NodeID  string `json:"node_id,omitempty"`
	P2PAddr string `json:"p2p_addr,omitempty"`
	DKGAddr string `json:"dkg_addr,omitempty"`
	At      int64  `json:"at"`
}

// PairRequest is a parsed, signature-verified request.
type PairRequest struct {
	ID              string
	Signer          string
	RespondsTo      string
	RosterPubkey    string
	FIPSPubkey      string
	ConsensusPubkey string
	ValidatorName   string
	NodeID          string
	P2PAddr         string
	DKGAddr         string
	At              int64
	Event           Event
}

// Boot renders the request's boot information.
func (r *PairRequest) Boot() PairBoot {
	return PairBoot{NodeID: r.NodeID, P2PAddr: r.P2PAddr, DKGAddr: r.DKGAddr}
}

// FIPSNpub renders the wire hex as the npub an operator adds to a mesh ACL.
func (r *PairRequest) FIPSNpub() (string, error) {
	return fipsNpubFromKeyHex(r.FIPSPubkey)
}

// BuildPairRequestEvent builds and signs a kind-1458 request under the
// requester's OWN key, naming the announce it answers.
func BuildPairRequestEvent(sk *btcec.PrivateKey, respondsTo, fipsNpub, consensusPubkey, validatorName string, at int64) (*Event, error) {
	return BuildPairRequestEventWithBoot(sk, respondsTo, fipsNpub, consensusPubkey, validatorName, PairBoot{}, at)
}

// BuildPairRequestEventWithBoot is Stage A's request plus STAGE E's boot
// information, so the acceptor can name this machine in ITS peers.txt.
func BuildPairRequestEventWithBoot(sk *btcec.PrivateKey, respondsTo, fipsNpub, consensusPubkey, validatorName string, boot PairBoot, at int64) (*Event, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: no signing key", ErrPairBadSchema)
	}
	if !lowerHex(respondsTo, 64) {
		return nil, fmt.Errorf("%w: responds_to %q is not a 64-hex event id", ErrPairInvalidRespondsTo, respondsTo)
	}
	fipsPubkey, err := fipsKeyHexFromNpub(fipsNpub)
	if err != nil {
		return nil, err
	}
	rosterPubkey := NostrPubkeyHex(sk)
	if err := checkPairFieldSet(rosterPubkey, fipsPubkey, consensusPubkey, validatorName, at); err != nil {
		return nil, err
	}
	if err := checkPairBoot(boot); err != nil {
		return nil, err
	}
	c := PairRequestContent{
		Schema: PairRequestSchema, RespondsTo: respondsTo, RosterPubkey: rosterPubkey,
		FIPSPubkey: fipsPubkey, ConsensusPubkey: consensusPubkey, ValidatorName: validatorName,
		NodeID: boot.NodeID, P2PAddr: boot.P2PAddr, DKGAddr: boot.DKGAddr, At: at,
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return SignEvent(sk, KindPairRequest, string(body), nil, at)
}

// ParsePairRequest reads a kind-1458 request, refusing a content whose
// roster_pubkey is not its signer by name (ErrPairRequestKeyMismatch).
func ParsePairRequest(ev *Event) (*PairRequest, error) {
	if ev == nil || ev.Kind != KindPairRequest {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not a pair request (kind %d)", ErrPairBadSchema, kind)
	}
	if len(ev.Content) > pairContentMaxBytes {
		return nil, fmt.Errorf("%w: content is %d bytes, over the %d-byte limit", ErrPairContentTooLarge, len(ev.Content), pairContentMaxBytes)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	var c PairRequestContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	if c.Schema != PairRequestSchema {
		return nil, fmt.Errorf("%w: schema %q, want %q", ErrPairBadSchema, c.Schema, PairRequestSchema)
	}
	if !lowerHex(c.RespondsTo, 64) {
		return nil, fmt.Errorf("%w: responds_to %q is not a 64-hex event id", ErrPairInvalidRespondsTo, c.RespondsTo)
	}
	if !lowerHex(c.RosterPubkey, 64) {
		return nil, fmt.Errorf("%w: roster_pubkey %q is not 64 lowercase hex", ErrPairBadRosterKey, c.RosterPubkey)
	}
	// THE BINDING BEFORE THE REMAINING FIELD RULES (see ParsePairAnnounce).
	if err := checkPairSigner(c.RosterPubkey, ev.Pubkey); err != nil {
		return nil, err
	}
	if err := checkPairFieldSet(c.RosterPubkey, c.FIPSPubkey, c.ConsensusPubkey, c.ValidatorName, c.At); err != nil {
		return nil, err
	}
	if err := checkPairBoot(PairBoot{NodeID: c.NodeID, P2PAddr: c.P2PAddr, DKGAddr: c.DKGAddr}); err != nil {
		return nil, err
	}
	return &PairRequest{
		ID: ev.ID, Signer: ev.Pubkey, RespondsTo: c.RespondsTo, RosterPubkey: c.RosterPubkey,
		FIPSPubkey: c.FIPSPubkey, ConsensusPubkey: c.ConsensusPubkey,
		ValidatorName: c.ValidatorName, NodeID: c.NodeID, P2PAddr: c.P2PAddr, DKGAddr: c.DKGAddr,
		At: c.At, Event: *ev,
	}, nil
}

// ---------------------------------------------------------------------------
// Accept.

// PairAcceptContent is the exact content JSON of a kind-1459 accept.  In
// Stage A it carried only the digest of the genesis the acceptor will serve;
// Stage B either carries the genesis inline (genesis_b64, when it fits
// pairGenesisInlineMaxBytes) or serves it from the node at /pair/genesis.
// EITHER WAY the receiver verifies genesis_sha256 and refuses a mismatch by
// name -- the digest is covered by this event's signature.
type PairAcceptContent struct {
	Schema        string `json:"schema"`
	RequestID     string `json:"request_id"`
	RosterPubkey  string `json:"roster_pubkey"`
	GenesisSHA256 string `json:"genesis_sha256"`
	// GenesisB64 is the joint genesis in base64.  Absent means "fetch it from
	// the acceptor's node"; present means the bytes must hash to GenesisSHA256.
	GenesisB64 string `json:"genesis_b64,omitempty"`
	// NodeID and P2PAddr are the ACCEPTOR's boot information (STAGE E): the
	// joiner writes peers.txt from them, so it can dial the machine that holds
	// the other vote.  Public, like every other field here.
	NodeID  string `json:"node_id,omitempty"`
	P2PAddr string `json:"p2p_addr,omitempty"`
	At      int64  `json:"at"`
}

// PairAccept is a parsed, signature-verified accept.
type PairAccept struct {
	ID            string
	Signer        string
	RequestID     string
	RosterPubkey  string
	GenesisSHA256 string
	// Genesis is the verified inline genesis, nil when the accept carries only
	// the digest and the bytes must be fetched from the node.
	Genesis []byte
	NodeID  string
	P2PAddr string
	At      int64
	Event   Event
}

// Boot renders the acceptor's boot information.
func (a *PairAccept) Boot() PairBoot {
	return PairBoot{NodeID: a.NodeID, P2PAddr: a.P2PAddr}
}

// BuildPairAcceptEvent builds and signs a kind-1459 accept under the ACCEPTOR's
// own key.
func BuildPairAcceptEvent(sk *btcec.PrivateKey, requestID, genesisSHA256 string, at int64) (*Event, error) {
	return buildPairAcceptEvent(sk, requestID, genesisSHA256, nil, PairBoot{}, at)
}

// BuildPairAcceptEventWithGenesis builds and signs a kind-1459 accept that
// carries the joint genesis inline.  The digest is computed from the bytes here,
// so a caller cannot publish a digest that disagrees with what it sends.
func BuildPairAcceptEventWithGenesis(sk *btcec.PrivateKey, requestID string, genesis []byte, at int64) (*Event, error) {
	return BuildPairAcceptEventWithGenesisAndBoot(sk, requestID, genesis, PairBoot{}, at)
}

// BuildPairAcceptEventWithGenesisAndBoot is the boot-aware form: the accept
// names the acceptor's CometBFT node id and p2p address, so the joining machine
// can write peers.txt.  The digest is still computed from the bytes HERE, so a
// caller cannot publish a digest that disagrees with what it sends.
func BuildPairAcceptEventWithGenesisAndBoot(sk *btcec.PrivateKey, requestID string, genesis []byte, boot PairBoot, at int64) (*Event, error) {
	if len(genesis) == 0 {
		return nil, fmt.Errorf("%w: inline genesis is empty", ErrPairGenesisUnreadable)
	}
	if len(genesis) > pairGenesisInlineMaxBytes {
		return nil, fmt.Errorf("%w: genesis is %d bytes, over the %d-byte inline cap",
			ErrPairGenesisUnreadable, len(genesis), pairGenesisInlineMaxBytes)
	}
	return buildPairAcceptEvent(sk, requestID, genesisSHA256Hex(genesis), genesis, boot, at)
}

// BuildPairAcceptEventBoot is the digest-only transport with the acceptor's
// boot information attached.
func BuildPairAcceptEventBoot(sk *btcec.PrivateKey, requestID, genesisSHA256 string, boot PairBoot, at int64) (*Event, error) {
	return buildPairAcceptEvent(sk, requestID, genesisSHA256, nil, boot, at)
}

func buildPairAcceptEvent(sk *btcec.PrivateKey, requestID, genesisSHA256 string, genesis []byte, boot PairBoot, at int64) (*Event, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: no signing key", ErrPairBadSchema)
	}
	if !lowerHex(requestID, 64) {
		return nil, fmt.Errorf("%w: request_id %q is not a 64-hex event id", ErrPairInvalidRequestID, requestID)
	}
	genesisSHA256 = strings.ToLower(strings.TrimSpace(genesisSHA256))
	if !lowerHex(genesisSHA256, 64) {
		return nil, fmt.Errorf("%w: genesis_sha256 %q is not 64 lowercase hex", ErrPairInvalidGenesisHash, genesisSHA256)
	}
	if at <= 0 {
		return nil, fmt.Errorf("%w: the accept names no time (at %d)", ErrPairBadSchema, at)
	}
	if err := checkPairBoot(PairBoot{NodeID: boot.NodeID, P2PAddr: boot.P2PAddr}); err != nil {
		return nil, err
	}
	c := PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: requestID, RosterPubkey: NostrPubkeyHex(sk),
		GenesisSHA256: genesisSHA256, NodeID: boot.NodeID, P2PAddr: boot.P2PAddr, At: at,
	}
	if len(genesis) > 0 {
		c.GenesisB64 = base64.StdEncoding.EncodeToString(genesis)
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return SignEvent(sk, KindPairAccept, string(body), nil, at)
}

// ParsePairAccept reads a kind-1459 accept, refusing a content whose
// roster_pubkey is not its signer by name.
func ParsePairAccept(ev *Event) (*PairAccept, error) {
	if ev == nil || ev.Kind != KindPairAccept {
		kind := -1
		if ev != nil {
			kind = ev.Kind
		}
		return nil, fmt.Errorf("%w: not a pair accept (kind %d)", ErrPairBadSchema, kind)
	}
	if len(ev.Content) > pairContentMaxBytes {
		return nil, fmt.Errorf("%w: content is %d bytes, over the %d-byte limit", ErrPairContentTooLarge, len(ev.Content), pairContentMaxBytes)
	}
	if err := ev.Verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	var c PairAcceptContent
	if err := json.Unmarshal([]byte(ev.Content), &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairBadSchema, err)
	}
	if c.Schema != PairAcceptSchema {
		return nil, fmt.Errorf("%w: schema %q, want %q", ErrPairBadSchema, c.Schema, PairAcceptSchema)
	}
	if !lowerHex(c.RequestID, 64) {
		return nil, fmt.Errorf("%w: request_id %q is not a 64-hex event id", ErrPairInvalidRequestID, c.RequestID)
	}
	if !lowerHex(c.RosterPubkey, 64) {
		return nil, fmt.Errorf("%w: roster_pubkey %q is not 64 lowercase hex", ErrPairBadRosterKey, c.RosterPubkey)
	}
	// THE BINDING BEFORE THE REMAINING FIELD RULES (see ParsePairAnnounce).
	if err := checkPairSigner(c.RosterPubkey, ev.Pubkey); err != nil {
		return nil, err
	}
	if !lowerHex(c.GenesisSHA256, 64) {
		return nil, fmt.Errorf("%w: genesis_sha256 %q is not 64 lowercase hex", ErrPairInvalidGenesisHash, c.GenesisSHA256)
	}
	if c.At <= 0 {
		return nil, fmt.Errorf("%w: the accept names no time (at %d)", ErrPairBadSchema, c.At)
	}
	if err := checkPairBoot(PairBoot{NodeID: c.NodeID, P2PAddr: c.P2PAddr}); err != nil {
		return nil, err
	}
	// THE INLINE GENESIS IS VERIFIED HERE, not by the command: a receiver that
	// parses an accept has already checked that its bytes hash to the digest
	// the accept signed.  A mismatch is refused by name, naming both digests.
	var genesis []byte
	if c.GenesisB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(c.GenesisB64)
		if err != nil {
			return nil, fmt.Errorf("%w: genesis_b64 is not base64: %v", ErrPairGenesisUnreadable, err)
		}
		if len(decoded) > pairGenesisMaxBytes {
			return nil, fmt.Errorf("%w: inline genesis is %d bytes, over the %d-byte cap", ErrPairGenesisUnreadable, len(decoded), pairGenesisMaxBytes)
		}
		if got := genesisSHA256Hex(decoded); got != c.GenesisSHA256 {
			return nil, fmt.Errorf("%w: genesis hashes to %s, digest says %s", ErrPairGenesisHashMismatch, got, c.GenesisSHA256)
		}
		genesis = decoded
	}
	return &PairAccept{
		ID: ev.ID, Signer: ev.Pubkey, RequestID: c.RequestID, RosterPubkey: c.RosterPubkey,
		GenesisSHA256: c.GenesisSHA256, Genesis: genesis, NodeID: c.NodeID, P2PAddr: c.P2PAddr,
		At: c.At, Event: *ev,
	}, nil
}

// ---------------------------------------------------------------------------
// The one place the field rules live, so the builders and the parsers cannot
// drift.

func checkPairFieldSet(rosterPubkey, fipsPubkey, consensusPubkey, validatorName string, at int64) error {
	if !lowerHex(rosterPubkey, 64) {
		return fmt.Errorf("%w: roster_pubkey %q is not 64 lowercase hex", ErrPairBadRosterKey, rosterPubkey)
	}
	if _, err := decodeFIPSKeyHex(fipsPubkey); err != nil {
		// decodeFIPSKeyHex names the JOIN error; a pairing event must be refused
		// by a pairing name, so the cause is carried but the name is ours.
		return fmt.Errorf("%w: %v", ErrPairBadFIPSPubkey, err)
	}
	if !lowerHex(consensusPubkey, 64) {
		return fmt.Errorf("%w: consensus_pubkey %q is not 64 lowercase hex", ErrPairBadConsensusKey, consensusPubkey)
	}
	if err := checkPairValidatorName(validatorName); err != nil {
		return err
	}
	if at <= 0 {
		return fmt.Errorf("%w: the event names no time (at %d)", ErrPairBadSchema, at)
	}
	return nil
}

// checkPairValidatorName bounds and sanitises the operator label. It is a LABEL,
// not an identity: the identity is roster_pubkey, and no code path treats the
// name as authority.
func checkPairValidatorName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: validator_name is empty", ErrPairBadValidatorName)
	}
	if len(name) > pairValidatorNameMax {
		return fmt.Errorf("%w: validator_name is %d bytes, over the %d-byte limit", ErrPairBadValidatorName, len(name), pairValidatorNameMax)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: validator_name %q carries a control character", ErrPairBadValidatorName, name)
		}
	}
	return nil
}

// checkPairSigner is THE BINDING: the roster key a pairing event names must be
// the key that signed it. Refused by name, naming both keys, so an operator
// sees which identity was claimed and which key actually signed.
func checkPairSigner(rosterPubkey, signer string) error {
	if rosterPubkey != signer {
		return fmt.Errorf("%w: the event names roster key %q but was signed by %q",
			ErrPairRequestKeyMismatch, rosterPubkey, signer)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The pending-pairs read view, mirroring PendingJoinsStored.

// StoredPair is one retained pairing event: the wire event plus the parsed
// record the observer made when it retained it. The parse IS the verification,
// so a GET over these records performs no cryptography.
type StoredPair struct {
	Event    Event
	Announce *PairAnnounce
	Request  *PairRequest
	Accept   *PairAccept
}

// PendingPairAccept is one accept line under a request.
type PendingPairAccept struct {
	AcceptID      string `json:"acceptId"`
	Signer        string `json:"signer"`
	RosterPubkey  string `json:"rosterPubkey"`
	GenesisSHA256 string `json:"genesisSha256"`
	// Genesis carries the inline joint genesis so the waiting joiner can verify
	// it; nil means "fetch it from the acceptor's node at /pair/genesis".
	Genesis []byte `json:"genesis,omitempty"`
	// NodeID and P2PAddr are the acceptor's boot information: the joiner writes
	// peers.txt from them so it can dial the machine holding the other vote.
	NodeID  string `json:"nodeId,omitempty"`
	P2PAddr string `json:"p2pAddr,omitempty"`
	At      int64  `json:"at"`
}

// PendingPairRequest is one request line under the announce it answers.
type PendingPairRequest struct {
	RequestID       string              `json:"requestId"`
	Signer          string              `json:"signer"`
	RosterPubkey    string              `json:"rosterPubkey"`
	FIPSPubkey      string              `json:"fipsPubkey"`
	FIPSNpub        string              `json:"fipsNpub"`
	ConsensusPubkey string              `json:"consensusPubkey"`
	ValidatorName   string              `json:"validatorName"`
	NodeID          string              `json:"nodeId,omitempty"`
	P2PAddr         string              `json:"p2pAddr,omitempty"`
	DKGAddr         string              `json:"dkgAddr,omitempty"`
	RespondsTo      string              `json:"respondsTo"`
	At              int64               `json:"at"`
	Accepts         []PendingPairAccept `json:"accepts"`
}

// PendingPair is one row: an announce, WHO SIGNED IT, and every request it
// answered by name, each with the accepts naming that request.
type PendingPair struct {
	AnnounceID      string               `json:"announceId"`
	Signer          string               `json:"signer"`
	RosterPubkey    string               `json:"rosterPubkey"`
	FIPSPubkey      string               `json:"fipsPubkey"`
	FIPSNpub        string               `json:"fipsNpub"`
	ConsensusPubkey string               `json:"consensusPubkey"`
	ValidatorName   string               `json:"validatorName"`
	NodeID          string               `json:"nodeId,omitempty"`
	P2PAddr         string               `json:"p2pAddr,omitempty"`
	DKGAddr         string               `json:"dkgAddr,omitempty"`
	At              int64                `json:"at"`
	Requests        []PendingPairRequest `json:"requests"`
}

// pairEventSet is the parsed input both entry points produce.
type pairEventSet struct {
	announces []PairAnnounce
	requests  []PairRequest
	accepts   []PairAccept
}

func (set *pairEventSet) addEvent(ev Event) {
	switch ev.Kind {
	case KindPairAnnounce:
		if a, err := ParsePairAnnounce(&ev); err == nil {
			set.announces = append(set.announces, *a)
		}
	case KindPairRequest:
		if r, err := ParsePairRequest(&ev); err == nil {
			set.requests = append(set.requests, *r)
		}
	case KindPairAccept:
		if a, err := ParsePairAccept(&ev); err == nil {
			set.accepts = append(set.accepts, *a)
		}
	}
}

func (set *pairEventSet) addStored(item StoredPair) {
	if item.Announce != nil {
		set.announces = append(set.announces, *item.Announce)
	}
	if item.Request != nil {
		set.requests = append(set.requests, *item.Request)
	}
	if item.Accept != nil {
		set.accepts = append(set.accepts, *item.Accept)
	}
}

// PendingPairs is the view over raw relay events. It is a PURE FUNCTION OF THE
// EVENT SET: announces are ordered by (created_at, id), requests within an
// announce the same way, and accepts within a request the same way, so neither
// the delivery order nor a map's iteration order can change a byte.
func PendingPairs(seen []Event) []PendingPair {
	var set pairEventSet
	for _, ev := range seen {
		set.addEvent(ev)
	}
	return pendingPairRows(set)
}

// PendingPairsStored is PendingPairs over the observer's retained records.
func PendingPairsStored(stored []StoredPair) []PendingPair {
	var set pairEventSet
	for _, item := range stored {
		set.addStored(item)
	}
	return pendingPairRows(set)
}

// pendingPairRows is the one builder behind both entry points.
func pendingPairRows(set pairEventSet) []PendingPair {
	announces := map[string]PairAnnounce{}
	for _, a := range set.announces {
		if existing, dup := announces[a.ID]; dup {
			if pairAnnounceBefore(a, existing) {
				announces[a.ID] = a
			}
			continue
		}
		announces[a.ID] = a
	}

	byAnnounce := map[string][]PairRequest{}
	orphans := []PairRequest{}
	for _, r := range set.requests {
		if _, ok := announces[r.RespondsTo]; !ok {
			orphans = append(orphans, r)
			continue
		}
		byAnnounce[r.RespondsTo] = append(byAnnounce[r.RespondsTo], r)
	}
	acceptsByRequest := map[string][]PairAccept{}
	for _, a := range set.accepts {
		acceptsByRequest[a.RequestID] = append(acceptsByRequest[a.RequestID], a)
	}

	ids := make([]string, 0, len(announces))
	for id := range announces {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return pairAnnounceBefore(announces[ids[i]], announces[ids[j]])
	})

	out := make([]PendingPair, 0, len(ids)+len(orphans))
	for _, id := range ids {
		a := announces[id]
		fipsNpub, _ := a.FIPSNpub()
		row := PendingPair{
			AnnounceID: a.ID, Signer: a.Signer, RosterPubkey: a.RosterPubkey,
			FIPSPubkey: a.FIPSPubkey, FIPSNpub: fipsNpub,
			ConsensusPubkey: a.ConsensusPubkey, ValidatorName: a.ValidatorName,
			NodeID: a.NodeID, P2PAddr: a.P2PAddr, DKGAddr: a.DKGAddr, At: a.At,
			Requests: []PendingPairRequest{},
		}
		requests := append([]PairRequest(nil), byAnnounce[id]...)
		sort.Slice(requests, func(i, j int) bool { return pairRequestBefore(requests[i], requests[j]) })
		for _, r := range requests {
			requestNpub, _ := r.FIPSNpub()
			requestRow := PendingPairRequest{
				RequestID: r.ID, Signer: r.Signer, RosterPubkey: r.RosterPubkey,
				FIPSPubkey: r.FIPSPubkey, FIPSNpub: requestNpub,
				ConsensusPubkey: r.ConsensusPubkey, ValidatorName: r.ValidatorName,
				NodeID: r.NodeID, P2PAddr: r.P2PAddr, DKGAddr: r.DKGAddr,
				RespondsTo: r.RespondsTo, At: r.At, Accepts: []PendingPairAccept{},
			}
			accepted := append([]PairAccept(nil), acceptsByRequest[r.ID]...)
			sort.Slice(accepted, func(i, j int) bool { return pairAcceptBefore(accepted[i], accepted[j]) })
			for _, acc := range accepted {
				requestRow.Accepts = append(requestRow.Accepts, PendingPairAccept{
					AcceptID: acc.ID, Signer: acc.Signer, RosterPubkey: acc.RosterPubkey,
					GenesisSHA256: acc.GenesisSHA256, Genesis: acc.Genesis,
					NodeID: acc.NodeID, P2PAddr: acc.P2PAddr, At: acc.At,
				})
			}
			row.Requests = append(row.Requests, requestRow)
		}
		out = append(out, row)
	}

	// A request whose announce this node has not retained is NOT hidden: it is
	// a row with an empty announce id, so an operator sees the traffic rather
	// than a gap. The announce may arrive later (it is inside the same store
	// window), and then the request moves under it.
	orphans = append([]PairRequest(nil), orphans...)
	sort.Slice(orphans, func(i, j int) bool { return pairRequestBefore(orphans[i], orphans[j]) })
	for _, r := range orphans {
		requestNpub, _ := r.FIPSNpub()
		requestRow := PendingPairRequest{
			RequestID: r.ID, Signer: r.Signer, RosterPubkey: r.RosterPubkey,
			FIPSPubkey: r.FIPSPubkey, FIPSNpub: requestNpub,
			ConsensusPubkey: r.ConsensusPubkey, ValidatorName: r.ValidatorName,
			NodeID: r.NodeID, P2PAddr: r.P2PAddr, DKGAddr: r.DKGAddr,
			RespondsTo: r.RespondsTo, At: r.At, Accepts: []PendingPairAccept{},
		}
		accepted := append([]PairAccept(nil), acceptsByRequest[r.ID]...)
		sort.Slice(accepted, func(i, j int) bool { return pairAcceptBefore(accepted[i], accepted[j]) })
		for _, acc := range accepted {
			requestRow.Accepts = append(requestRow.Accepts, PendingPairAccept{
				AcceptID: acc.ID, Signer: acc.Signer, RosterPubkey: acc.RosterPubkey,
				GenesisSHA256: acc.GenesisSHA256, Genesis: acc.Genesis,
				NodeID: acc.NodeID, P2PAddr: acc.P2PAddr, At: acc.At,
			})
		}
		out = append(out, PendingPair{Requests: []PendingPairRequest{requestRow}})
	}
	return out
}

func pairAnnounceBefore(a, b PairAnnounce) bool {
	if a.At != b.At {
		return a.At < b.At
	}
	return a.ID < b.ID
}

func pairRequestBefore(a, b PairRequest) bool {
	if a.At != b.At {
		return a.At < b.At
	}
	return a.ID < b.ID
}

func pairAcceptBefore(a, b PairAccept) bool {
	if a.At != b.At {
		return a.At < b.At
	}
	return a.ID < b.ID
}

// genesisSHA256Hex is the digest an accept names, computed from the genesis
// bytes the acceptor will serve. Stage B verifies the received genesis against
// it, so the value is a pure function of the bytes and nothing else.
func genesisSHA256Hex(genesis []byte) string {
	sum := sha256.Sum256(genesis)
	return hex.EncodeToString(sum[:])
}
