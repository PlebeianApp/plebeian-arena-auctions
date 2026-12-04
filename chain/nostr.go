package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

// The auction kind map: the 1440 series, one place only (merged protocol spec
// §7). All are REGULAR kinds (1000 <= n < 10000 per NIP-01), never the
// NIP-01 ephemeral range: khatru — the relay inside the Plebeian Market
// repository, the one this deployment runs — refuses an ephemeral event with
// no matching live subscription ("mute: no one was listening for this") and
// does not buffer it, so an ephemeral kind would silently drop auction
// traffic. KindChat (1442) is his and ours uses it for nothing; it is kept
// only so a chat event stays recognisable by name.
//
// THE ONE DELIBERATE EXCEPTION IS THE STATE PULSE (KindStatePulse). It is a
// HEARTBEAT, not auction traffic: nothing a client acts on depends on any
// single pulse, so its loss costs nothing and it is ephemeral by design
// (NIP-01 20000-29999), published unconditionally and dropped without ceremony
// when nobody is subscribed (owner ruling, handover §8.1). The rules never
// rest on a pulse: the STORED anchor stays KindStateCommit (1447), which
// proves a chain of time, while the pulse is only the fast clock. A bid's
// confirmation is the block commit of the bid event — a normal stored event —
// and is never carried by the pulse.
//
// These numbers live here and nowhere else — never as literals through the
// tree. TestKindMapIsRegularRange pins the whole series to the regular range
// and names the pulse as its explicit, documented exception.
const (
	KindCreate             = 1440 // create / root: the auction listing and its supersessions
	KindBid                = 1441 // bid
	KindChat               = 1442 // chat (his; we publish nothing on it)
	KindOutcome            = 1445 // outcome / validator verdict
	KindFundingAbort       = 1446 // funding abort
	KindStateCommit        = 1447 // state commitment: the STORED anchor that proves a chain of time
	KindParams             = 1448 // state params: the escrow terms committed in the app hash the event names
	KindLot                = 1449 // lot state: the committed end of a lot, the bid that moved it, and a bid's admission
	KindRefused            = 1450 // refusal: the chain's own reason for dropping a client event
	KindCommitteeSignature = 1451 // committee signature: the elected coordinator's FROST aggregate over a committed outcome
	// KindMembership is the membership fact: the chain's new validator set (a
	// cohort), carrying that cohort's FROST public key package and the complete
	// approval set of the PRE-CHANGE roster. It is the ONE inbound kind -- a
	// validator submits it as a tx and the chain's own Params change because of
	// it. The join REQUEST (1455) and each APPROVAL (1456) are relay events
	// under the off-chain model, so they are deliberately NOT chain kinds and
	// must never be added here.
	KindMembership = 1453 // membership fact: the new cohort, its key package and its approvals
	// KindStatePulse is the ephemeral heartbeat twin of the 1447 commitment: a
	// (height, app_hash, time) tick published on every publish pass so a live
	// subscriber can place the chain's clock. NIP-01 EPHEMERAL (20000-29999):
	// the relay forwards it to subscribers and stores nothing, so a dropped
	// pulse is a non-event, never a retry.
	KindStatePulse = 21447
)

// AuctionKinds is the exported map of the whole series, so a reader (or a
// test) can see and iterate every kind in one place.
var AuctionKinds = map[string]int{
	"create":              KindCreate,
	"bid":                 KindBid,
	"chat":                KindChat,
	"outcome":             KindOutcome,
	"funding_abort":       KindFundingAbort,
	"state_commit":        KindStateCommit,
	"params":              KindParams,
	"lot":                 KindLot,
	"refused":             KindRefused,
	"committee_signature": KindCommitteeSignature,
	"membership":          KindMembership,
	"state_pulse":         KindStatePulse,
}

// regularKind: NIP-01's regular range, where relays are expected to STORE the
// event. The auction series must stay inside it (spec §7).
func regularKind(k int) bool { return k >= 1000 && k < 10000 }

// ephemeralKind: NIP-01's ephemeral range, where a relay is expected to relay
// the event to live subscribers only and NOT store it. Only the state pulse
// (a heartbeat) belongs here; every stored kind in the series must stay
// regular.
func ephemeralKind(k int) bool { return k >= 20000 && k < 30000 }

func nostrStr(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		default:
			if r < 0x20 {
				sb.WriteString(`\u00`)
				sb.WriteString(hex.EncodeToString([]byte{byte(r)}))
			} else {
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
}

func (e *Event) Serialize() string {
	var sb strings.Builder
	sb.WriteString("[0,")
	nostrStr(&sb, e.Pubkey)
	sb.WriteByte(',')
	sb.WriteString(strconv.FormatInt(e.CreatedAt, 10))
	sb.WriteByte(',')
	sb.WriteString(strconv.Itoa(e.Kind))
	sb.WriteString(",[")
	for i, t := range e.Tags {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('[')
		for j, v := range t {
			if j > 0 {
				sb.WriteByte(',')
			}
			nostrStr(&sb, v)
		}
		sb.WriteByte(']')
	}
	sb.WriteString("],")
	nostrStr(&sb, e.Content)
	sb.WriteByte(']')
	return sb.String()
}

func (e *Event) Verify() error {
	// NIP-01: lowercase hex only. Accepting upper case would give one key
	// several pubkey strings and one event several ids (internal audit A4).
	if !lowerHex(e.Pubkey, 64) || !lowerHex(e.ID, 64) || !lowerHex(e.Sig, 128) {
		return errors.New("malformed event: id, pubkey and sig must be lowercase hex")
	}
	h := sha256.Sum256([]byte(e.Serialize()))
	if hex.EncodeToString(h[:]) != e.ID {
		return errors.New("event id mismatch")
	}
	if !schnorrVerifyHash(h[:], e.Pubkey, e.Sig) {
		return errors.New("bad event signature")
	}
	return nil
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
