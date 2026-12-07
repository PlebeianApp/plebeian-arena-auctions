package main

// THE PERSISTED PAIRING INTENT (RULING-2026-12-06 §10, amended by the owner
// 2026-12-07).
//
// THE RULING. "these kind of fragile designs - limited window scans with no
// retries are anti-patterns here. A validator's intent is to pair with others,
// there should be no reason for it giving up apart from another validator going
// fully offline for a prolonged period of time. ... if I start my validator
// today and only in 3 days does it receive a pairing request, that should still
// be a valid scenario."
//
// THE FAILURE IT REPLACES. A real two-machine run reached a live FIPS link --
// the first ever -- and then the ceremony died on a 3-minute deadline race: the
// requester waited 10 minutes, the announcer accepted 4 minutes after the
// request, and the two windows did not overlap. There was no retry anywhere, so
// missing a window meant re-running the whole ceremony by hand.
//
// WHY A FILE, AND NOT MEMORY. A retry loop that lives only inside one process
// is still a deadline with extra steps: the process dies, and the intent dies
// with it. The record below is what makes the intent outlive the process --
// `pair-request -wait` writes it before it publishes, `pair-accept -wait`
// writes it before it runs its half, the NODE reads it from disk on every reap
// to decide whether a pre-admission is renewed or revoked, and `pair-resume`
// reads it after a restart to re-assert what is still waiting.
//
// WHAT ENDS AN INTENT: a completed pairing, or an explicit abandonment
// (`pair-abandon`). NOT a timer, and NOT the lifetime of the process that
// wrote it. That is the whole point: elapsed time is not a reason to give up.
//
// WHAT IT CARRIES, AND WHAT IT DELIBERATELY DOES NOT. It carries the identity
// of the counterparty (the peer's FIPS npub and roster key), the local ceremony
// port, the ids the two sides exchange, and the transport the CLI needs to keep
// retrying. It carries NO key material of any kind -- the verdict key stays in
// the home and is read by the process that needs it -- and it grants nothing on
// its own: the only thing it can drive is a port-scoped, intent-bound
// pre-admission (fipspreadmit.go), which is revoked the moment this record is
// gone.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// pairIntentMode is what the intent is waiting for. The two sides of one
// pairing wait for different things, and the distinction decides which
// direction the retry loop polls.
type pairIntentMode string

const (
	// pairIntentRequest: WE published a request and are waiting for the
	// announcer to accept it. We are the requester.
	pairIntentRequest pairIntentMode = "request"
	// pairIntentAnnounce: WE announced and are waiting for a request to
	// arrive. We are the announcer.
	pairIntentAnnounce pairIntentMode = "announce"
)

// pairIntentVersion is the on-disk schema version. A file written by a newer
// version is refused rather than mis-read: an intent that is silently dropped
// is a pairing that silently dies.
const pairIntentVersion = 1

// pairIntent is ONE validator's durable intent to pair with ONE peer.
type pairIntent struct {
	// ID is stable for the life of the intent, so re-running the same command
	// RESUMES it instead of stacking a second record. It is derived from the
	// mode and the id the two sides already exchange ("request:<id>",
	// "announce:<id>"), never from a timestamp or a process.
	ID string `json:"id"`
	// Mode is which side of the pairing this is (see pairIntentMode).
	Mode pairIntentMode `json:"mode"`
	// RosterPubkey is OUR OWN roster (Nostr) pubkey: the identity that signed
	// the announce or the request this intent belongs to.
	RosterPubkey string `json:"rosterPubkey"`
	// FIPSNpub is the PEER's FIPS npub -- the counterparty that must be
	// admitted, port-scoped, for as long as this intent is live. It is the
	// identity the caller's own node already VERIFIED on the relay.
	FIPSNpub string `json:"fipsNpub,omitempty"`
	// PeerName / PeerRoster are attribution: they make /status and the log
	// line name the counterparty instead of a bare key.
	PeerName   string `json:"peerName,omitempty"`
	PeerRoster string `json:"peerRoster,omitempty"`
	// AnnounceID / RequestID are the ids of the pairing messages this intent
	// belongs to. AnnounceID is set for both modes (a request answers an
	// announce); RequestID is set once the request exists.
	AnnounceID string `json:"announceId,omitempty"`
	RequestID  string `json:"requestId,omitempty"`
	// CeremonyPort is THIS host's own ceremony listener port -- the only port
	// the pre-admission may open. It is recorded so a resumed process reopens
	// the same one and never a wider set.
	CeremonyPort int `json:"ceremonyPort,omitempty"`
	// NodeURL / Relay / GenesisURL are the transport the retry loop needs. They
	// are recorded so a RESUME does not need the operator to re-type the
	// command that started the intent.
	NodeURL    string `json:"nodeUrl,omitempty"`
	Relay      string `json:"relay,omitempty"`
	GenesisURL string `json:"genesisUrl,omitempty"`
	// CreatedAt is when the intent was first recorded. UpdatedAt moves on every
	// attempt. Neither bounds the intent: there is no expiry field, because
	// elapsed time is not a reason to give up.
	CreatedAt int64 `json:"createdAt"`
	UpdatedAt int64 `json:"updatedAt"`
	// Attempts counts the retries this intent has made, and LastError carries
	// the most recent one, so an operator can see a pairing that keeps missing
	// without reading a log.
	Attempts  int    `json:"attempts"`
	LastError string `json:"lastError,omitempty"`
}

// pairIntentFile is the durable form.
type pairIntentFile struct {
	Version int          `json:"version"`
	Intents []pairIntent `json:"intents"`
}

// pairIntentPath is where one validator's intents live: beside the
// pre-admission record file, in the home the CLI already writes to. Both files
// are read by the NODE on the same host, which is what lets a waiting peer's
// admission be renewed by a process that never ran the pairing command.
func pairIntentPath(home string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, "config", "pair_intents.json")
}

// pairIntentID is the STABLE id of an intent: mode plus the id of the pairing
// message it belongs to. A re-run of the same command produces the same value,
// so it resumes the record instead of creating a second one.
func pairIntentID(mode pairIntentMode, msgID string) string {
	return string(mode) + ":" + strings.TrimSpace(msgID)
}

// readPairIntents reads the store. A missing file is an empty list, not an
// error: the common case is a validator that has never paired.
func readPairIntents(path string) ([]pairIntent, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("pair intent: %s: %v", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var f pairIntentFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("pair intent: %s: unparseable store: %v", path, err)
	}
	if f.Version > pairIntentVersion {
		return nil, fmt.Errorf("pair intent: %s is version %d, this build understands %d", path, f.Version, pairIntentVersion)
	}
	return f.Intents, nil
}

// writePairIntents replaces the store atomically (temp in the same directory,
// fsync, rename), exactly as the pre-admission record file is written: a
// failure leaves the previous bytes in place, so an interrupted write can never
// lose an intent that is still waiting.
func writePairIntents(path string, intents []pairIntent) error {
	if path == "" {
		return fmt.Errorf("pair intent: no store path configured")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("pair intent: %s: %v", dir, err)
	}
	blob, err := json.MarshalIndent(pairIntentFile{Version: pairIntentVersion, Intents: intents}, "", "  ")
	if err != nil {
		return fmt.Errorf("pair intent: %v", err)
	}
	tmp, err := os.CreateTemp(dir, ".pair_intents.*")
	if err != nil {
		return fmt.Errorf("pair intent: %s: %v", dir, err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(append(blob, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("pair intent: %s: %v", name, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("pair intent: %s: %v", name, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("pair intent: %s: %v", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("pair intent: %s: %v", name, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("pair intent: %s: %v", path, err)
	}
	return nil
}

// upsertPairIntent records (or RESUMES) one intent. An existing record keeps
// its CreatedAt and gains the new UpdatedAt/Attempts/LastError, so a re-run
// never looks like a fresh start and never loses what is already waiting.
func upsertPairIntent(path string, in pairIntent) (pairIntent, error) {
	if strings.TrimSpace(in.ID) == "" {
		return pairIntent{}, fmt.Errorf("pair intent: an intent needs a stable id")
	}
	if in.Mode != pairIntentRequest && in.Mode != pairIntentAnnounce {
		return pairIntent{}, fmt.Errorf("pair intent: %q is not a pairing mode", in.Mode)
	}
	intents, err := readPairIntents(path)
	if err != nil {
		return pairIntent{}, err
	}
	now := time.Now().Unix()
	if in.CreatedAt == 0 {
		in.CreatedAt = now
	}
	in.UpdatedAt = now
	for i := range intents {
		if intents[i].ID != in.ID {
			continue
		}
		in.CreatedAt = intents[i].CreatedAt
		intents[i] = in
		if err := writePairIntents(path, intents); err != nil {
			return pairIntent{}, err
		}
		return in, nil
	}
	intents = append(intents, in)
	if err := writePairIntents(path, intents); err != nil {
		return pairIntent{}, err
	}
	return in, nil
}

// removePairIntent ends one intent. It is the ONLY thing (besides a completed
// pairing) that removes a record: nothing here is time-based.
func removePairIntent(path, id string) error {
	intents, err := readPairIntents(path)
	if err != nil {
		return err
	}
	keep := make([]pairIntent, 0, len(intents))
	for _, in := range intents {
		if in.ID == id {
			continue
		}
		keep = append(keep, in)
	}
	if len(keep) == len(intents) {
		return nil
	}
	return writePairIntents(path, keep)
}

// findPairIntent resolves one intent by id.
func findPairIntent(path, id string) (pairIntent, bool) {
	intents, err := readPairIntents(path)
	if err != nil {
		return pairIntent{}, false
	}
	for _, in := range intents {
		if in.ID == id {
			return in, true
		}
	}
	return pairIntent{}, false
}

// livePairIntentSet is the set of intent ids that are still waiting, as read
// FROM DISK. This is the function that decides whether a pre-admission is
// renewed or revoked, and it deliberately takes no in-memory state: any process
// on the host -- including one that started after the pairing command died --
// gets the same answer.
//
// A MISSING store is an empty set (the normal "nothing is waiting" state), so
// an entry bound to an intent that no longer exists is revoked. An UNREADABLE
// store returns an error, and the caller must not treat that as "ended": see
// ReapExpiredPreAdmissions, which leaves such entries alone rather than
// destroying a live pairing on a transient read failure.
func livePairIntentSet(path string) map[string]bool {
	set, err := readLivePairIntents(path)
	if err != nil {
		return map[string]bool{}
	}
	return set
}

// readLivePairIntents is livePairIntentSet with the error surfaced, for the
// caller that must distinguish "nothing is waiting" from "I cannot tell".
func readLivePairIntents(path string) (map[string]bool, error) {
	intents, err := readPairIntents(path)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(intents))
	for _, in := range intents {
		if in.ID != "" {
			set[in.ID] = true
		}
	}
	return set, nil
}

// PairIntents is the read-only listing an operator (and /status) can see:
// what this validator is still trying to pair, in a stable order.
func PairIntents(path string) []pairIntent {
	intents, err := readPairIntents(path)
	if err != nil {
		return nil
	}
	sort.Slice(intents, func(i, j int) bool { return intents[i].ID < intents[j].ID })
	return intents
}
