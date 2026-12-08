package main

// STAGE E — the boot half of the pairing flow.
//
// WHY THIS FILE EXISTS. Stage B formed a joint genesis both parties wrote, and
// the pair still could not START: (1) the genesis carried `{}` as app state, so
// node.go's requireMintCapabilities fatals on the empty mint URL and there is no
// FROST group key for the chain to bind escrows to; (2) the pairing flow ran no
// DKG, so loadShareForCohort found no share under cohorts/<cohort>/; (3) the
// wire carried no CometBFT node id, so peers.txt could not name the other
// machine and each node formed a network of one.
//
// This file is (1) and (3), plus the identity plumbing the node expects:
//
//	config/node_key.json          — the CometBFT node key; only its ID travels
//	config/verdict_key.json       — the roster identity; only its npub travels
//	peers.txt                     — <peer node id>@<peer p2p addr>, CometBFT's form
//	app_state Params              — mint, keyset, FROST group key, 2-member cohort
//
// 🔐 NO PRIVATE KEY EVER CROSSES THE WIRE. Every function here either writes a
// private half into a home with mode 0600 or returns a PUBLIC id/address/npub.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/cometbft/cometbft/p2p"
)

// pairCohort is the cohort a fresh 2-of-2 pair is born on. It is the same id a
// single-host `arena init` materialises the pre-cohort set under, so a chain
// that starts paired and a chain that starts local are the same shape.
const pairCohort = legacyCohortID

// ErrPairParamsMissing: the app state a bootable genesis needs was not supplied.
// Refused BEFORE anything is signed or written.
var ErrPairParamsMissing = errors.New("pair_params_missing")

// ErrPairAppStateMissing: -form-genesis was asked for without any app-state
// source (-mint or -genesis). Stage B formed `{}`, which no node can start on.
var ErrPairAppStateMissing = errors.New("pair_app_state_missing")

// ---------------------------------------------------------------------------
// The mint: the chain's params are read from it exactly as `arena init` reads
// them, so a paired chain and a locally initialised chain commit the same shape.

// mintKeyset is the pinned keyset the app_state commits.
type mintKeyset struct {
	ID          string
	Keys        map[string]string
	InputFeePpk int64
}

// readMintKeyset checks the mint advertises NUT-10 (P2PK) and NUT-11 (SIG_ALL)
// and pins its active sat keyset. It mirrors cmdInit's block, but returns errors
// instead of log.Fatalf so the pairing command can refuse by name.
func readMintKeyset(ctx context.Context, mintURL string) (mintKeyset, error) {
	if strings.TrimSpace(mintURL) == "" {
		return mintKeyset{}, fmt.Errorf("%w: no mint url", ErrPairParamsMissing)
	}
	if err := requireMintCapabilities(ctx, mintURL); err != nil {
		return mintKeyset{}, err
	}
	var ks struct {
		Keysets []struct {
			ID     string `json:"id"`
			Unit   string `json:"unit"`
			Active bool   `json:"active"`
		} `json:"keysets"`
	}
	if err := fetchMintJSON(ctx, mintURL+"/v1/keysets", &ks); err != nil {
		return mintKeyset{}, err
	}
	kid := ""
	for _, k := range ks.Keysets {
		if k.Unit == "sat" && k.Active {
			kid = k.ID
		}
	}
	if kid == "" {
		return mintKeyset{}, fmt.Errorf("%w: mint %s has no active sat keyset", ErrPairParamsMissing, mintURL)
	}
	var keys struct {
		Keysets []struct {
			Keys        map[string]string `json:"keys"`
			InputFeePpk int64             `json:"input_fee_ppk"`
		} `json:"keysets"`
	}
	if err := fetchMintJSON(ctx, mintURL+"/v1/keys/"+kid, &keys); err != nil {
		return mintKeyset{}, err
	}
	if len(keys.Keysets) == 0 || len(keys.Keysets[0].Keys) == 0 {
		return mintKeyset{}, fmt.Errorf("%w: keyset %s carries no keys", ErrPairParamsMissing, kid)
	}
	return mintKeyset{ID: kid, Keys: keys.Keysets[0].Keys, InputFeePpk: keys.Keysets[0].InputFeePpk}, nil
}

// fetchMintJSON reads one mint response, bounded and with a deadline.
func fetchMintJSON(ctx context.Context, url string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(url, "/"), nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("mint %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return fmt.Errorf("mint %s: HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v); err != nil {
		return fmt.Errorf("mint %s: %w", url, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The app state of a bootable joint genesis.

// pairParamsIn is everything the joint genesis' app_state commits, resolved
// from the mint, the cooperative ceremony and the two pairing events.
type pairParamsIn struct {
	MintURL     string
	Keyset      mintKeyset
	GroupKey    string
	FrostPublic json.RawMessage
	// Parties is the chain's roster IN PARTICIPANT ORDER: slot 0 is FROST
	// participant 1 (the announcer), slot 1 participant 2 (the requester). A
	// node derives its own participant index from this order, so it must be the
	// same on both sides -- and it must match the DKG's declared ids.
	Parties   []PairParty
	Threshold int
	CohortID  string
}

// buildPairParams assembles the one app_state both machines will run. It
// commits the mint, the keyset, the FROST group key and its public package, and
// the two-member cohort -- the values node.go reads at startup (MintURL for the
// capability check, GroupKey/FrostPublic/Members for the share selection).
func buildPairParams(in pairParamsIn) (Params, error) {
	if strings.TrimSpace(in.MintURL) == "" {
		return Params{}, fmt.Errorf("%w: no mint url", ErrPairParamsMissing)
	}
	// The keyset id is a 33-byte compressed key ("01"..), 66 hex, exactly as the
	// mint prints it -- not a 64-char hash. What matters is that the KEY SET is
	// there: a chain with no keys cannot value a proof.
	if strings.TrimSpace(in.Keyset.ID) == "" || len(in.Keyset.Keys) == 0 {
		return Params{}, fmt.Errorf("%w: keyset %q carries %d keys", ErrPairParamsMissing, in.Keyset.ID, len(in.Keyset.Keys))
	}
	if !lowerHex(in.GroupKey, 66) {
		return Params{}, fmt.Errorf("%w: group key %q is not 33 bytes of lowercase hex", ErrPairParamsMissing, in.GroupKey)
	}
	if len(in.FrostPublic) == 0 {
		return Params{}, fmt.Errorf("%w: no FROST public key package", ErrPairParamsMissing)
	}
	if len(in.Parties) != 2 {
		return Params{}, fmt.Errorf("%w: %d parties, want exactly 2", ErrPairParamsMissing, len(in.Parties))
	}
	if in.Threshold == 0 {
		in.Threshold = len(in.Parties)
	}
	if in.Threshold != len(in.Parties) {
		return Params{}, fmt.Errorf("%w: threshold %d over %d parties", ErrPairParamsMissing, in.Threshold, len(in.Parties))
	}
	if in.CohortID == "" {
		in.CohortID = pairCohort
	}
	roster := make([]ValidatorKey, 0, len(in.Parties))
	names := make([]string, 0, len(in.Parties))
	seen := map[string]bool{}
	seenFIPS := map[string]bool{}
	for i, p := range in.Parties {
		if !lowerHex(p.RosterPubkey, 64) {
			return Params{}, fmt.Errorf("%w: roster pubkey %q of party %d is not 64 lowercase hex", ErrPairParamsMissing, p.RosterPubkey, i)
		}
		// STAGE F: the party's consensus_pubkey is the key its CometBFT
		// validator entry is keyed on; it is on the pairing wire already
		// (PairAnnounceContent.ConsensusPubkey), so the app_state roster names
		// it instead of the app having to invent a mapping later.
		if !lowerHex(p.ConsensusPubkey, 64) {
			return Params{}, fmt.Errorf("%w: consensus pubkey %q of party %d is not 64 lowercase hex", ErrPairParamsMissing, p.ConsensusPubkey, i)
		}
		// The party's OWN FIPS npub, committed as ValidatorKey.FIPSNpub below.
		// It is the ONLY value the FIPS admission path admits a member by
		// (fipsadmission.go, committedFIPSMembership), so a genesis that leaves
		// it empty -- or malformed -- commits an admit set nothing can promote:
		// the pair forms a chain whose p2p/mesh ports stay dropped forever. It
		// is refused BY NAME here rather than committed silently.
		if err := validateNPub(p.FIPSNpub); err != nil {
			return Params{}, fmt.Errorf("%w: fips npub %q of party %d is not a usable npub: %v", ErrPairParamsMissing, p.FIPSNpub, i, err)
		}
		if seen[p.RosterPubkey] {
			return Params{}, fmt.Errorf("%w: the two parties name the same roster key %s", ErrPairParamsMissing, p.RosterPubkey)
		}
		seen[p.RosterPubkey] = true
		// The same mesh identity on both members is the same defect as an empty
		// one: one of them can never be admitted, and the membership fact
		// refuses a npub named by two members (membershipfact.go, checkMembers).
		if seenFIPS[p.FIPSNpub] {
			return Params{}, fmt.Errorf("%w: the two parties name the same fips npub %s", ErrPairParamsMissing, p.FIPSNpub)
		}
		seenFIPS[p.FIPSNpub] = true
		if err := checkPairValidatorName(p.Name); err != nil {
			return Params{}, err
		}
		roster = append(roster, ValidatorKey{Pubkey: p.RosterPubkey, Name: p.Name, Index: i + 1, ConsensusPubkey: p.ConsensusPubkey, FIPSNpub: p.FIPSNpub})
		names = append(names, p.Name)
	}
	params := Params{
		MintURL: in.MintURL, KeysetID: in.Keyset.ID, Keys: in.Keyset.Keys,
		InputFeePpk: in.Keyset.InputFeePpk,
		GroupKey:    in.GroupKey, FrostPublic: in.FrostPublic,
		ValidatorNames: names,
		// Spec §10: MinWindowSec 60, MaxWindowSec 900, settlement_safety 900,
		// bid_to_consensus_latency 15, MinDurationSec 20, MaxDurationSec 259200
		// (3 days), MaxProofs 64. Identical to `arena init`, because two chains
		// that commit different params produce different app hashes.
		MinWindowSec: 60, MaxWindowSec: 900,
		SettlementSafetySec: 900, BidToConsensusLatencySec: 15,
		MinDurationSec: 20, MaxDurationSec: 259200,
		MaxProofs: 64, Threshold: in.Threshold, Validators: roster,
		// A fresh chain is born with an EXPLICIT cohort-1 entry rather than a
		// legacy key, so the first membership fact's materialisation is a no-op
		// instead of a special case (spec Item 1 rule 3). CreatedH is 0: no fact
		// exists at genesis ("present from genesis"). The cohort freezes the
		// SAME mint bundle the top-level fields carry, so every bid of cohort-1
		// resolves its escrow mint through the cohort.
		Cohorts: []Cohort{{
			ID: in.CohortID, Members: roster, Threshold: in.Threshold,
			Max: len(roster), GroupKey: in.GroupKey, FrostPublic: in.FrostPublic,
			CreatedH: 0,
			Mint: &MintBundle{
				MintURL:     in.MintURL,
				KeysetID:    in.Keyset.ID,
				Keys:        in.Keyset.Keys,
				InputFeePpk: in.Keyset.InputFeePpk,
			},
		}},
	}
	return params, nil
}

// pairShareFile is the public part of this participant's ceremony record: the
// group key and the public key package. The key_package beside them is PRIVATE
// and is never read here.
type pairShareFile struct {
	GroupKey  string          `json:"group_key"`
	PublicPkg json.RawMessage `json:"public_key_package"`
}

// readPairShare reads this home's own share file for a cohort, returning only
// the PUBLIC package. It refuses a missing or empty file by name: the joiner
// cannot re-derive the joint genesis without the group key it is about to sign
// under.
func readPairShare(home, cohort string) (pairShareFile, error) {
	path := dkgCohortPath(home, cohort)
	raw, err := os.ReadFile(path)
	if err != nil {
		return pairShareFile{}, fmt.Errorf("%w: %s: %v", ErrPairParamsMissing, path, err)
	}
	var f pairShareFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return pairShareFile{}, fmt.Errorf("%w: %s is not a cohort key record: %v", ErrPairParamsMissing, path, err)
	}
	if !lowerHex(f.GroupKey, 66) || len(f.PublicPkg) == 0 {
		return pairShareFile{}, fmt.Errorf("%w: %s carries no usable group key / public package", ErrPairParamsMissing, path)
	}
	return f, nil
}

// ---------------------------------------------------------------------------
// The identities a node reads at startup.

// ensurePairNodeKey returns the CometBFT node id of this home, generating the
// node key locally if absent. `arena node` loads the same file, so the id a
// pairing event publishes is the id the node will actually run under.
//
// PRIVATE HALF: <home>/config/node_key.json, 0600, never read into a content
// struct and never printed. Only ID() -- the 20-byte address hash -- travels.
func ensurePairNodeKey(home string) (string, error) {
	if home == "" {
		return "", fmt.Errorf("%w: -home is required for the node key", ErrPairPayloadInvalid)
	}
	path := filepath.Join(home, "config", "node_key.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	nk, err := p2p.LoadOrGenNodeKey(path)
	if err != nil {
		return "", fmt.Errorf("%w: node key %s: %v", ErrPairIdentityUnreadable, path, err)
	}
	id := string(nk.ID())
	if !lowerHex(id, 40) {
		return "", fmt.Errorf("%w: node id %q is not 40 lowercase hex", ErrPairBadNodeID, id)
	}
	return id, nil
}

// ensurePairVerdictKey writes the verdict key this home's node reads at startup
// (`<home>/config/verdict_key.json`) iff it is absent. An existing key that is
// NOT the signing key is refused by name: the genesis would name one identity
// while the node signs under another, and its participant index would resolve
// to a stranger.
func ensurePairVerdictKey(home string, sk *btcec.PrivateKey) (string, error) {
	if home == "" {
		return "", fmt.Errorf("%w: -home is required for the verdict key", ErrPairPayloadInvalid)
	}
	path := filepath.Join(home, "config", "verdict_key.json")
	if _, err := os.Stat(path); err == nil {
		vk, lerr := loadVerdictKey(path)
		if lerr != nil {
			return "", fmt.Errorf("%w: %s: %v", ErrPairIdentityUnreadable, path, lerr)
		}
		if NostrPubkeyHex(vk) != NostrPubkeyHex(sk) {
			return "", fmt.Errorf("%w: %s holds identity %s, this command signs with %s",
				ErrPairIdentityExists, path, NostrPubkeyHex(vk), NostrPubkeyHex(sk))
		}
		return NostrPubkeyHex(sk), nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	kb, err := json.MarshalIndent(verdictKeyFile{Pubkey: NostrPubkeyHex(sk), Secret: hex.EncodeToString(sk.Serialize())}, "", " ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, kb, 0o600); err != nil {
		return "", err
	}
	return NostrPubkeyHex(sk), nil
}

// writePairPeers writes peers.txt in CometBFT's own format, `id@host:port`,
// naming the OTHER machine. An existing entry is kept rather than duplicated;
// a new one is appended, so a third machine can be added later without the
// writer losing the first.
func writePairPeers(home, peerNodeID, peerP2PAddr string) error {
	if !lowerHex(peerNodeID, 40) {
		return fmt.Errorf("%w: peer node id %q is not 40 lowercase hex", ErrPairBootFieldsMissing, peerNodeID)
	}
	if err := checkPairHostPort(peerP2PAddr); err != nil {
		return fmt.Errorf("%w: peer p2p_addr %q: %v", ErrPairBootFieldsMissing, peerP2PAddr, err)
	}
	entry := peerNodeID + "@" + peerP2PAddr
	path := filepath.Join(home, "peers.txt")
	var entries []string
	if raw, err := os.ReadFile(path); err == nil {
		entries = splitPersistentPeers(string(raw))
	}
	for _, e := range entries {
		if e == entry {
			return nil
		}
	}
	entries = append(entries, entry)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(formatPersistentPeers(entries)), 0o600)
}
