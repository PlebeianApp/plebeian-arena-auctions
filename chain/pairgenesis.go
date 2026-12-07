package main

// THE JOINT GENESIS (STAGE B).  Stage A carried an announce, a request and an
// accept over the relay; nothing yet made two validators a chain.  This file is
// the step that does: the initiator takes the joiner's PUBLIC consensus key out
// of the request, forms ONE genesis naming both parties as CometBFT validators
// (power 10 each), writes it to its own home and publishes it -- inline in the
// accept when it fits the pairing content bound (pairGenesisInlineMaxBytes),
// otherwise from the node at /pair/genesis with only the digest on the relay.
// The joiner writes the received bytes VERBATIM to its own home, after verifying
// them against genesis_sha256, together with the consensus keypair it generated
// locally in Stage B's request step.
//
// 🔐 NO PRIVATE KEY EVER CROSSES THE WIRE.  The joiner generates its consensus
// keypair locally (ensurePairConsensusKey) and only its public half is put in
// the request content and then in the genesis.  The private half stays in
// <home>/config/priv_validator_key.json and is never read into any content
// struct.  This is why ReceivePairGenesis takes bytes and a digest and not a
// key: the key already exists on the receiving side.
//
// 🔐 THE HASH IS THE AUTHORITY FOR THE EXCHANGE.  A genesis whose bytes do not
// hash to the digest the signed accept named is refused by name
// (pair_genesis_hash_mismatch), naming both digests.  The digest is covered by
// the accept's signature, so a relay cannot substitute a different chain: the
// exchange is bound to the very event that authorised it.
//
// 🔐 NEVER OVERWRITE AN IDENTITY.  A home that already holds a genesis is
// refused (pair_genesis_exists); a key file that cannot be read is refused
// (pair_identity_unreadable, mirroring bootstrap_identity_unreadable); and a
// received genesis that does not name the key this home already holds is
// refused (pair_identity_exists) rather than silently replacing the validator's
// identity.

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
	"sort"
	"strings"
	"time"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/types"
)

const (
	// pairGenesisInlineMaxBytes bounds the genesis carried inline in an accept.
	// A two-validator genesis with the default (empty) app state is ~1.1 KiB;
	// 2 KiB leaves room for a template's fixed fields and still keeps the
	// base64-encoded accept content under pairContentMaxBytes.  A larger
	// genesis is served from the node instead (see pairGenesisHandler).
	pairGenesisInlineMaxBytes = 2 << 10
	// pairValidatorPower is the power both parties get in the joint genesis. It
	// is the ONE shared value (consensus.go), not a second literal: a genesis
	// validator and a joiner must carry identical power, and two constants that
	// happen to agree today are the drift the equality rule forbids.
	pairValidatorPower = consensusPower
	// pairChainID is the chain id of a genesis formed without a template.  A
	// template (-genesis) carries its own chain id.
	pairChainID = "arena-auctions-fake-sats"
)

var (
	// ErrPairGenesisExists: a genesis is already written at this home.  The
	// flow must never overwrite an existing chain.
	ErrPairGenesisExists = errors.New("pair_genesis_exists")
	// ErrPairIdentityExists: the home already holds a consensus key that the
	// received genesis does not name.  Adopting the genesis would replace the
	// validator's identity, so it is refused by name.
	ErrPairIdentityExists = errors.New("pair_identity_exists")
	// ErrPairIdentityUnreadable: the home's consensus key file is missing or
	// unusable.  Mirroring bootstrap_identity_unreadable: a joiner that cannot
	// prove which key it holds cannot safely adopt a genesis.
	ErrPairIdentityUnreadable = errors.New("pair_identity_unreadable")
	// ErrPairGenesisNotOurs: the received genesis does not name our consensus
	// key, or is not the two-validator, power-10 shape this flow formed.
	ErrPairGenesisNotOurs = errors.New("pair_genesis_not_ours")
	// ErrPairRequestNotFound: the accept names a request the node's pending
	// view does not hold.  A request must be one the node VERIFIED.
	ErrPairRequestNotFound = errors.New("pair_request_not_found")
	// ErrPairRequestNotOurs: the request answers an announce signed by another
	// roster key, so this validator may not accept it.
	ErrPairRequestNotOurs = errors.New("pair_request_not_ours")
	// ErrPairAcceptNotOurs: an accept for our request was signed by somebody
	// other than the announcer we asked.  THE SIGNATURE IS THE AUTHORITY.
	ErrPairAcceptNotOurs = errors.New("pair_accept_not_ours")
)

// PairParty is one side of the joint genesis: its PUBLIC consensus key (64
// lowercase hex, ed25519), its PUBLIC roster identity (64 lowercase hex,
// secp256k1 x-only), its PUBLIC FIPS mesh identity (the bech32 npub `fipsctl
// pub` prints) and the operator label the genesis carries.
type PairParty struct {
	ConsensusPubkey string
	// RosterPubkey is the Nostr identity the chain's Params roster commits, so a
	// node can derive its participant index from committed state. Empty on the
	// Stage B path, where no roster is formed.
	RosterPubkey string
	// FIPSNpub is this party's OWN FIPS mesh identity, committed into the
	// ValidatorKey the app_state roster carries. It is committed for the SAME
	// reason the wire carries it: ValidatorKey.FIPSNpub is the ONLY value the
	// validator's FIPS admission path admits a member by -- committedFIPSMembership
	// reads the COMMITTED roster and never the pairing request (fipsadmission.go).
	// A joint genesis that omits it commits an empty admit set, so no member is
	// ever promoted and the chain's p2p/mesh ports stay dropped: the pair forms a
	// chain it can never connect. The bech32 form is what the mesh ACL consumes.
	FIPSNpub string
	Name     string
}

// pairHomeKeyPath is where a validator's CometBFT private key lives.
func pairHomeKeyPath(home string) string {
	return filepath.Join(home, "config", "priv_validator_key.json")
}

// pairHomeStatePath is where CometBFT keeps the key's last-signed state.
func pairHomeStatePath(home string) string {
	return filepath.Join(home, "data", "priv_validator_state.json")
}

// pairHomeGenesisPath is where the joint genesis lives -- the file the node
// serves at /pair/genesis and the file the joint genesis is verified into.
func pairHomeGenesisPath(home string) string {
	return filepath.Join(home, "config", "genesis.json")
}

// ---------------------------------------------------------------------------
// Forming the genesis.

// FormJointGenesis builds the ONE genesis both parties will run: exactly the
// two parties as CometBFT validators, power pairValidatorPower each, ordered by
// consensus key so a re-formation is byte-reproducible.  A template supplies
// the chain id, consensus params and app state (an `arena init` genesis); with
// no template a minimal chain with an empty app state is formed, which is the
// shape Stage B's one-host acceptance runs.  Operators wanting the auction
// params commit a template.
func FormJointGenesis(template *types.GenesisDoc, parties []PairParty, chainID string, at int64) (*types.GenesisDoc, error) {
	if len(parties) != 2 {
		return nil, fmt.Errorf("%w: %d parties, want exactly 2", ErrPairPayloadInvalid, len(parties))
	}
	seen := map[string]bool{}
	ordered := append([]PairParty(nil), parties...)
	for _, p := range ordered {
		if !lowerHex(p.ConsensusPubkey, 64) {
			return nil, fmt.Errorf("%w: consensus_pubkey %q is not 64 lowercase hex", ErrPairBadConsensusKey, p.ConsensusPubkey)
		}
		if seen[p.ConsensusPubkey] {
			return nil, fmt.Errorf("%w: the two parties name the same consensus key %s", ErrPairBadConsensusKey, p.ConsensusPubkey)
		}
		seen[p.ConsensusPubkey] = true
		if err := checkPairValidatorName(p.Name); err != nil {
			return nil, err
		}
	}
	// The genesis is transported, but a retry or a template change must not
	// depend on the order the caller happened to pass the parties in.
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ConsensusPubkey < ordered[j].ConsensusPubkey })

	var gen *types.GenesisDoc
	if template != nil {
		clone := *template
		if template.ConsensusParams != nil {
			cp := *template.ConsensusParams
			clone.ConsensusParams = &cp
		}
		gen = &clone
	} else {
		cp := types.DefaultConsensusParams()
		cp.Feature.PbtsEnableHeight = 1
		// PBTS: a proposer may stamp a block up to MessageDelay+Precision in
		// the past and still be timely (node.go:313-318).
		cp.Synchrony.MessageDelay = 2 * time.Second
		gen = &types.GenesisDoc{
			ChainID:         chainID,
			ConsensusParams: cp,
			AppState:        json.RawMessage("{}"),
		}
	}
	if gen.ChainID == "" {
		gen.ChainID = pairChainID
	}
	gen.Validators = make([]types.GenesisValidator, 0, len(ordered))
	for _, p := range ordered {
		raw, err := hex.DecodeString(p.ConsensusPubkey)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("%w: consensus_pubkey %q is not 32 bytes of hex", ErrPairBadConsensusKey, p.ConsensusPubkey)
		}
		gen.Validators = append(gen.Validators, types.GenesisValidator{
			// Address is filled by ValidateAndComplete from the public key, so
			// this file cannot name an address that does not match its key.
			PubKey: ed25519.PubKey(raw),
			Power:  pairValidatorPower,
			Name:   p.Name,
		})
	}
	if gen.GenesisTime.IsZero() {
		gen.GenesisTime = time.Unix(at, 0).UTC()
	}
	if err := gen.ValidateAndComplete(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairGenesisUnreadable, err)
	}
	return gen, nil
}

// pairGenesisIn is everything the joint genesis is a function of. BOTH sides
// compute it independently in Stage E: the acceptor forms it, the joiner
// re-derives it and accepts only if its bytes hash to the digest the (signed)
// accept named. Sharing this one builder is what makes that re-derivation safe:
// a second implementation could drift, and the digest check is the only thing
// standing between the pair and two different chains.
type pairGenesisIn struct {
	// Parties is the roster and validator set IN FLOW ORDER: the announcer is
	// slot 0 (FROST participant 1), the requester slot 1.
	Parties []PairParty
	ChainID string
	At      int64
	// Params, when non-nil, is the bootable app_state. nil keeps Stage B's
	// minimal `{}`, which no node can start on (only tests do that).
	Params *Params
}

// pairGenesisFor builds the ONE joint genesis. It routes through
// FormJointGenesis so the validator shape (power 10, sorted by consensus key,
// address derived from the key) has a single definition.
func pairGenesisFor(in pairGenesisIn) (*types.GenesisDoc, error) {
	var template *types.GenesisDoc
	if in.Params != nil {
		ab, err := json.Marshal(in.Params)
		if err != nil {
			return nil, err
		}
		cp := types.DefaultConsensusParams()
		cp.Feature.PbtsEnableHeight = 1
		// PBTS: a proposer may stamp a block up to MessageDelay+Precision in
		// the past and still be timely (node.go:313-318).
		cp.Synchrony.MessageDelay = 2 * time.Second
		template = &types.GenesisDoc{
			ChainID:         in.ChainID,
			GenesisTime:     time.Unix(in.At, 0).UTC(),
			ConsensusParams: cp,
			AppState:        ab,
		}
	}
	return FormJointGenesis(template, in.Parties, in.ChainID, in.At)
}

// WriteJointGenesis writes the genesis to path and returns the exact bytes on
// disk.  The bytes are read back rather than re-marshalled: the digest that
// goes on the relay is the digest of the FILE, so the initiator and the joiner
// hash the same thing.  An existing file is refused, never overwritten.
func WriteJointGenesis(path string, gen *types.GenesisDoc) ([]byte, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s already exists", ErrPairGenesisExists, path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := gen.SaveAs(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// ---------------------------------------------------------------------------
// The joiner's home.

// ensurePairConsensusKey returns the consensus PUBLIC key of this home,
// generating the keypair locally if the home has none.  An existing key file is
// READ, never rewritten.
func ensurePairConsensusKey(home string) (string, error) {
	if home == "" {
		return "", fmt.Errorf("%w: -home is required", ErrPairPayloadInvalid)
	}
	path := pairHomeKeyPath(home)
	if _, err := os.Stat(path); err == nil {
		pub, err := resolveConsensusPubkey("", path)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrPairIdentityUnreadable, err)
		}
		return pub, nil
	}
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		return "", err
	}
	pv, err := privval.GenFilePV(path, pairHomeStatePath(home),
		func() (crypto.PrivKey, error) { return ed25519.GenPrivKey(), nil })
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrPairIdentityUnreadable, path, err)
	}
	pv.Save()
	return hex.EncodeToString(pv.Key.PubKey.Bytes()), nil
}

// ensurePairHomeIsFresh refuses a home that already holds a chain.  It runs
// BEFORE a key is generated so a refused command leaves the home untouched.
func ensurePairHomeIsFresh(home string) error {
	path := pairHomeGenesisPath(home)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %s already exists", ErrPairGenesisExists, path)
	}
	return nil
}

// ReceivePairGenesis is the joiner's side: verify the bytes against the digest
// the signed accept named, verify the genesis names the key this home already
// holds at the power the flow forms, and only then write the bytes VERBATIM.
// Nothing is generated here: a joiner that does not hold the key it published
// cannot safely adopt a genesis (pair_identity_unreadable).
func ReceivePairGenesis(home string, genesis []byte, genesisSHA256, peerConsensusPubkey string) error {
	if home == "" {
		return fmt.Errorf("%w: -home is required", ErrPairPayloadInvalid)
	}
	genesisSHA256 = strings.ToLower(strings.TrimSpace(genesisSHA256))
	if !lowerHex(genesisSHA256, 64) {
		return fmt.Errorf("%w: genesis_sha256 %q is not 64 lowercase hex", ErrPairInvalidGenesisHash, genesisSHA256)
	}
	// THE HASH BEFORE EVERYTHING: a tampered genesis is refused by name even
	// if the home is fresh, and no file is touched.
	if got := genesisSHA256Hex(genesis); got != genesisSHA256 {
		return fmt.Errorf("%w: genesis hashes to %s, digest says %s", ErrPairGenesisHashMismatch, got, genesisSHA256)
	}
	if err := ensurePairHomeIsFresh(home); err != nil {
		return err
	}
	ourPub, err := resolveConsensusPubkey("", pairHomeKeyPath(home))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairIdentityUnreadable, err)
	}
	doc, err := types.GenesisDocFromJSON(genesis)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairGenesisUnreadable, err)
	}
	if len(doc.Validators) != 2 {
		return fmt.Errorf("%w: genesis names %d validators, want the 2-party joint set", ErrPairGenesisNotOurs, len(doc.Validators))
	}
	// THE SET MUST BE EXACTLY THE TWO PARTIES: our key and the consensus key
	// the announcer published.  A genesis naming us beside a third key would
	// hand the chain's other vote to a validator we never asked to pair with.
	named, peerNamed := false, false
	var extras []string
	for _, v := range doc.Validators {
		key := hex.EncodeToString(v.PubKey.Bytes())
		switch {
		case key == ourPub:
			named = true
		case peerConsensusPubkey != "" && key == peerConsensusPubkey:
			peerNamed = true
		default:
			extras = append(extras, key)
		}
		if v.Power != pairValidatorPower {
			return fmt.Errorf("%w: validator %s has power %d, want %d", ErrPairGenesisNotOurs, key, v.Power, pairValidatorPower)
		}
	}
	// Ours first: a genesis that names somebody else entirely is the
	// "would replace our identity" refusal, not the "wrong peer" one.
	if !named {
		return fmt.Errorf("%w: the received genesis does not name our consensus key %s", ErrPairIdentityExists, ourPub)
	}
	if len(extras) > 0 {
		return fmt.Errorf("%w: the received genesis names %s, which is not the announcer's consensus key %s",
			ErrPairGenesisNotOurs, strings.Join(extras, ","), peerConsensusPubkey)
	}
	if peerConsensusPubkey != "" && !peerNamed {
		return fmt.Errorf("%w: the received genesis does not name the announcer's consensus key %s", ErrPairGenesisNotOurs, peerConsensusPubkey)
	}
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		return err
	}
	return os.WriteFile(pairHomeGenesisPath(home), genesis, 0o600)
}

// ---------------------------------------------------------------------------
// The mesh fallback: a genesis too large to inline is served by the node.

// pairGenesisHandler serves the joint genesis of ONE home, and ONLY to loopback
// and the configured mesh peers.  The route mirrors pairsHandler's gate; a
// stranger learns nothing about the chain being formed.
func pairGenesisHandler(home string, peers []string) http.HandlerFunc {
	allowed := meshPeerSet(peers)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
			return
		}
		if !allowed[peerHostKey(remoteHost(r))] {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "pair_genesis_not_a_peer: the joint genesis is served to loopback and the mesh peers only",
			})
			return
		}
		raw, err := os.ReadFile(pairHomeGenesisPath(home))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{
				"error": fmt.Sprintf("pair_genesis_unreadable: %v", err),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(raw)
	}
}

// pairGenesisFetch reads the joint genesis a node serves at /pair/genesis.  A
// function type so the joiner's transport is exercised without a socket.
type pairGenesisFetch func(ctx context.Context, nodeURL string) ([]byte, error)

// httpPairGenesisFetch is the production reader of /pair/genesis.  The body is
// bounded before it is read into memory.
func httpPairGenesisFetch(ctx context.Context, nodeURL string) ([]byte, error) {
	target := strings.TrimRight(nodeURL, "/") + "/pair/genesis"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairGenesisUnreadable, err)
	}
	resp, err := joinHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairGenesisUnreadable, target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, pairGenesisMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairGenesisUnreadable, target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s: HTTP %d: %s", ErrPairGenesisUnreadable, target, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if len(body) > pairGenesisMaxBytes {
		return nil, fmt.Errorf("%w: %s served %d bytes, over the %d-byte cap", ErrPairGenesisUnreadable, target, len(body), pairGenesisMaxBytes)
	}
	return body, nil
}

// ---------------------------------------------------------------------------
// Waiting for the accept, then taking the genesis.

// waitForPairAccept polls the node's pending-pairs view until an accept for our
// request appears.  An accept signed by anyone other than the announcer we
// answered is refused by name: a third party must not be able to hand us a
// chain, even one that hashes to a digest it names.
func waitForPairAccept(ctx context.Context, nodeURL, requestID, announcerRoster string, interval, timeout time.Duration, fetch pairPendingFetch) (*PendingPairAccept, error) {
	if interval <= 0 {
		interval = pairWatchInterval
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		rows, err := fetch(ctx, nodeURL)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			for _, req := range row.Requests {
				if req.RequestID != requestID {
					continue
				}
				for i := range req.Accepts {
					acc := req.Accepts[i]
					if acc.Signer != announcerRoster {
						return nil, fmt.Errorf("%w: accept %s is signed by %q, want the announcer %q",
							ErrPairAcceptNotOurs, acc.AcceptID, acc.Signer, announcerRoster)
					}
					return &acc, nil
				}
			}
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: no accept for request %s", ErrPairPendingUnavailable, requestID)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// receivePairGenesis is the joiner's whole Stage B step: wait for the accept,
// take the genesis inline if it is there and from /pair/genesis otherwise, then
// verify and write.  reception is refused by name on any mismatch.
func receivePairGenesis(home, pairsURL, genesisURL, requestID, announcerRoster, announcerConsensus string, interval, timeout time.Duration,
	fetch pairPendingFetch, genesisFetch pairGenesisFetch) error {
	_, err := receivePairGenesisAccept(home, pairsURL, genesisURL, requestID, announcerRoster, announcerConsensus, interval, timeout, fetch, genesisFetch)
	return err
}

// receivePairGenesisAccept is receivePairGenesis plus the parsed accept, so the
// caller can write peers.txt from the acceptor's boot information.  The genesis
// verification is the SAME path, not a second one.
func receivePairGenesisAccept(home, pairsURL, genesisURL, requestID, announcerRoster, announcerConsensus string, interval, timeout time.Duration,
	fetch pairPendingFetch, genesisFetch pairGenesisFetch) (*PendingPairAccept, error) {
	acc, err := waitForPairAccept(context.Background(), pairsURL, requestID, announcerRoster, interval, timeout, fetch)
	if err != nil {
		return nil, err
	}
	genesis := acc.Genesis
	if len(genesis) == 0 {
		// The digest-only transport: the bytes live on the ANNOUNCER'S node,
		// not on ours.  -genesis-url names it; it defaults to -url for the
		// one-host case where both commands talk to the same node.
		if genesisURL == "" {
			genesisURL = pairsURL
		}
		if genesisFetch == nil {
			genesisFetch = httpPairGenesisFetch
		}
		genesis, err = genesisFetch(context.Background(), genesisURL)
		if err != nil {
			return nil, err
		}
	}
	if err := ReceivePairGenesis(home, genesis, acc.GenesisSHA256, announcerConsensus); err != nil {
		return nil, err
	}
	return acc, nil
}

// receivePairGenesisDerived is the joiner's Stage E step: wait for the accept,
// then take the genesis from it. A digest-only accept does NOT mean "fetch from
// the acceptor's node" here -- on a FRESH pair no node exists yet -- it means
// "re-derive the bytes both sides can compute, and accept them only if they
// hash to the digest the signed accept named". build is that derivation; the
// digest check happens in ReceivePairGenesis, the same gate as every other
// path.
func receivePairGenesisDerived(home, pairsURL, requestID, announcerRoster, announcerConsensus string, interval, timeout time.Duration,
	fetch pairPendingFetch, build func(at int64) ([]byte, error)) (*PendingPairAccept, error) {
	acc, err := waitForPairAccept(context.Background(), pairsURL, requestID, announcerRoster, interval, timeout, fetch)
	if err != nil {
		return nil, err
	}
	genesis := acc.Genesis
	if len(genesis) == 0 {
		if build == nil {
			return nil, fmt.Errorf("%w: the accept carries only a digest and no derivation was supplied", ErrPairGenesisUnreadable)
		}
		genesis, err = build(acc.At)
		if err != nil {
			return nil, err
		}
	}
	if err := ReceivePairGenesis(home, genesis, acc.GenesisSHA256, announcerConsensus); err != nil {
		return nil, err
	}
	return acc, nil
}

// ---------------------------------------------------------------------------
// Selecting the request the accept answers.

// choosePairRequest resolves the request an accept names, and the announce it
// answers, from the node's pending view.  The acceptor must be the announcer:
// accepting a request made to somebody else's identity is an authorization
// break, refused by name.
func choosePairRequest(rows []PendingPair, requestID, ourRoster string) (*PendingPair, *PendingPairRequest, error) {
	for i := range rows {
		row := &rows[i]
		for j := range row.Requests {
			req := &row.Requests[j]
			if req.RequestID != requestID {
				continue
			}
			if row.RosterPubkey != ourRoster {
				return nil, nil, fmt.Errorf("%w: request %s answers announce %s signed by %q, not by us %q",
					ErrPairRequestNotOurs, requestID, row.AnnounceID, row.RosterPubkey, ourRoster)
			}
			return row, req, nil
		}
	}
	return nil, nil, fmt.Errorf("%w: %s is not in the pending pairs view", ErrPairRequestNotFound, requestID)
}
