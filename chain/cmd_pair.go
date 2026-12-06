package main

// The operator surface for the pairing flow (BUILD-BRIEF-pairing-flow.md STAGE
// A): `arena pair-announce`, `arena pair-request`, `arena pair-accept`.
//
// It is deliberately thin. Every protocol decision -- the kinds, the schemas,
// the signer binding, the size bound -- lives in pairing.go, so the CLI and the
// node cannot disagree about what an announce, a request or an accept IS. The
// flags follow cmd_join.go's style: -key is this machine's verdict key, -relay
// is the transport, -at is for reproducible tests, and -i/-mesh-host/-url read
// the node's operator view (/pairs).
//
// NO PRIVATE KEY EVER CROSSES THE WIRE. The commands build events from PUBLIC
// material only: -fips-npub (converted to hex), the CONSENSUS PUBLIC key, and
// the validator's name. The joiner generates its own consensus keypair locally
// in Stage B and publishes only the public half; there is no flag here that
// reads a private key into content, and the content structs have no field that
// could hold one.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var (
	// ErrPairKeyUnreadable: the verdict key file could not be read or is not
	// the shape `arena keygen` writes.
	ErrPairKeyUnreadable = errors.New("pair_key_unreadable")
	// ErrPairPayloadInvalid: a pairing payload or flag value is unusable.
	// Refused BEFORE anything is signed or published.
	ErrPairPayloadInvalid = errors.New("pair_payload_invalid")
	// ErrPairRelayPublishFailed: the event could not be published. Transport,
	// not protocol: an unpublished announce is retried by re-running.
	ErrPairRelayPublishFailed = errors.New("pair_relay_publish_failed")
	// ErrPairPendingUnavailable: the node's /pairs view could not be read.
	ErrPairPendingUnavailable = errors.New("pair_pending_unavailable")
	// ErrPairAnnounceNotFound: the announce a request answers is not in the
	// node's pending view. A request must answer an announce the node VERIFIED,
	// not an id somebody relayed by hand.
	ErrPairAnnounceNotFound = errors.New("pair_announce_not_found")
	// ErrPairConsensusKeyUnreadable: -consensus-key-file is not a CometBFT
	// priv_validator_key.json, or its PUBLIC key is unusable. Only the public
	// half is ever read.
	ErrPairConsensusKeyUnreadable = errors.New("pair_consensus_key_unreadable")
	// ErrPairGenesisUnreadable: the genesis file could not be read, or is
	// larger than any genesis this flow may carry.
	ErrPairGenesisUnreadable = errors.New("pair_genesis_unreadable")
	// ErrPairGenesisHashMismatch: a hand-declared genesis_sha256 disagrees with
	// the file it is supposed to describe. Stage B's receiver verifies the
	// genesis against this digest, so publishing a wrong one would make the
	// genesis unverifiable -- refused before the accept is built.
	ErrPairGenesisHashMismatch = errors.New("pair_genesis_hash_mismatch")
)

// pairGenesisMaxBytes bounds the genesis an accept may name. Stage B either
// carries the genesis inline or serves it from the mesh; either way it is a
// small JSON document (the four-validator genesis is tens of KiB), and a cap
// keeps a mistaken -genesis path from hashing a multi-megabyte file into a
// digest nobody can reproduce.
const pairGenesisMaxBytes = 4 << 20

// pairWatchInterval is how often `pair-announce -watch` reads /pairs.
const pairWatchInterval = 5 * time.Second

// defaultPairRelay is the programme's relay, named once so the pairing CLI and
// the join CLI cannot drift. It is a VALUE, not a security decision: the relay
// is transport and discovery only.
const defaultPairRelay = defaultJoinRelay

// pairPublishFunc publishes one signed event to one relay. A function type so
// every command is exercised without a socket.
type pairPublishFunc func(ctx context.Context, relayURL string, ev *Event) error

// pairPendingFetch reads a node's /pairs view.
type pairPendingFetch func(ctx context.Context, nodeURL string) ([]PendingPair, error)

type pairAnnounceOpts struct {
	KeyPath          string
	FIPSNpub         string
	ConsensusPubkey  string
	ConsensusKeyFile string
	ValidatorName    string
	Relay            string
	NodeURL          string
	At               int64
	Watch            bool
}

type pairRequestOpts struct {
	KeyPath          string
	FIPSNpub         string
	ConsensusPubkey  string
	ConsensusKeyFile string
	ValidatorName    string
	// RespondsTo is the announce id to answer. Empty means "the one announce
	// in the node's pending view"; more than one is refused rather than
	// guessed, so a validator never requests the wrong peer by accident.
	RespondsTo string
	Relay      string
	NodeURL    string
	At         int64
}

type pairAcceptOpts struct {
	KeyPath       string
	RequestID     string
	GenesisPath   string
	GenesisSHA256 string
	Relay         string
	At            int64
}

// ---------------------------------------------------------------------------
// Commands.

// runPairAnnounce publishes one kind-1457 announce under this machine's own
// key, then (with -watch) polls the node's pending-pairs view so the operator
// sees a request arrive. The announce is REPUBLISHED on every run: the relay is
// the transport, and a stale announce simply falls outside the retention
// window.
func runPairAnnounce(opts pairAnnounceOpts, out io.Writer, publish pairPublishFunc, fetch pairPendingFetch) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairKeyUnreadable, err)
	}
	consensus, err := resolveConsensusPubkey(opts.ConsensusPubkey, opts.ConsensusKeyFile)
	if err != nil {
		return err
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildPairAnnounceEvent(sk, opts.FIPSNpub, consensus, opts.ValidatorName, at)
	if err != nil {
		return err
	}
	// Prove our own output with the parser the validators will run, rather than
	// printing an event whose shape only the builder believes in.
	announce, err := ParsePairAnnounce(ev)
	if err != nil {
		return fmt.Errorf("%w: the announce this CLI built does not parse: %v", ErrPairPayloadInvalid, err)
	}
	if publish == nil {
		return fmt.Errorf("%w: no relay publisher", ErrPairRelayPublishFailed)
	}
	if err := publish(context.Background(), opts.Relay, ev); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrPairRelayPublishFailed, opts.Relay, err)
	}
	fmt.Fprintf(out, "pair announce published to %s\n", opts.Relay)
	fmt.Fprintf(out, "  event id       : %s\n", announce.ID)
	fmt.Fprintf(out, "  roster pubkey  : %s\n", announce.RosterPubkey)
	fipsNpub, err := announce.FIPSNpub()
	if err != nil {
		return fmt.Errorf("%w: the announce this CLI built carries an unusable fips_pubkey: %v", ErrPairPayloadInvalid, err)
	}
	fmt.Fprintf(out, "  fips npub      : %s\n", fipsNpub)
	fmt.Fprintf(out, "  consensus key  : %s\n", announce.ConsensusPubkey)
	fmt.Fprintf(out, "  validator name : %s\n", announce.ValidatorName)
	if !opts.Watch {
		fmt.Fprintf(out, "A second validator runs `arena pair-request -respond-to %s`.\n", announce.ID)
		return nil
	}
	if opts.NodeURL == "" {
		return fmt.Errorf("%w: -watch needs -url (the node whose /pairs view to read)", ErrPairPendingUnavailable)
	}
	if fetch == nil {
		fetch = httpPendingPairsFetch
	}
	fmt.Fprintf(out, "watching %s for pair requests (Ctrl-C to stop)\n", opts.NodeURL)
	return watchPairs(context.Background(), opts.NodeURL, pairWatchInterval, out, fetch)
}

// watchPairs polls the pending-pairs view until ctx is cancelled, printing each
// announce and the requests it has received. An operator who has just
// announced is watching for a REQUEST, so a row with no requests is the common
// state and is printed once per announce, not once per poll.
func watchPairs(ctx context.Context, nodeURL string, interval time.Duration, out io.Writer, fetch pairPendingFetch) error {
	if interval <= 0 {
		interval = pairWatchInterval
	}
	seen := map[string]bool{}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		rows, err := fetch(ctx, nodeURL)
		if err != nil {
			return err
		}
		for _, row := range rows {
			fmt.Fprintf(out, "announce %s  name %s  requests %d\n", row.AnnounceID, row.ValidatorName, len(row.Requests))
			for _, req := range row.Requests {
				key := row.AnnounceID + "/" + req.RequestID
				if seen[key] {
					continue
				}
				seen[key] = true
				fmt.Fprintf(out, "  request %s from %s (%s): accept with `arena pair-accept -request %s`\n",
					req.RequestID, req.ValidatorName, req.FIPSNpub, req.RequestID)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// runPairRequest sees an announce and asks to be linked: it reads the node's
// pending view, picks the announce (-respond-to, or the only one), and publishes
// a kind-1458 request naming it. The request's roster_pubkey is this machine's
// signing key, and the builder derives it -- there is no flag for it.
func runPairRequest(opts pairRequestOpts, out io.Writer, publish pairPublishFunc, fetch pairPendingFetch) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairKeyUnreadable, err)
	}
	consensus, err := resolveConsensusPubkey(opts.ConsensusPubkey, opts.ConsensusKeyFile)
	if err != nil {
		return err
	}
	if fetch == nil {
		fetch = httpPendingPairsFetch
	}
	if opts.NodeURL == "" {
		return fmt.Errorf("%w: -url or -i/-mesh-host is required to read the pending announce", ErrPairPendingUnavailable)
	}
	rows, err := fetch(context.Background(), opts.NodeURL)
	if err != nil {
		return err
	}
	announce, err := chooseAnnounce(rows, opts.RespondsTo)
	if err != nil {
		return err
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildPairRequestEvent(sk, announce.AnnounceID, opts.FIPSNpub, consensus, opts.ValidatorName, at)
	if err != nil {
		return err
	}
	request, err := ParsePairRequest(ev)
	if err != nil {
		return fmt.Errorf("%w: the request this CLI built does not parse: %v", ErrPairPayloadInvalid, err)
	}
	if publish == nil {
		return fmt.Errorf("%w: no relay publisher", ErrPairRelayPublishFailed)
	}
	if err := publish(context.Background(), opts.Relay, ev); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrPairRelayPublishFailed, opts.Relay, err)
	}
	fmt.Fprintf(out, "pair request published to %s\n", opts.Relay)
	fmt.Fprintf(out, "  request id     : %s\n", request.ID)
	fmt.Fprintf(out, "  responds to    : %s (%s)\n", request.RespondsTo, announce.ValidatorName)
	fmt.Fprintf(out, "  roster pubkey  : %s\n", request.RosterPubkey)
	fmt.Fprintf(out, "  consensus key  : %s\n", request.ConsensusPubkey)
	fmt.Fprintf(out, "The announced validator runs `arena pair-accept -request %s`.\n", request.ID)
	return nil
}

// chooseAnnounce resolves the announce a request answers. An id that is not
// pending is refused by name: a request must answer an announce this node
// VERIFIED, not an id copied out of a chat message.
func chooseAnnounce(rows []PendingPair, respondTo string) (*PendingPair, error) {
	candidates := make([]PendingPair, 0, len(rows))
	for i := range rows {
		if rows[i].AnnounceID == "" {
			continue
		}
		if respondTo != "" && rows[i].AnnounceID != respondTo {
			continue
		}
		candidates = append(candidates, rows[i])
	}
	if len(candidates) == 0 {
		if respondTo == "" {
			return nil, fmt.Errorf("%w: the node has no pending pairing announce", ErrPairAnnounceNotFound)
		}
		return nil, fmt.Errorf("%w: %s is not pending on this node", ErrPairAnnounceNotFound, respondTo)
	}
	if len(candidates) > 1 {
		ids := make([]string, 0, len(candidates))
		for _, row := range candidates {
			ids = append(ids, row.AnnounceID)
		}
		return nil, fmt.Errorf("%w: %d announces are pending (%s); pass -respond-to",
			ErrPairAnnounceNotFound, len(candidates), strings.Join(ids, " "))
	}
	return &candidates[0], nil
}

// runPairAccept accepts one request, naming the digest of the genesis the
// acceptor will serve in Stage B. The genesis is read here ONLY to hash it: a
// hand-declared digest that disagrees with the file is refused before anything
// is signed, because Stage B's receiver verifies the genesis against exactly
// this value.
func runPairAccept(opts pairAcceptOpts, out io.Writer, publish pairPublishFunc) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairKeyUnreadable, err)
	}
	if !lowerHex(opts.RequestID, 64) {
		return fmt.Errorf("%w: -request is required and must be a 64-hex request id", ErrPairPayloadInvalid)
	}
	digest, err := pairGenesisDigest(opts.GenesisPath, opts.GenesisSHA256)
	if err != nil {
		return err
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildPairAcceptEvent(sk, opts.RequestID, digest, at)
	if err != nil {
		return err
	}
	accept, err := ParsePairAccept(ev)
	if err != nil {
		return fmt.Errorf("%w: the accept this CLI built does not parse: %v", ErrPairPayloadInvalid, err)
	}
	if publish == nil {
		return fmt.Errorf("%w: no relay publisher", ErrPairRelayPublishFailed)
	}
	if err := publish(context.Background(), opts.Relay, ev); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrPairRelayPublishFailed, opts.Relay, err)
	}
	fmt.Fprintf(out, "pair accept published to %s\n", opts.Relay)
	fmt.Fprintf(out, "  accept id      : %s\n", accept.ID)
	fmt.Fprintf(out, "  request id     : %s\n", accept.RequestID)
	fmt.Fprintf(out, "  roster pubkey  : %s\n", accept.RosterPubkey)
	fmt.Fprintf(out, "  genesis sha256 : %s\n", accept.GenesisSHA256)
	fmt.Fprintf(out, "The requesting validator verifies the genesis it receives against this digest.\n")
	return nil
}

// pairGenesisDigest resolves the digest an accept names: the file's own hash
// when -genesis is given, optionally cross-checked against -genesis-sha256.
func pairGenesisDigest(path, declared string) (string, error) {
	declared = strings.ToLower(strings.TrimSpace(declared))
	if path == "" {
		if !lowerHex(declared, 64) {
			return "", fmt.Errorf("%w: pass -genesis or -genesis-sha256 (64 lowercase hex)", ErrPairGenesisUnreadable)
		}
		return declared, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrPairGenesisUnreadable, path, err)
	}
	if len(raw) == 0 || len(raw) > pairGenesisMaxBytes {
		return "", fmt.Errorf("%w: %s is %d bytes, want 1..%d", ErrPairGenesisUnreadable, path, len(raw), pairGenesisMaxBytes)
	}
	computed := genesisSHA256Hex(raw)
	if declared != "" && declared != computed {
		return "", fmt.Errorf("%w: -genesis-sha256 %s, %s hashes to %s", ErrPairGenesisHashMismatch, declared, path, computed)
	}
	return computed, nil
}

// resolveConsensusPubkey resolves the consensus PUBLIC key from either an
// explicit 64-hex value or a CometBFT priv_validator_key.json.
//
// THE KEY FILE IS READ FOR ITS PUBLIC HALF ONLY. The struct below deliberately
// has no field for `priv_key`: json.Unmarshal ignores it, it is never copied
// into content, and no code path here can publish it. A validator that has run
// `cometbft init` already has the file, and its public key is what Stage B
// writes into the joint genesis.
func resolveConsensusPubkey(explicit, keyFile string) (string, error) {
	if explicit != "" {
		explicit = strings.ToLower(strings.TrimSpace(explicit))
		if !lowerHex(explicit, 64) {
			return "", fmt.Errorf("%w: -consensus-pubkey %q is not 64 lowercase hex", ErrPairPayloadInvalid, explicit)
		}
		return explicit, nil
	}
	if keyFile == "" {
		return "", fmt.Errorf("%w: pass -consensus-pubkey (64 hex) or -consensus-key-file (priv_validator_key.json)", ErrPairPayloadInvalid)
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrPairConsensusKeyUnreadable, keyFile, err)
	}
	// Only the public field is declared. `priv_key` is ignored by encoding/json
	// and is never read into a variable.
	var file struct {
		PubKey struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"pub_key"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return "", fmt.Errorf("%w: %s is not priv_validator_key.json: %v", ErrPairConsensusKeyUnreadable, keyFile, err)
	}
	// CometBFT v1 writes the amino type name; a hand-written file may use the
	// short form. Both are Ed25519, and any OTHER type is refused rather than
	// carried into a genesis as a key of unknown shape.
	switch file.PubKey.Type {
	case "", "ed25519", "tendermint/PubKeyEd25519":
	default:
		return "", fmt.Errorf("%w: %s names a %q consensus key, want ed25519", ErrPairConsensusKeyUnreadable, keyFile, file.PubKey.Type)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(file.PubKey.Value))
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("%w: %s carries an unusable ed25519 public key", ErrPairConsensusKeyUnreadable, keyFile)
	}
	return hex.EncodeToString(decoded), nil
}

// httpPendingPairsFetch is the production reader of a node's /pairs surface.
// The route is gated to loopback and the mesh peers, so a 403 carries the
// node's named refusal and is reported verbatim.
func httpPendingPairsFetch(ctx context.Context, nodeURL string) ([]PendingPair, error) {
	target := strings.TrimRight(nodeURL, "/") + "/pairs"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPairPendingUnavailable, err)
	}
	resp, err := joinHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairPendingUnavailable, target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairPendingUnavailable, target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s: HTTP %d: %s", ErrPairPendingUnavailable, target, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rows []PendingPair
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("%w: %s is not the pending-pairs list: %v", ErrPairPendingUnavailable, target, err)
	}
	return rows, nil
}

// ---------------------------------------------------------------------------
// Flag parsing. Each wrapper is thin: parse, run, report by name.

func cmdPairAnnounce(args []string) {
	fs := flag.NewFlagSet("pair-announce", flag.ExitOnError)
	key := fs.String("key", "", "this machine's verdict key file (the roster identity that signs the announce)")
	fipsNpub := fs.String("fips-npub", "", "this machine's FIPS npub (fipsctl pub), the key every validator adds to its ACL")
	consensus := fs.String("consensus-pubkey", "", "this validator's CometBFT consensus PUBLIC key, 64 hex")
	consensusFile := fs.String("consensus-key-file", "", "read the consensus PUBLIC key from a priv_validator_key.json (the private half is never read)")
	name := fs.String("name", "", "this validator's name (a label, at most 64 printable bytes)")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the announce to")
	idx := fs.Int("i", 1, "validator number whose mesh listener to read while watching")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	watch := fs.Bool("watch", false, "after publishing, poll the node's /pairs view for requests")
	fs.Parse(args)
	if *key == "" || *fipsNpub == "" || *name == "" {
		pairFatal("pair-announce", fmt.Errorf("%w: -key, -fips-npub and -name are required", ErrPairKeyUnreadable))
	}
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: *key, FIPSNpub: *fipsNpub, ConsensusPubkey: *consensus,
		ConsensusKeyFile: *consensusFile, ValidatorName: *name,
		Relay: *relay, NodeURL: target, At: *at, Watch: *watch,
	}, os.Stdout, publishJoinEvent, httpPendingPairsFetch)
	if err != nil {
		pairFatal("pair-announce", err)
	}
}

func cmdPairRequest(args []string) {
	fs := flag.NewFlagSet("pair-request", flag.ExitOnError)
	key := fs.String("key", "", "this machine's verdict key file (the roster identity that signs the request)")
	fipsNpub := fs.String("fips-npub", "", "this machine's FIPS npub (fipsctl pub)")
	consensus := fs.String("consensus-pubkey", "", "this validator's CometBFT consensus PUBLIC key, 64 hex")
	consensusFile := fs.String("consensus-key-file", "", "read the consensus PUBLIC key from a priv_validator_key.json (the private half is never read)")
	name := fs.String("name", "", "this validator's name (a label, at most 64 printable bytes)")
	respondTo := fs.String("respond-to", "", "the announce id to answer (default: the only pending announce)")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the request to")
	idx := fs.Int("i", 1, "validator number whose mesh listener to read the pending announce from")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	fs.Parse(args)
	if *key == "" || *fipsNpub == "" || *name == "" {
		pairFatal("pair-request", fmt.Errorf("%w: -key, -fips-npub and -name are required", ErrPairKeyUnreadable))
	}
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	err := runPairRequest(pairRequestOpts{
		KeyPath: *key, FIPSNpub: *fipsNpub, ConsensusPubkey: *consensus,
		ConsensusKeyFile: *consensusFile, ValidatorName: *name,
		RespondsTo: *respondTo, Relay: *relay, NodeURL: target, At: *at,
	}, os.Stdout, publishJoinEvent, httpPendingPairsFetch)
	if err != nil {
		pairFatal("pair-request", err)
	}
}

func cmdPairAccept(args []string) {
	fs := flag.NewFlagSet("pair-accept", flag.ExitOnError)
	key := fs.String("key", "", "the accepting validator's verdict key file")
	request := fs.String("request", "", "the pair request id to accept (from arena pair-announce -watch or /pairs)")
	genesis := fs.String("genesis", "", "the joint genesis file; the accept names its SHA-256")
	genesisHash := fs.String("genesis-sha256", "", "the genesis digest, if the file is not to hand (64 lowercase hex)")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the accept to")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	fs.Parse(args)
	if *key == "" || *request == "" {
		pairFatal("pair-accept", fmt.Errorf("%w: -key and -request are required", ErrPairKeyUnreadable))
	}
	err := runPairAccept(pairAcceptOpts{
		KeyPath: *key, RequestID: *request, GenesisPath: *genesis,
		GenesisSHA256: *genesisHash, Relay: *relay, At: *at,
	}, os.Stdout, publishJoinEvent)
	if err != nil {
		pairFatal("pair-accept", err)
	}
}

func pairFatal(name string, err error) {
	fmt.Fprintf(os.Stderr, "arena %s: %v\n", name, err)
	os.Exit(1)
}
