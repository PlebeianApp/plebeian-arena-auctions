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
	"path/filepath"
	"strings"
	"time"

	"github.com/cometbft/cometbft/types"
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
	// Home, when set, is this validator's home.  The consensus keypair is
	// generated there LOCALLY if absent (only the public half is published),
	// and an existing key is read, never rewritten.
	Home          string
	ValidatorName string
	Relay         string
	NodeURL       string
	At            int64
	Watch         bool
	// P2PAddr and DKGAddr are STAGE E's boot information: the address this
	// machine's CometBFT listener is dialled at and the address its ceremony
	// listener binds. With either set, the node id is generated in Home and the
	// announce carries all three, so a requester can name this machine in
	// peers.txt and run its side of the DKG.
	P2PAddr string
	DKGAddr string
}

type pairRequestOpts struct {
	KeyPath          string
	FIPSNpub         string
	ConsensusPubkey  string
	ConsensusKeyFile string
	// Home, when set, is the JOINER's home.  The consensus keypair is generated
	// there locally and only its public half goes in the request; with Wait,
	// the accepted genesis is verified into the same home.
	Home          string
	ValidatorName string
	// RespondsTo is the announce id to answer. Empty means "the one announce
	// in the node's pending view"; more than one is refused rather than
	// guessed, so a validator never requests the wrong peer by accident.
	RespondsTo string
	Relay      string
	NodeURL    string
	At         int64
	// Wait makes the request, after publishing, poll the node's /pairs view
	// until the announcer accepts, then verify and write the joint genesis into
	// Home.  Without it the command is Stage A's publish-only request.
	Wait         bool
	WaitInterval time.Duration
	WaitTimeout  time.Duration
	// PeerURL is the ANNOUNCER's node, which serves /pair/genesis when the
	// accept carries only a digest.  Empty means -url (one-host runs).
	PeerURL string
	// GenesisFetch reads /pair/genesis when the accept carries only a digest.
	GenesisFetch pairGenesisFetch
	// P2PAddr is this machine's CometBFT p2p address. DKGAddr is where this
	// machine's ceremony listener binds; the announcer's DKG address comes from
	// its announce. Both together make the request a Stage E boot request.
	P2PAddr     string
	DKGAddr     string
	DKGDeadline time.Duration
	// PreAdmit is RULING §10's port-scoped, time-boxed pre-admission for the
	// ceremony (Option B). Zero value = disabled, which is what the unit tests
	// use: nothing in this file shells out to a helper unless the CLI asks.
	PreAdmit ceremonyPreAdmitOpts
	// Mint, when set, makes the joiner re-derive the joint genesis from its own
	// share and the mint, so a digest-only accept needs no node to serve it.
	Mint     string
	MintRead func(ctx context.Context, mintURL string) (mintKeyset, error)
	ChainID  string
}

type pairAcceptOpts struct {
	KeyPath       string
	RequestID     string
	GenesisPath   string
	GenesisSHA256 string
	// Home, when set with FormGenesis, is the INITIATOR's home: the joint
	// genesis is formed there, the consensus keypair is generated there if
	// absent, and the node serves it at /pair/genesis.
	Home        string
	FormGenesis bool
	ChainID     string
	NodeURL     string
	Relay       string
	At          int64
	// Mint is the mint the bootable genesis commits. Read as `arena init` reads
	// it: the active sat keyset and its keys, checked for NUT-10/NUT-11.
	Mint string
	// MintRead reads the mint, overridable so tests need no network.
	MintRead func(ctx context.Context, mintURL string) (mintKeyset, error)
	// GroupKey and FrostPublic commit an EXISTING cohort key, produced by a
	// two-machine ceremony (`arena dkg`), exactly as `arena init -group-key
	// -frost-public` does. Without them the accept runs the ceremony itself
	// against the requester's DKG address.
	GroupKey        string
	FrostPublicPath string
	// FrostPublic is the package itself, when the caller has it in memory (tests
	// and the pairing flow); FrostPublicPath is the file the CLI reads.
	FrostPublic json.RawMessage
	// P2PAddr is this machine's CometBFT p2p address; DKGAddr is where its
	// ceremony listener binds.
	P2PAddr     string
	DKGAddr     string
	DKGDeadline time.Duration
	// PreAdmit is RULING §10's port-scoped, time-boxed pre-admission for the
	// ceremony (Option B). Zero value = disabled (the unit tests' case).
	PreAdmit ceremonyPreAdmitOpts
	// AllowEmptyAppState is TEST-ONLY: it lets a genesis be formed with `{}` app
	// state, the Stage B shape. The CLI never sets it -- such a genesis cannot
	// start a node.
	AllowEmptyAppState bool
}

// ---------------------------------------------------------------------------
// Commands.

// resolvePairConsensusKey resolves the consensus PUBLIC key for a Stage B
// command.  With -home the keypair is generated LOCALLY in that home (or its
// existing public half is read); only the public half ever leaves.  Passing
// both -home and an explicit key is refused: the genesis must name the key the
// home will sign blocks with, and two sources could disagree.
func resolvePairConsensusKey(explicit, keyFile, home string) (string, error) {
	if home == "" {
		return resolveConsensusPubkey(explicit, keyFile)
	}
	if explicit != "" || keyFile != "" {
		return "", fmt.Errorf("%w: -home supplies the consensus key; do not also pass -consensus-pubkey/-consensus-key-file", ErrPairPayloadInvalid)
	}
	return ensurePairConsensusKey(home)
}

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
	if opts.Home != "" {
		if err := ensurePairHomeIsFresh(opts.Home); err != nil {
			return err
		}
	}
	consensus, err := resolvePairConsensusKey(opts.ConsensusPubkey, opts.ConsensusKeyFile, opts.Home)
	if err != nil {
		return err
	}
	// STAGE E: with an address given, this announce is a BOOT announce. The node
	// key is generated in the home (so the id is the id `arena node` will run
	// under) and the verdict key is written there (the node derives its
	// participant index from it). Only public halves leave this process.
	var boot PairBoot
	if opts.P2PAddr != "" || opts.DKGAddr != "" {
		if opts.Home == "" {
			return fmt.Errorf("%w: -p2p-addr/-dkg-addr needs -home (the node key they name lives there)", ErrPairBootFieldsMissing)
		}
		nodeID, err := ensurePairNodeKey(opts.Home)
		if err != nil {
			return err
		}
		if _, err := ensurePairVerdictKey(opts.Home, sk); err != nil {
			return err
		}
		boot = PairBoot{NodeID: nodeID, P2PAddr: opts.P2PAddr, DKGAddr: opts.DKGAddr}
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildPairAnnounceEventWithBoot(sk, opts.FIPSNpub, consensus, opts.ValidatorName, boot, at)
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
	if opts.Home != "" {
		// The joiner's home must be FRESH before a key is generated into it: a
		// home that already holds a chain is refused by name, never overwritten.
		if err := ensurePairHomeIsFresh(opts.Home); err != nil {
			return err
		}
	}
	consensus, err := resolvePairConsensusKey(opts.ConsensusPubkey, opts.ConsensusKeyFile, opts.Home)
	if err != nil {
		return err
	}
	if opts.Wait && opts.Home == "" {
		return fmt.Errorf("%w: -wait needs -home (where the verified genesis and the joiner's key live)", ErrPairPayloadInvalid)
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
	// STAGE E: with an address given, this request is a BOOT request: the node
	// key is generated in the home, the verdict key is written there, and the
	// requester names its ceremony address so the announcer can run its side.
	// STAGE E: a bootable request must name its CometBFT p2p address. Without it
	// the announcer cannot name this machine in peers.txt, and the pair boots as
	// two networks of one -- the exact failure this stage exists to prevent. The
	// DKG address is optional: the ceremony may have been run as `arena dkg`.
	if (opts.Mint != "" || opts.DKGAddr != "") && opts.P2PAddr == "" {
		return fmt.Errorf("%w: a bootable request needs -p2p-addr (the address the announcer dials this machine at)", ErrPairBootFieldsMissing)
	}
	var boot PairBoot
	if opts.P2PAddr != "" || opts.DKGAddr != "" {
		if opts.Home == "" {
			return fmt.Errorf("%w: -p2p-addr/-dkg-addr needs -home", ErrPairBootFieldsMissing)
		}
		nodeID, err := ensurePairNodeKey(opts.Home)
		if err != nil {
			return err
		}
		if _, err := ensurePairVerdictKey(opts.Home, sk); err != nil {
			return err
		}
		boot = PairBoot{NodeID: nodeID, P2PAddr: opts.P2PAddr, DKGAddr: opts.DKGAddr}
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildPairRequestEventWithBoot(sk, announce.AnnounceID, opts.FIPSNpub, consensus, opts.ValidatorName, boot, at)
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
	if !opts.Wait {
		return nil
	}
	// STAGE E, JOINER SIDE: run this machine's side of the cooperative FROST
	// ceremony. The requester's own share lands under
	// cohorts/<cohort>/frost_key.json; only public packages cross the wire. The
	// request is already published, so the announcer can already be running its
	// side; the pushes retry until both listeners are up.
	if opts.DKGAddr != "" {
		if announce.DKGAddr == "" {
			return fmt.Errorf("%w: the announcer %s does not name a dkg_addr: pass -dkg-addr on both sides", ErrPairBootFieldsMissing, announce.ValidatorName)
		}
		if announce.NodeID == "" || announce.P2PAddr == "" {
			return fmt.Errorf("%w: the announcer %s does not name a node id / p2p address: it could never be dialled", ErrPairBootFieldsMissing, announce.ValidatorName)
		}
		deadline := opts.DKGDeadline
		if deadline <= 0 {
			deadline = 3 * time.Minute
		}
		// RULING §10 — OPTION B, JOINER SIDE. The announcer's npub is admitted
		// for THIS machine's ceremony port only, for the ceremony window: the
		// mirror of the acceptor's pre-admission, and just as bounded. A failed
		// ceremony revokes it immediately (the defer below).
		pre, perr := startCeremonyPreAdmission(opts.PreAdmit, announce.FIPSNpub, announce.ValidatorName, announce.RosterPubkey,
			"pair-request answered announce "+announce.AnnounceID, opts.DKGAddr, deadline, out)
		if perr != nil {
			fmt.Fprintf(out, "pre-admission   : NOT created (%v)\n", perr)
			fmt.Fprintf(out, "                  the ceremony will still run; the announcer must already be reachable over the mesh\n")
		}
		ceremonyOK := false
		defer func() {
			if pre != nil && !ceremonyOK {
				pre.Failed(out, "the ceremony did not complete")
			}
		}()
		res, err := runPairDKG(pairDKGOpts{
			Home: opts.Home, ID: 2, PeerID: 1, PeerNpub: announce.RosterPubkey,
			PeerAddr: announce.DKGAddr, ListenAddr: opts.DKGAddr, Deadline: deadline, Out: out,
		})
		if err != nil {
			return err
		}
		ceremonyOK = true
		if pre != nil {
			pre.Succeeded(fmt.Sprintf("cohort %s, spec hash %s, group key %s", pairCohort, shortHash(res.SpecHash), res.Final.GroupKey))
		}
		fmt.Fprintf(out, "FROST share written to %s, group key %s\n", res.SharePath, res.Final.GroupKey)
	}
	// STAGE E: the joiner re-derives the joint genesis from the same inputs both
	// sides hold (its own share, the mint, the two public keys). A digest-only
	// accept therefore needs no node to serve it -- the digest is the proof that
	// the two derivations agree, and a disagreement is refused by name in
	// ReceivePairGenesis.
	var build func(at int64) ([]byte, error)
	if opts.Mint != "" {
		ownConsensus, err := resolveConsensusPubkey("", pairHomeKeyPath(opts.Home))
		if err != nil {
			return err
		}
		parties := []PairParty{
			{ConsensusPubkey: announce.ConsensusPubkey, RosterPubkey: announce.RosterPubkey, Name: announce.ValidatorName},
			{ConsensusPubkey: ownConsensus, RosterPubkey: NostrPubkeyHex(sk), Name: opts.ValidatorName},
		}
		build = func(at int64) ([]byte, error) {
			share, err := readPairShare(opts.Home, pairCohort)
			if err != nil {
				return nil, err
			}
			mintRead := opts.MintRead
			if mintRead == nil {
				mintRead = readMintKeyset
			}
			keyset, err := mintRead(context.Background(), opts.Mint)
			if err != nil {
				return nil, err
			}
			params, err := buildPairParams(pairParamsIn{
				MintURL: opts.Mint, Keyset: keyset, GroupKey: share.GroupKey, FrostPublic: share.PublicPkg,
				Parties: parties, Threshold: 2, CohortID: pairCohort,
			})
			if err != nil {
				return nil, err
			}
			gen, err := pairGenesisFor(pairGenesisIn{Parties: parties, ChainID: opts.ChainID, At: at, Params: &params})
			if err != nil {
				return nil, err
			}
			tmp, err := os.CreateTemp("", "pair-genesis-*.json")
			if err != nil {
				return nil, err
			}
			path := tmp.Name()
			tmp.Close()
			defer os.Remove(path)
			if err := gen.SaveAs(path); err != nil {
				return nil, err
			}
			return os.ReadFile(path)
		}
	}
	// STAGE B, JOINER SIDE.  Wait for the announcer's accept, verify the joint
	// genesis against the digest that accept signed, and write it into this
	// home beside the key this command generated locally.
	fmt.Fprintf(out, "waiting for %s to accept %s...\n", announce.ValidatorName, request.ID)
	var acc *PendingPairAccept
	if build != nil {
		acc, err = receivePairGenesisDerived(opts.Home, opts.NodeURL, request.ID, announce.RosterPubkey,
			announce.ConsensusPubkey, opts.WaitInterval, opts.WaitTimeout, fetch, build)
	} else {
		acc, err = receivePairGenesisAccept(opts.Home, opts.NodeURL, opts.PeerURL, request.ID, announce.RosterPubkey,
			announce.ConsensusPubkey, opts.WaitInterval, opts.WaitTimeout, fetch, opts.GenesisFetch)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "joint genesis verified and written to %s\n", pairHomeGenesisPath(opts.Home))
	// STAGE E: the accept names the announcer's CometBFT node id and p2p address,
	// so this machine can dial the validator that holds the other vote.
	if acc.NodeID != "" && acc.P2PAddr != "" {
		if err := writePairPeers(opts.Home, acc.NodeID, acc.P2PAddr); err != nil {
			return err
		}
		fmt.Fprintf(out, "peers.txt updated with %s@%s\n", acc.NodeID, acc.P2PAddr)
	}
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

// runPairAccept accepts one request.  In Stage A it names the digest of a
// genesis the operator already built.  With -form-genesis it is STAGE B: the
// initiator reads the request from its node's pending view, takes the joiner's
// PUBLIC consensus key from it, forms the joint genesis naming both parties
// (power 10 each) at -home, writes it there and publishes the accept -- inline
// when the bytes fit pairGenesisInlineMaxBytes, otherwise digest-only with the
// bytes served by the node at /pair/genesis.
func runPairAccept(opts pairAcceptOpts, out io.Writer, publish pairPublishFunc, fetch pairPendingFetch) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPairKeyUnreadable, err)
	}
	if !lowerHex(opts.RequestID, 64) {
		return fmt.Errorf("%w: -request is required and must be a 64-hex request id", ErrPairPayloadInvalid)
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}

	var (
		digest     string
		inline     []byte
		genesisAt  string
		acceptBoot PairBoot
		peer       *PendingPairRequest
	)
	if opts.FormGenesis {
		// NEVER OVERWRITE AN EXISTING CHAIN.  Checked before a key is generated
		// or an event is built, so a refusal leaves the home untouched.
		if opts.Home == "" {
			return fmt.Errorf("%w: -form-genesis needs -home", ErrPairPayloadInvalid)
		}
		if err := ensurePairHomeIsFresh(opts.Home); err != nil {
			return err
		}
		if opts.NodeURL == "" {
			return fmt.Errorf("%w: -form-genesis needs -url (the node whose /pairs view holds the request)", ErrPairPendingUnavailable)
		}
		if fetch == nil {
			fetch = httpPendingPairsFetch
		}
		rows, err := fetch(context.Background(), opts.NodeURL)
		if err != nil {
			return err
		}
		// THE REQUEST IS RESOLVED FROM THE NODE'S VERIFIED VIEW, and the
		// acceptor must be the announcer it answers.  A request id copied out
		// of a chat message is not authority.
		row, req, err := choosePairRequest(rows, opts.RequestID, NostrPubkeyHex(sk))
		if err != nil {
			return err
		}
		peer = req
		// STAGE E: the accept names this machine's CometBFT node id and p2p
		// address, so the joining machine can write peers.txt.
		if opts.P2PAddr != "" {
			nodeID, err := ensurePairNodeKey(opts.Home)
			if err != nil {
				return err
			}
			acceptBoot = PairBoot{NodeID: nodeID, P2PAddr: opts.P2PAddr}
		}
		ourConsensus, err := ensurePairConsensusKey(opts.Home)
		if err != nil {
			return err
		}
		// STAGE E: a genesis meant to be BOOTED needs the requester's CometBFT
		// node id and p2p address. Without them peers.txt cannot name the other
		// machine, and the pair boots as two networks of one. Refused BEFORE a
		// genesis is written.
		if opts.Mint != "" && (req.NodeID == "" || req.P2PAddr == "") {
			return fmt.Errorf("%w: the request does not name a node id / p2p address: the other machine could never be dialled from peers.txt", ErrPairBootFieldsMissing)
		}
		if opts.Mint != "" && opts.P2PAddr == "" {
			return fmt.Errorf("%w: a bootable accept needs -p2p-addr (the address the requester dials this machine at)", ErrPairBootFieldsMissing)
		}
		if opts.Mint != "" {
			if _, err := ensurePairNodeKey(opts.Home); err != nil {
				return err
			}
			if _, err := ensurePairVerdictKey(opts.Home, sk); err != nil {
				return err
			}
		}
		// STAGE E: the app_state of a genesis a node can start. It commits the
		// mint, the keyset, the FROST group key (from the cooperative ceremony or
		// from the -group-key/-frost-public hook `arena init` already uses) and
		// the two-member cohort node.go reads at startup.
		parties := []PairParty{
			{ConsensusPubkey: ourConsensus, RosterPubkey: NostrPubkeyHex(sk), Name: row.ValidatorName},
			// THE JOINER'S PUBLIC KEY, from the request the node verified.
			{ConsensusPubkey: req.ConsensusPubkey, RosterPubkey: req.RosterPubkey, Name: req.ValidatorName},
		}
		var gen *types.GenesisDoc
		switch {
		case opts.GenesisPath != "" && opts.Mint != "":
			return fmt.Errorf("%w: pass either -mint or -genesis, not both", ErrPairPayloadInvalid)
		case opts.GenesisPath != "":
			template, err := types.GenesisDocFromFile(opts.GenesisPath)
			if err != nil {
				return fmt.Errorf("%w: %s: %v", ErrPairGenesisUnreadable, opts.GenesisPath, err)
			}
			gen, err = FormJointGenesis(template, parties, opts.ChainID, at)
			if err != nil {
				return err
			}
		case opts.Mint != "":
			// The mint is read BEFORE the ceremony: a mint this chain cannot
			// trust must not cost a completed key ceremony.
			mintRead := opts.MintRead
			if mintRead == nil {
				mintRead = readMintKeyset
			}
			keyset, err := mintRead(context.Background(), opts.Mint)
			if err != nil {
				return err
			}
			groupKey, pkp, err := pairAcceptGroupKey(opts, req, out)
			if err != nil {
				return err
			}
			params, err := buildPairParams(pairParamsIn{
				MintURL: opts.Mint, Keyset: keyset, GroupKey: groupKey, FrostPublic: pkp,
				Parties: parties, Threshold: 2, CohortID: pairCohort,
			})
			if err != nil {
				return err
			}
			gen, err = pairGenesisFor(pairGenesisIn{Parties: parties, ChainID: opts.ChainID, At: at, Params: &params})
			if err != nil {
				return err
			}
		case !opts.AllowEmptyAppState:
			return fmt.Errorf("%w: a genesis formed without -mint (or -genesis) has EMPTY app state and no node can start on it", ErrPairAppStateMissing)
		default:
			gen, err = FormJointGenesis(nil, parties, opts.ChainID, at)
			if err != nil {
				return err
			}
		}
		genesisAt = pairHomeGenesisPath(opts.Home)
		raw, err := WriteJointGenesis(genesisAt, gen)
		if err != nil {
			return err
		}
		digest = genesisSHA256Hex(raw)
		if len(raw) <= pairGenesisInlineMaxBytes {
			inline = raw
		}
	} else {
		digest, err = pairGenesisDigest(opts.GenesisPath, opts.GenesisSHA256)
		if err != nil {
			return err
		}
	}

	var ev *Event
	if inline != nil {
		ev, err = BuildPairAcceptEventWithGenesisAndBoot(sk, opts.RequestID, inline, acceptBoot, at)
	} else {
		ev, err = BuildPairAcceptEventBoot(sk, opts.RequestID, digest, acceptBoot, at)
	}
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
		if genesisAt != "" {
			return fmt.Errorf("%w: %s: %v (the joint genesis is at %s; re-publish with -genesis-sha256 %s)",
				ErrPairRelayPublishFailed, opts.Relay, err, genesisAt, digest)
		}
		return fmt.Errorf("%w: %s: %v", ErrPairRelayPublishFailed, opts.Relay, err)
	}
	fmt.Fprintf(out, "pair accept published to %s\n", opts.Relay)
	fmt.Fprintf(out, "  accept id      : %s\n", accept.ID)
	fmt.Fprintf(out, "  request id     : %s\n", accept.RequestID)
	fmt.Fprintf(out, "  roster pubkey  : %s\n", accept.RosterPubkey)
	fmt.Fprintf(out, "  genesis sha256 : %s\n", accept.GenesisSHA256)
	if genesisAt != "" {
		// STAGE E: name the other machine in THIS side's peers.txt. It is the
		// requester the node must dial, and its id/address came from the request
		// the node itself verified.
		if peer != nil && peer.NodeID != "" && peer.P2PAddr != "" {
			if err := writePairPeers(opts.Home, peer.NodeID, peer.P2PAddr); err != nil {
				return err
			}
			fmt.Fprintf(out, "  peers.txt      : %s@%s\n", peer.NodeID, peer.P2PAddr)
		}
		transport := "mesh (/pair/genesis)"
		if inline != nil {
			transport = "inline in the accept"
		}
		fmt.Fprintf(out, "  genesis file   : %s\n", genesisAt)
		fmt.Fprintf(out, "  genesis carried: %s\n", transport)
	}
	fmt.Fprintf(out, "The requesting validator verifies the genesis it receives against this digest.\n")
	return nil
}

// pairAcceptGroupKey resolves the FROST group key and public key package the
// joint genesis commits. Two sources, and only two:
//
//   - -group-key/-frost-public: an EXISTING cohort key, exactly the hook
//     `arena init -group-key -frost-public` already uses. The package's
//     verifying key must BE the group key, or the genesis would commit a key no
//     share can sign for.
//   - -dkg-addr: run this machine's side of the cooperative ceremony against the
//     requester's dkg_addr, and commit the key both sides derived.
//
// A genesis with NO group key cannot be started at all: node.go's
// loadShareForCohort finds no share.
func pairAcceptGroupKey(opts pairAcceptOpts, req *PendingPairRequest, out io.Writer) (string, json.RawMessage, error) {
	if opts.GroupKey != "" || opts.FrostPublicPath != "" || len(opts.FrostPublic) > 0 {
		if opts.GroupKey == "" || (opts.FrostPublicPath == "" && len(opts.FrostPublic) == 0) {
			return "", nil, fmt.Errorf("%w: -group-key and -frost-public go together", ErrPairParamsMissing)
		}
		groupKey := strings.ToLower(strings.TrimSpace(opts.GroupKey))
		if !lowerHex(groupKey, 66) {
			return "", nil, fmt.Errorf("%w: -group-key must be 33 bytes of lowercase hex (compressed SEC1), got %q", ErrPairParamsMissing, opts.GroupKey)
		}
		raw := []byte(opts.FrostPublic)
		if len(raw) == 0 {
			var err error
			raw, err = os.ReadFile(opts.FrostPublicPath)
			if err != nil {
				return "", nil, fmt.Errorf("%w: %s: %v", ErrPairParamsMissing, opts.FrostPublicPath, err)
			}
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return "", nil, fmt.Errorf("%w: the public key package is empty", ErrPairParamsMissing)
		}
		var pkg struct {
			VerifyingKey string `json:"verifying_key"`
		}
		if err := json.Unmarshal(raw, &pkg); err != nil {
			return "", nil, fmt.Errorf("%w: %s is not a public key package: %v", ErrPairParamsMissing, opts.FrostPublicPath, err)
		}
		if pkg.VerifyingKey == "" {
			return "", nil, fmt.Errorf("%w: %s carries no verifying_key", ErrPairParamsMissing, opts.FrostPublicPath)
		}
		if groupKeyX(pkg.VerifyingKey) != groupKeyX(groupKey) {
			return "", nil, fmt.Errorf("%w: -group-key %s does not match the package's verifying key %s",
				ErrPairParamsMissing, groupKey, pkg.VerifyingKey)
		}
		return groupKey, json.RawMessage(raw), nil
	}
	if opts.DKGAddr == "" {
		return "", nil, fmt.Errorf("%w: pass -group-key/-frost-public (a key `arena dkg` produced), or -dkg-addr to run the ceremony here", ErrPairParamsMissing)
	}
	if req.DKGAddr == "" {
		return "", nil, fmt.Errorf("%w: the request names no dkg_addr: the requester must run pair-request with -dkg-addr so both sides can run the ceremony", ErrPairBootFieldsMissing)
	}
	deadline := opts.DKGDeadline
	if deadline <= 0 {
		deadline = 3 * time.Minute
	}
	// RULING §10 — OPTION B, ACCEPTOR SIDE. The requester's npub is admitted for
	// THIS machine's CEREMONY PORT ONLY, for the ceremony window, before the
	// ceremony runs. It is revoked IMMEDIATELY if the ceremony fails (the defer
	// below); if the ceremony succeeds it is kept — the transport proof — and
	// bounded by the window until a committed fact promotes it.
	// The node's own mesh HTTP port stays closed to that peer, so /state and
	// /bid (incl. Cashu Proofs) are not reachable during the window.
	pre, perr := startCeremonyPreAdmission(opts.PreAdmit, req.FIPSNpub, req.ValidatorName, req.RosterPubkey,
		"pair-accept request "+req.RequestID, opts.DKGAddr, deadline, out)
	if perr != nil {
		fmt.Fprintf(out, "pre-admission   : NOT created (%v)\n", perr)
		fmt.Fprintf(out, "                  the ceremony will still run; the peer must already be reachable over the mesh\n")
	}
	ceremonyOK := false
	defer func() {
		if pre != nil && !ceremonyOK {
			pre.Failed(out, "the ceremony did not complete")
		}
	}()
	res, err := runPairDKG(pairDKGOpts{
		Home: opts.Home, ID: 1, PeerID: 2, PeerNpub: req.RosterPubkey,
		PeerAddr: req.DKGAddr, ListenAddr: opts.DKGAddr, Deadline: deadline, Out: out,
	})
	if err != nil {
		return "", nil, err
	}
	ceremonyOK = true
	if pre != nil {
		pre.Succeeded(fmt.Sprintf("cohort %s, spec hash %s, group key %s", pairCohort, shortHash(res.SpecHash), res.Final.GroupKey))
	}
	return res.Final.GroupKey, res.Final.PublicKeyP, nil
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
	// The pending-pairs view can carry an inline genesis per accept (bounded by
	// pairGenesisInlineMaxBytes), so the read bound is the store's own worst
	// case -- storeMaxEvents rows of pairContentMaxBytes -- with headroom, not
	// the 1 MiB a digest-only Stage A view needed.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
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
	fipsNpub := fs.String("fips-npub", "", "this machine's FIPS npub (fipsctl pub), the identity the membership fact commits and every validator admits")
	consensus := fs.String("consensus-pubkey", "", "this validator's CometBFT consensus PUBLIC key, 64 hex")
	consensusFile := fs.String("consensus-key-file", "", "read the consensus PUBLIC key from a priv_validator_key.json (the private half is never read)")
	name := fs.String("name", "", "this validator's name (a label, at most 64 printable bytes)")
	home := fs.String("home", "", "this validator's home: generate/read its consensus keypair there (the private half never leaves)")
	p2pAddr := fs.String("p2p-addr", "", "STAGE E: the host:port this machine's CometBFT p2p listener is dialled at (peers.txt names the peer by it); with -dkg-addr the announce carries the node id and both addresses")
	dkgAddr := fs.String("dkg-addr", "", "STAGE E: the host:port this machine's FROST ceremony listener binds, so the requester can run its side")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the announce to")
	idx := fs.Int("i", 1, "validator number whose mesh listener to read while watching")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	watch := fs.Bool("watch", false, "after publishing, poll the node's /pairs view for requests")
	pairsFrom := fs.String("pairs-from", "node", "read the pending pairing view from node (/pairs) or relay (the events the relay retains)")
	fs.Parse(args)
	if *key == "" || *fipsNpub == "" || *name == "" {
		pairFatal("pair-announce", fmt.Errorf("%w: -key, -fips-npub and -name are required", ErrPairKeyUnreadable))
	}
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	fetch := httpPendingPairsFetch
	if *pairsFrom == "relay" {
		if *relay == "" {
			pairFatal("pair-announce", fmt.Errorf("%w: -pairs-from relay needs -relay", ErrPairPendingUnavailable))
		}
		target = *relay
		fetch = relayPendingPairs(*relay)
	} else if *pairsFrom != "node" {
		pairFatal("pair-announce", fmt.Errorf("%w: -pairs-from must be node or relay", ErrPairPayloadInvalid))
	}
	err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: *key, FIPSNpub: *fipsNpub, ConsensusPubkey: *consensus,
		ConsensusKeyFile: *consensusFile, Home: *home, ValidatorName: *name,
		Relay: *relay, NodeURL: target, At: *at, Watch: *watch,
		P2PAddr: *p2pAddr, DKGAddr: *dkgAddr,
	}, os.Stdout, publishJoinEvent, fetch)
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
	home := fs.String("home", "", "this validator's home: the consensus keypair is generated there LOCALLY, and -wait writes the verified genesis there")
	respondTo := fs.String("respond-to", "", "the announce id to answer (default: the only pending announce)")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the request to")
	idx := fs.Int("i", 1, "validator number whose mesh listener to read the pending announce from")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	wait := fs.Bool("wait", false, "after publishing, wait for the announcer's accept and write the verified joint genesis into -home")
	waitInterval := fs.Duration("wait-interval", pairWatchInterval, "how often -wait reads the node's /pairs view")
	waitTimeout := fs.Duration("wait-timeout", 0, "give up waiting after this long (0 = wait until interrupted)")
	genesisURL := fs.String("genesis-url", "", "the ANNOUNCER's node URL, which serves /pair/genesis when the genesis is too large to inline (default: -url)")
	p2pAddr := fs.String("p2p-addr", "", "STAGE E: the host:port this machine's CometBFT p2p listener is dialled at, so the announcer can name it in peers.txt")
	dkgAddr := fs.String("dkg-addr", "", "STAGE E: the host:port this machine's FROST ceremony listener binds; with -wait it runs the cooperative ceremony against the announcer's dkg_addr")
	dkgDeadline := fs.Duration("dkg-deadline", 3*time.Minute, "how long the cooperative FROST ceremony may take")
	mint := fs.String("mint", "", "STAGE E: the mint a BOOTABLE joint genesis commits; with -mint the joiner re-derives the genesis from its own share, so a digest-only accept needs no node")
	preAdmit := fs.Bool("preadmit", true, "RULING §10: before the ceremony, admit the announcer's FIPS npub for the CEREMONY PORT ONLY (-dkg-addr's port), time-boxed by -dkg-deadline and revoked on failure/expiry; the node's mesh HTTP port stays closed to it until a committed fact promotes it")
	fipsACL := fs.String("fips-acl", "/etc/fips/peers.allow", "the FIPS peer ACL the pre-admission is written to (via the helper below)")
	fipsCtl := fs.String("fipsctl", "fipsctl", "the fipsctl binary used for the `acl show` default-deny check")
	fipsAllowPeer := fs.String("fips-allow-peer", fipsAllowPeerDefault, "the single-purpose root helper that writes the ACL entry AND its port-scoped drop-in together")
	fipsSudo := fs.Bool("fips-sudo", true, "run the helper under `sudo -n` (the validator is not root)")
	fipsPreFile := fs.String("fips-preadmissions", "", "the durable record of TEMPORARY pre-admissions (default <home>/config/fips_preadmissions.json); the node reaps expired entries from it")
	chainID := fs.String("chain-id", pairChainID, "chain id of the joint genesis formed without -genesis")
	pairsFrom := fs.String("pairs-from", "node", "read the pending pairing view from node (/pairs) or relay (the events the relay retains)")
	fs.Parse(args)
	if *key == "" || *fipsNpub == "" || *name == "" {
		pairFatal("pair-request", fmt.Errorf("%w: -key, -fips-npub and -name are required", ErrPairKeyUnreadable))
	}
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	fetch := httpPendingPairsFetch
	if *pairsFrom == "relay" {
		if *relay == "" {
			pairFatal("pair-request", fmt.Errorf("%w: -pairs-from relay needs -relay", ErrPairPendingUnavailable))
		}
		target = *relay
		fetch = relayPendingPairs(*relay)
	} else if *pairsFrom != "node" {
		pairFatal("pair-request", fmt.Errorf("%w: -pairs-from must be node or relay", ErrPairPayloadInvalid))
	}
	err := runPairRequest(pairRequestOpts{
		KeyPath: *key, FIPSNpub: *fipsNpub, ConsensusPubkey: *consensus,
		ConsensusKeyFile: *consensusFile, Home: *home, ValidatorName: *name,
		RespondsTo: *respondTo, Relay: *relay, NodeURL: target, At: *at,
		Wait: *wait, WaitInterval: *waitInterval, WaitTimeout: *waitTimeout,
		PeerURL: *genesisURL,
		P2PAddr: *p2pAddr, DKGAddr: *dkgAddr, DKGDeadline: *dkgDeadline,
		Mint: *mint, ChainID: *chainID,
		PreAdmit: pairPreAdmitOpts(*preAdmit, *home, *fipsACL, *fipsCtl, *fipsAllowPeer, *fipsSudo, *fipsPreFile),
	}, os.Stdout, publishJoinEvent, fetch)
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
	home := fs.String("home", "", "with -form-genesis: the INITIATOR's home; the joint genesis is formed there and its keypair generated there")
	formGenesis := fs.Bool("form-genesis", false, "STAGE B: form the joint genesis naming this validator and the requester as CometBFT validators")
	chainID := fs.String("chain-id", pairChainID, "chain id for a genesis formed without -genesis (a template carries its own)")
	mint := fs.String("mint", "", "STAGE E: the mint a BOOTABLE genesis commits (required for -form-genesis unless -genesis supplies its own app state). Its active sat keyset is checked for NUT-10/NUT-11 and pinned")
	groupKey := fs.String("group-key", "", "STAGE E: commit this EXISTING cohort group key (33 bytes hex) instead of running the ceremony; needs -frost-public")
	frostPublic := fs.String("frost-public", "", "STAGE E: the cohort's public key package JSON, with -group-key (the same hook `arena init` uses)")
	p2pAddr := fs.String("p2p-addr", "", "STAGE E: the host:port this machine's CometBFT p2p listener is dialled at; the accept names it so the joiner can write peers.txt")
	dkgAddr := fs.String("dkg-addr", "", "STAGE E: the host:port this machine's FROST ceremony listener binds; with -mint and no -group-key it runs the cooperative ceremony against the requester's dkg_addr")
	dkgDeadline := fs.Duration("dkg-deadline", 3*time.Minute, "how long the cooperative FROST ceremony may take")
	preAdmit := fs.Bool("preadmit", true, "RULING §10: before the ceremony, admit the requester's FIPS npub for the CEREMONY PORT ONLY (-dkg-addr's port), time-boxed by -dkg-deadline and revoked on failure/expiry; the node's mesh HTTP port stays closed to it until a committed fact promotes it")
	fipsACL := fs.String("fips-acl", "/etc/fips/peers.allow", "the FIPS peer ACL the pre-admission is written to (via the helper below)")
	fipsCtl := fs.String("fipsctl", "fipsctl", "the fipsctl binary used for the `acl show` default-deny check")
	fipsAllowPeer := fs.String("fips-allow-peer", fipsAllowPeerDefault, "the single-purpose root helper that writes the ACL entry AND its port-scoped drop-in together")
	fipsSudo := fs.Bool("fips-sudo", true, "run the helper under `sudo -n` (the validator is not root)")
	fipsPreFile := fs.String("fips-preadmissions", "", "the durable record of TEMPORARY pre-admissions (default <home>/config/fips_preadmissions.json); the node reaps expired entries from it")
	pairsFrom := fs.String("pairs-from", "node", "read the pending pairing view from node (/pairs) or relay (the events the relay retains)")
	idx := fs.Int("i", 1, "validator number whose mesh listener holds the request")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	relay := fs.String("relay", defaultPairRelay, "relay to publish the accept to")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	fs.Parse(args)
	if *key == "" || *request == "" {
		pairFatal("pair-accept", fmt.Errorf("%w: -key and -request are required", ErrPairKeyUnreadable))
	}
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	fetch := httpPendingPairsFetch
	if *pairsFrom == "relay" {
		if *relay == "" {
			pairFatal("pair-accept", fmt.Errorf("%w: -pairs-from relay needs -relay", ErrPairPendingUnavailable))
		}
		target = *relay
		fetch = relayPendingPairs(*relay)
	} else if *pairsFrom != "node" {
		pairFatal("pair-accept", fmt.Errorf("%w: -pairs-from must be node or relay", ErrPairPayloadInvalid))
	}
	err := runPairAccept(pairAcceptOpts{
		KeyPath: *key, RequestID: *request, GenesisPath: *genesis,
		GenesisSHA256: *genesisHash, Home: *home, FormGenesis: *formGenesis,
		ChainID: *chainID, NodeURL: target, Relay: *relay, At: *at,
		Mint: *mint, GroupKey: *groupKey, FrostPublicPath: *frostPublic,
		P2PAddr: *p2pAddr, DKGAddr: *dkgAddr, DKGDeadline: *dkgDeadline,
		PreAdmit: pairPreAdmitOpts(*preAdmit, *home, *fipsACL, *fipsCtl, *fipsAllowPeer, *fipsSudo, *fipsPreFile),
	}, os.Stdout, publishJoinEvent, fetch)
	if err != nil {
		pairFatal("pair-accept", err)
	}
}

func pairFatal(name string, err error) {
	fmt.Fprintf(os.Stderr, "arena %s: %v\n", name, err)
	os.Exit(1)
}

// pairPreAdmitOpts assembles the pre-admission configuration and resolves the
// record file's default location. The record file is the DURABLE half of the
// time box: the node on the same host reaps expired entries from it, so a
// ceremony process that is killed cannot leave a port open.
func pairPreAdmitOpts(enabled bool, home, acl, fipsctl, allowPeer string, sudo bool, preFile string) ceremonyPreAdmitOpts {
	if preFile == "" && home != "" {
		preFile = filepath.Join(home, "config", "fips_preadmissions.json")
	}
	return ceremonyPreAdmitOpts{
		Enabled: enabled, ACL: acl, FIPSCtl: fipsctl,
		AllowPeer: allowPeer, Sudo: sudo, PreFile: preFile,
	}
}
