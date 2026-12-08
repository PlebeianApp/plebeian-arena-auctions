package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	dbm "github.com/cometbft/cometbft-db"
	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtlog "github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

var names = []string{"Validator 1", "Validator 2", "Validator 3", "Validator 4"}

func p2pPort(i int) int  { return 26656 + 10*i }
func rpcPort(i int) int  { return 26657 + 10*i }
func httpPort(i int) int { return 7101 + i }

func homeOf(root string, i int) string { return filepath.Join(root, fmt.Sprintf("v%d", i+1)) }

// nodeConfig builds the CometBFT config. p2pListen/rpcListen are resolved
// host:port strings (listenaddr.go); the caller passes the defaults when it has
// no flag, so a single-host run is byte-for-byte the old loopback config.
func nodeConfig(home string, i int, peers, p2pListen, rpcListen string) *cfg.Config {
	c := cfg.DefaultConfig()
	c.SetRoot(home)
	c.Moniker = validatorLabel(i)
	c.P2P.ListenAddress = "tcp://" + p2pListen
	c.P2P.PersistentPeers = peers
	c.P2P.AddrBookStrict = false
	c.P2P.AllowDuplicateIP = true
	c.P2P.PexReactor = false
	c.RPC.ListenAddress = "tcp://" + rpcListen
	// v0.4.0 (ADR 0003 §1): blocks only when there is something to commit,
	// plus a heartbeat every minute. Bids no longer wait for a 1 s slot,
	// and the auction closes are driven by the validators' close txs.
	//
	// The commit bound a client may rely on: CometBFT's handleTxsAvailable
	// fires on the LOCAL TxsAvailable channel, so a tx must be in the current
	// proposer's OWN mempool to be proposed promptly.  The node's relay ingest
	// therefore submits to its OWN RPC (localRPCEndpoint) and CometBFT's p2p
	// mempool gossip carries the tx to the proposer; /api/tx submits to every
	// validator's RPC over the mesh.  Either way the block lands within
	// TimeoutCommit (300 ms) plus one gossip round: <= 2 s.  A tx that reaches
	// only a NON-proposer waits for CreateEmptyBlocksInterval below, which is
	// why submitting to the proposer's mempool, not this interval, is the
	// latency fix.
	c.Consensus.TimeoutCommit = 300 * time.Millisecond
	c.Consensus.TimeoutPropose = 1500 * time.Millisecond
	c.Consensus.CreateEmptyBlocks = true
	c.Consensus.CreateEmptyBlocksInterval = 60 * time.Second
	// ADR 0003 §4: nothing queries txs by hash or old ABCI results; the
	// ledger archive keeps the history instead.
	c.TxIndex.Indexer = "null"
	c.Storage.DiscardABCIResponses = true
	c.Instrumentation.Prometheus = false
	c.LogLevel = "error"
	return c
}

// chainFormat changes whenever stored state from an older release can no
// longer be trusted by this one (v0.3.0: strict lock parser, SIG_ALL with
// amounts, Nutshell 0.21 keysets). "arena init -if-needed" wipes on mismatch.
// v0.4.0: "4" (hash excludes height/time, void bids, PBTS, close txs).
// v0.5.0: "5" (two auction modes, push settlement, settle txs).
// v0.5.3: "6". Two shape changes at once, so this is a WIPE:
// there is no migration, and old-shape locks or template-less bids are refused
// outright. (a) 2-of-2 SIG_ALL escrow with pre-signed outcome templates on the
// bid and the check-order-correct single locktime rule; (b) Params carries the
// verdict-publish validator roster (spec §9, §12).
// v0.6.0 (this change): "7". The settlement end-state fields are removed from
// Bid (settled, out, settledHeight, settledAt): the chain emits the committee
// signature and holds no settlement record (ADR 0012). A shape change, so this
// is another WIPE under the standing rule (spec §12): no migration.
const chainFormat = "7"

// archiveOldLedgers keeps each validator's tx ledger from a chain that is
// about to be wiped, as run/chain-archive/<format>-<unix>/vN-ledger.jsonl.
func archiveOldLedgers(root string) {
	old := "unknown"
	if b, err := os.ReadFile(filepath.Join(root, "FORMAT")); err == nil {
		old = strings.TrimSpace(string(b))
	}
	dir := filepath.Join(filepath.Dir(root), "chain-archive", fmt.Sprintf("format%s-%d", old, time.Now().Unix()))
	// Iterate the homes that EXIST rather than a fixed four: the count is the
	// chain's own now, and archiving must not miss a fifth validator's ledger
	// because the binary was built when four was the maximum.
	for i := 0; ; i++ {
		if _, statErr := os.Stat(homeOf(root, i)); statErr != nil {
			break
		}
		src := ledgerPath(homeOf(root, i))
		if st, err := os.Stat(src); err != nil || st.Size() == 0 {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			log.Printf("archive: %v", err)
			return
		}
		dst := filepath.Join(dir, fmt.Sprintf("v%d-ledger.jsonl", i+1))
		if err := os.Rename(src, dst); err != nil {
			log.Printf("archive %s: %v", src, err)
			continue
		}
		fmt.Printf("archived %s to %s\n", src, dst)
	}
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	root := fs.String("root", "run/chain", "chain root dir")
	mint := fs.String("mint", "http://127.0.0.1:3338", "mint url")
	// The set's size and quorum are the chain's OWN data, so a chain can be
	// created at any size — this is what lets a 2-of-2 pair stand up a chain that
	// expects 2-of-2. The defaults keep the single-host four-validator rehearsal
	// identical to how it has always behaved.
	nVals := fs.Int("validators", 4, "how many validators this chain has (2 or more)")
	nThresh := fs.Int("threshold", 3, "how many shares a release needs")
	// GENESIS FROM A KEY THE MACHINES ALREADY AGREED. Without these, `arena init`
	// breaks the whole point of the distributed ceremony: it runs its OWN embedded
	// DKG on one host and commits THAT key, so a pair that formed its key across
	// two machines cannot become the chain's signer. Supplying the ceremony's
	// group key and public key package is what makes the live pair the live chain.
	groupKeyIn := fs.String("group-key", "", "use this cohort's FROST group key instead of running a ceremony (with -frost-public)")
	frostPublicIn := fs.String("frost-public", "", "path to the cohort's public key package JSON (required with -group-key)")
	// -lock-margin is RETIRED as a lock driver (spec §10): the locktime floor
	// is settlement_safety (+ bid_to_consensus_latency) now. The flag is still
	// accepted so existing invocations do not break, but it drives nothing.
	_ = fs.Int64("lock-margin", 86400, "retired: settlement_safety drives the lock now")
	// -p2p-hosts is the cross-machine half of cmdInit: peers.txt hard-coded
	// 127.0.0.1, so a validator on another machine could never be dialled.
	// Positional, one HOST per validator (the port stays p2pPort(i)).
	p2pHosts := fs.String("p2p-hosts", "", "comma-separated p2p hosts, positional: slot i is validator i+1 (default 127.0.0.1 for every validator); peers.txt is written with these hosts")
	ifNeeded := fs.Bool("if-needed", false, "keep an existing chain whose format marker matches; otherwise wipe and re-initialise")
	fs.Parse(args)
	if *ifNeeded {
		if b, err := os.ReadFile(filepath.Join(*root, "FORMAT")); err == nil && strings.TrimSpace(string(b)) == chainFormat {
			fmt.Printf("chain in %s is format %s, keeping it\n", *root, chainFormat)
			return
		}
	}

	// Refuse an impossible set BEFORE anything is wiped: the FROST tool itself
	// rejects min < 2 and max > 16 (frost/src/main.rs:67-68), and a quorum
	// above the roster can never be met, so both are caught here where the
	// operator can still see what they asked for rather than after their chain
	// root is gone.
	if err := validValidatorCount(*nVals); err != nil {
		log.Fatalf("arena init: %v", err)
	}
	if *nThresh < 2 || *nThresh > *nVals {
		log.Fatalf("arena init: -threshold must be between 2 and -validators (%d), got %d", *nVals, *nThresh)
	}
	// A malformed -p2p-hosts must be refused BEFORE the root is wiped: a typo
	// that only surfaced after RemoveAll would destroy a chain to report it.
	hostList, err := parseP2PHosts(*p2pHosts, *nVals)
	if err != nil {
		log.Fatalf("arena init: %v", err)
	}

	// A mint is trusted only if it advertises NUT-10 (P2PK) and NUT-11
	// (SIG_ALL) (handover §3.7).  Check it BEFORE anything is pinned or wiped:
	// a refused mint must leave the root exactly as it was, and the check is
	// what makes the mint this chain commits a CAPABLE one.
	if err := requireMintCapabilities(context.Background(), *mint); err != nil {
		log.Fatalf("arena init: %v", err)
	}

	// pin the mint's active sat keyset
	var ks struct {
		Keysets []struct {
			ID     string `json:"id"`
			Unit   string `json:"unit"`
			Active bool   `json:"active"`
		} `json:"keysets"`
	}
	mustGetJSON(*mint+"/v1/keysets", &ks)
	kid := ""
	for _, k := range ks.Keysets {
		if k.Unit == "sat" && k.Active {
			kid = k.ID
		}
	}
	if kid == "" {
		log.Fatal("no active sat keyset")
	}
	var keys struct {
		Keysets []struct {
			Keys map[string]string `json:"keys"`
			// InputFeePpk is NUT-02's own field: sats of input fee per 1000
			// sats. It is read from the mint's /v1/keys response and committed
			// in Params so the dust floor keysetDustFloor(InputFeePpk) is a
			// chain fact the app derives identically (spec §6, R1-R5). A mint
			// that omits it reads as 0 (floor 1), which is the deployed case.
			InputFeePpk int64 `json:"input_fee_ppk"`
		} `json:"keysets"`
	}
	mustGetJSON(*mint+"/v1/keys/"+kid, &keys)

	archiveOldLedgers(*root)
	os.RemoveAll(*root)
	var vals []types.GenesisValidator
	var nodeIDs []string
	// STAGE F: the same ed25519 public key goes into the genesis validator set
	// AND into the app_state roster (ValidatorKey.ConsensusPubkey). The two
	// surfaces are written from one source here, which is what lets InitChain
	// verify them against each other instead of guessing a mapping.
	var consensusKeys []string
	for i := 0; i < *nVals; i++ {
		home := homeOf(*root, i)
		c := nodeConfig(home, i, "", net.JoinHostPort(defaultBindHost, strconv.Itoa(p2pPort(i))), net.JoinHostPort(defaultBindHost, strconv.Itoa(rpcPort(i))))
		cfg.EnsureRoot(home)
		os.MkdirAll(filepath.Join(home, "data"), 0o700)
		pv, err := privval.GenFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile(), func() (crypto.PrivKey, error) { return ed25519.GenPrivKey(), nil })
		check(err)
		pv.Save()
		nk, err := p2p.LoadOrGenNodeKey(c.NodeKeyFile())
		check(err)
		nodeIDs = append(nodeIDs, string(nk.ID()))
		pub, _ := pv.GetPubKey()
		consensusKeys = append(consensusKeys, hex.EncodeToString(pub.Bytes()))
		vals = append(vals, types.GenesisValidator{Address: pub.Address(), PubKey: pub, Power: consensusPower, Name: validatorLabel(i)})
	}
	// FROST key ceremony: N shares of one escrow key, M needed to sign. Each share
	// is written only to its own validator's home. (On a single host the operator
	// can still read all of them; separate machines fix that — which is what
	// `arena dkg` does.)
	//
	// OR TAKE A KEY THE MACHINES ALREADY AGREED. When `-group-key` is supplied the
	// chain commits the cohort key the two-machine ceremony produced instead of
	// running a second, unrelated ceremony here. That is the whole point: a pair
	// whose shares were generated on two disks must be the key that signs the
	// chain, or the ceremony was decoration.
	var shares []json.RawMessage
	var pkp json.RawMessage
	var groupKey string
	switch {
	case *groupKeyIn != "":
		if *frostPublicIn == "" {
			log.Fatalf("arena init: -group-key needs -frost-public (the cohort's public key package, without which a signature cannot be aggregated)")
		}
		raw, err := os.ReadFile(*frostPublicIn)
		if err != nil {
			log.Fatalf("arena init: cannot read -frost-public: %v", err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			log.Fatalf("arena init: -frost-public %s is empty", *frostPublicIn)
		}
		// The chain's GroupKey must be the key the package actually describes, or
		// genesis would commit a group key no share can sign for.
		var pkg struct {
			VerifyingKey json.RawMessage `json:"verifying_key"`
		}
		if err := json.Unmarshal(raw, &pkg); err != nil {
			log.Fatalf("arena init: -frost-public is not a public key package: %v", err)
		}
		groupKey = strings.ToLower(strings.TrimSpace(*groupKeyIn))
		if !validLowerHex(groupKey, 33) {
			log.Fatalf("arena init: -group-key must be 33 bytes of lowercase hex (compressed SEC1), got %q", *groupKeyIn)
		}
		if len(pkg.VerifyingKey) == 0 {
			log.Fatalf("arena init: the public key package carries no verifying_key, so it cannot be checked against -group-key")
		}
		pkp = raw
		log.Printf("arena init: committing the EXISTING cohort key %s — no local ceremony was run", shortHex(groupKey))
	case *frostPublicIn != "":
		log.Fatalf("arena init: -frost-public was given without -group-key; both or neither")
	default:
		var derr error
		shares, pkp, groupKey, derr = frostDKG(*nVals, *nThresh)
		check(derr)
		for i := 0; i < *nVals; i++ {
			kb, _ := json.MarshalIndent(frostKeyFile{Participant: i + 1, KeyPackage: shares[i], GroupKey: groupKey}, "", " ")
			check(os.WriteFile(filepath.Join(homeOf(*root, i), "config", "frost_key.json"), kb, 0o600))
		}
	}
	// Verdict-publish roster (spec §9): each validator gets its OWN secp256k1
	// Nostr key, written only to its home.  Params carries the roster, so it is
	// inside the AppHash; a verdict is signed under that key, never a shared
	// publisher key -- one shared publisher would make a forged verdict
	// indistinguishable from a real one.
	roster := make([]ValidatorKey, 0, *nVals)
	for i := 0; i < *nVals; i++ {
		sk, err := btcec.NewPrivateKey()
		check(err)
		kb, _ := json.MarshalIndent(verdictKeyFile{Pubkey: NostrPubkeyHex(sk), Secret: hex.EncodeToString(sk.Serialize())}, "", " ")
		check(os.WriteFile(filepath.Join(homeOf(*root, i), "config", "verdict_key.json"), kb, 0o600))
		roster = append(roster, ValidatorKey{Pubkey: NostrPubkeyHex(sk), Name: validatorLabel(i), Index: i + 1, ConsensusPubkey: consensusKeys[i]})
	}
	params := Params{MintURL: *mint, KeysetID: kid, Keys: keys.Keysets[0].Keys, InputFeePpk: keys.Keysets[0].InputFeePpk, GroupKey: groupKey, FrostPublic: pkp, ValidatorNames: validatorNames(*nVals),
		// Spec §10: MinWindowSec 60, MaxWindowSec 900, settlement_safety 900,
		// bid_to_consensus_latency 15, MinDurationSec 20, MaxDurationSec 259200
		// (3 days). MaxTotalExtension is removed entirely.
		MinWindowSec: 60, MaxWindowSec: 900,
		SettlementSafetySec: 900, BidToConsensusLatencySec: 15,
		MinDurationSec: 20, MaxDurationSec: 259200,
		MaxProofs: 64, Threshold: *nThresh, Validators: roster,
		// A fresh chain is born with an EXPLICIT cohort-1 entry rather than a
		// legacy key, so the first membership fact's materialisation is a
		// no-op instead of a special case (spec Item 1 rule 3). CreatedH is 0:
		// no fact exists at genesis and the spec does not say what it should
		// record, so the zero height ("present from genesis") is used. The
		// cohort freezes the SAME mint bundle the top-level fields carry, so
		// every bid of cohort-1 resolves its escrow mint through the cohort.
		Cohorts: []Cohort{{
			ID:          legacyCohortID,
			Members:     roster,
			Threshold:   *nThresh,
			Max:         len(roster),
			GroupKey:    groupKey,
			FrostPublic: pkp,
			CreatedH:    0,
			Mint: &MintBundle{
				MintURL:     *mint,
				KeysetID:    kid,
				Keys:        keys.Keysets[0].Keys,
				InputFeePpk: keys.Keysets[0].InputFeePpk,
			},
		}}}
	ab, _ := json.Marshal(params)
	// PBTS (v0.4.0): block time is the proposer's clock, checked by every
	// validator against its own within 505 ms + message delay. Under the old
	// BFT time a block after an idle minute could be stamped up to a minute
	// in the past, which would close lots late and let late bids in.
	cp := types.DefaultConsensusParams()
	cp.Feature.PbtsEnableHeight = 1
	// A proposer may stamp a block up to MessageDelay+Precision in the past
	// and still be "timely". 2 s (CometBFT's default is 15 s) bounds how far
	// a dishonest proposer can backdate a late bid; CometBFT widens it by
	// 10% per failed round, so slow links cost a round, not liveness.
	cp.Synchrony.MessageDelay = 2 * time.Second
	gen := &types.GenesisDoc{ChainID: "arena-auctions-fake-sats", GenesisTime: time.Now().UTC(), ConsensusParams: cp,
		Validators: vals, AppState: ab}
	check(gen.ValidateAndComplete())
	for i := 0; i < *nVals; i++ {
		home := homeOf(*root, i)
		check(gen.SaveAs(filepath.Join(home, "config", "genesis.json")))
		// The peer list uses the hosts the operator named, not 127.0.0.1.
		peers := persistentPeerEntries(nodeIDs, hostList, i)
		check(os.WriteFile(filepath.Join(home, "peers.txt"), []byte(formatPersistentPeers(peers)), 0o600))
	}
	check(os.WriteFile(filepath.Join(*root, "FORMAT"), []byte(chainFormat+"\n"), 0o600))
	// Report the numbers the chain actually committed, derived from Params rather
	// than from the flags: a message that echoes an argument can disagree with the
	// chain it just wrote, and this line is what an operator checks.
	fmt.Printf("initialised %d validators (%d needed to sign) in %s, keyset %s, FROST group key %s, settlement safety %ds, bid-to-consensus latency %ds\n",
		len(params.Validators), params.Threshold, *root, kid, groupKey, params.SettlementSafetySec, params.BidToConsensusLatencySec)
}

// nodeDBProvider hands the node the block-store handle cmdNode already opened
// and the ordinary provider for every other database.
//
// WHY THE HANDLE IS PRE-OPENED -- and it is the DB LOCK, not a missing API. The
// block store's database is file-locked BY THE PROCESS rather than by the
// handle, and CometBFT opens that same directory itself inside NewNode
// (node/setup.go:163, dbProvider with ID "blockstore"); with the default
// backend (Pebble) the second open in this process fails with "lock held by
// current process" (cockroachdb/pebble vfs/file_lock_unix.go). One directory,
// one handle: it is opened once, before NewNode, and given back through here.
//
// It is NOT because n.BlockStore() "does not exist before NewNode". It exists
// (node/node.go:943); it simply cannot be CALLED until the node is built, and
// the anchor seam must be live before the handshake -- so the store the seam
// reads is built from this handle instead. An earlier comment said otherwise
// and was wrong.
func nodeDBProvider(blockStoreDB dbm.DB) cfg.DBProvider {
	return func(ctx *cfg.DBContext) (dbm.DB, error) {
		if ctx != nil && ctx.ID == "blockstore" {
			return blockStoreDB, nil
		}
		return cfg.DefaultDBProvider(ctx)
	}
}

// blockHashFromStore adapts the node's block store to the one anchor seam
// (factcheck.go): the same LoadBlockMeta call the verdict publisher's transport
// already uses (node.go startVerdictPublish). The publisher reports a missing
// block as (ok=false); the seam wants an error, and it is ErrFactUnanchored --
// a pruned or unknown height is a bad anchor. It is deliberately NOT
// ErrAnchorLookupUnavailable: that name means the seam itself is unset, and
// confusing the two hides the operational failure the seam exists to expose.
//
// The hash is LOWER-CASED here, for the reason verdictpublish.go:741-745
// records: the CometBFT block store prints block hashes UPPER case while the
// fact's schema and every parser demand lower-case hex, and BindFactAnchor
// compares the two as strings. Normalising at this boundary is what keeps a
// well-formed fact from being refused as "anchored to a different block".
func blockHashFromStore(blocks *store.BlockStore) BlockHashLookup {
	return func(height int64) (string, error) {
		meta := blocks.LoadBlockMeta(height)
		if meta == nil {
			return "", fmt.Errorf("%w: no block metadata at height %d", ErrFactUnanchored, height)
		}
		return strings.ToLower(meta.BlockID.Hash.String()), nil
	}
}

func cmdNode(args []string) {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	root := fs.String("root", "run/chain", "chain root dir")
	idx := fs.Int("i", 1, "1-based index in the validator set")
	every := fs.Int64("snapshot-every", 1000, "write a state snapshot every N blocks (0: only on clean shutdown)")
	retain := fs.Int64("retain-blocks", 100000, "prune blocks more than N below the newest snapshot (0: keep every block)")
	var relays relayURLs
	fs.Var(&relays, "relay", "relay websocket URL: ingests auction events from it and publishes verdicts and state commitments to it (repeatable)")
	commitMax := fs.Duration("commit-max-interval", StateCommitMaxInterval, "maximum wall-clock gap between state commitments")
	mintOrigin := fs.String("mint-origin", "", "the DIAL-ABLE http(s) origin a browser client should use for this chain's mint, when it differs from the genesis-bound mint URL; empty advertises none")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the mesh HTTP listener (the internal /state, /bid, /height, /due, /status and /frost endpoints) binds to; on a deployed node this is the node's FIPS address, on a single host it stays loopback")
	meshPeers := fs.String("mesh-peers", defaultMeshPeers(), "comma-separated mesh listeners of the validator SET: <roster pubkey>@<host:port> (addressed BY IDENTITY) or a bare <host:port> (POSITIONAL: slot i is participant i+1). Any NUMBER of entries: a cohort larger than four is addressable. Default 127.0.0.1:<httpPort(j)> for a single-host run; a member with no address is refused by name")
	// The CometBFT listeners were hard-coded to loopback with no flag at all
	// (node.go:50,55 / 398-408 at 475e2cc). Host-only values keep the
	// validator's own port, so the defaults reproduce the old run exactly.
	p2pListen := fs.String("p2p-listen", defaultBindHost, "CometBFT p2p listen address: host or host:port; default 127.0.0.1 with the validator's own port (26656+10i). Use 0.0.0.0:PORT or a named interface for a cross-machine validator")
	rpcListen := fs.String("rpc-listen", defaultBindHost, "CometBFT RPC listen address: host or host:port; default 127.0.0.1 with the validator's own port (26657+10i). Name one interface (no wildcard) so CometBFT's HTTP surface is not exposed")
	fipsACL := fs.String("fips-acl", "/etc/fips/peers.allow", "the FIPS mesh ACL the VALIDATOR admits committed members to; the only file this process writes (group fipsmesh, mode 0660). Every write is preceded and followed by a `fipsctl acl show` default-deny check")
	fipsCtl := fs.String("fipsctl", "fipsctl", "the fipsctl binary used for `acl show` (read) and `probe` (handshake confirmation)")
	fipsAdmission := fs.Bool("fips-admission", true, "admit each committed member's committed FIPS npub after the membership fact commits, and confirm the join with a probe (RULING-2026-12-06); a legacy roster with no committed FIPS identities is a no-op")
	fipsAllowPeer := fs.String("fips-allow-peer", fipsAllowPeerDefault, "RULING §10: the single-purpose root helper the pre-admission/promotion/revocation go through; it writes the ACL entry and its port-scoped drop-in TOGETHER")
	fipsSudo := fs.Bool("fips-sudo", true, "run the helper under `sudo -n` (the validator is not root)")
	fipsPreFile := fs.String("fips-preadmissions", "", "the durable record of TEMPORARY, port-scoped pre-admissions (default <home>/config/fips_preadmissions.json). The node RENEWS an entry whose pairing intent is still live and REAPS one whose intent has ended, so a killed ceremony cannot leave a port open and a waiting pairing is not killed by a clock")
	fipsPairIntents := fs.String("fips-pair-intents", "", "the durable record of LIVE PAIRING INTENTS (default <home>/config/pair_intents.json). It is what makes a pre-admission RENEWABLE rather than one-shot: while an intent is live its port-scoped entry is refreshed, and when the intent ends the entry is revoked")
	fs.Parse(args)
	if *every < 0 || *retain < 0 {
		log.Fatal("-snapshot-every and -retain-blocks must be >= 0")
	}
	i := *idx - 1
	// Resolve the CometBFT binds BEFORE anything is opened: a malformed bind is
	// refused by name here, not as a CometBFT dial error later.
	p2pAddr, err := resolveListenAddr("p2p-listen", *p2pListen, p2pPort(i), true)
	if err != nil {
		log.Fatalf("node: %v", err)
	}
	rpcAddr, err := resolveListenAddr("rpc-listen", *rpcListen, rpcPort(i), false)
	if err != nil {
		log.Fatalf("node: %v", err)
	}
	meshPeerList, err := parseMeshPeers(*meshPeers)
	if err != nil {
		log.Fatalf("node: %v", err)
	}
	// The mesh listener is NOT a public surface (handover §6.1/§6.2): it must
	// name one interface.  The FIPS ACL is the peer firewall (handover §3.2) and
	// binding 0.0.0.0/:: would expose the internal routes to everyone, so it is
	// refused outright.  The ACL is the TRANSPORT boundary only: since
	// 2026-12-03 every /frost/* request additionally carries a signed envelope
	// naming the sender's own roster identity (meshenvelope.go, issue A1), so a
	// peer cannot speak in a round under an identity it does not hold.
	meshAddr := net.JoinHostPort(*meshHost, strconv.Itoa(httpPort(i)))
	if err := validateBindAddr(meshAddr); err != nil {
		log.Fatalf("node: %v", err)
	}
	home := homeOf(*root, i)
	peerList, err := os.ReadFile(filepath.Join(home, "peers.txt"))
	check(err)
	c := nodeConfig(home, i, string(peerList), p2pAddr, rpcAddr)
	pv := privval.LoadFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile())
	nk, err := p2p.LoadOrGenNodeKey(c.NodeKeyFile())
	check(err)
	// The genesis app_state is read for the mint URL and as the fallback key
	// source before the chain has committed anything. The node's OWN share is
	// selected further down, from the chain's CURRENT cohort in COMMITTED
	// state: the genesis file's key is stale the moment a cohort is repointed
	// to, so selecting from it would refuse a node that joined a later cohort.
	gp, err := genesisParams(filepath.Join(home, "config", "genesis.json"))
	check(err)
	// This node's own roster identity, used to derive its participant index in the
	// distributed layout. Absent on a single-host chain, where the index is
	// positional, so a missing verdict key is not fatal here.
	myPub := ""
	if vk, verr := loadVerdictKey(filepath.Join(home, "config", "verdict_key.json")); verr == nil {
		myPub = NostrPubkeyHex(vk)
	}
	// The mint capability gate used to run HERE, against gp.MintURL. It has
	// MOVED below, past the snapshot restore (see the probe after
	// committedParams): gp comes from the genesis file, which is written once
	// and never rewritten, so gp.Cohorts can only ever hold the genesis
	// cohort-1 and a mint added by a membership fact is never in it. Probing
	// here is therefore equivalent to probing gp.MintURL alone, and a rotated
	// mint -- the one an old cohort's escrow settles at -- would never be
	// checked. The probe now runs against COMMITTED state.
	sessions := &frostSessions{m: map[string]frostSession{}}

	app := NewApp()
	if *fipsAdmission {
		// THE VALIDATOR IS THE ACTOR. One ACL client for this node; Commit
		// reconciles it after every committed block, and the startup pass below
		// covers a restart that happens after the fact already committed.
		app.fips = NewFIPSMesh(*fipsACL, *fipsCtl)
		// THIS NODE'S OWN VALIDATOR NUMBER. A promotion opens THIS host's
		// listener ports for the peer's source address, so the mesh must know
		// which validator it is — the same -i the CometBFT and mesh binds use.
		// It is the LOCAL index, never a promoted member's.
		app.fips.LocalIndex = *idx
		// RULING §10: the SAME client carries the port-scoped pre-admission and
		// its promotion, and the node is the long-lived half of the time box —
		// the ceremony CLI may be killed, the record file and this reaper are
		// what make "on expiry: revoke" true regardless.
		app.fips.AllowPeer = *fipsAllowPeer
		app.fips.Sudo = *fipsSudo
		app.fips.PreFile = *fipsPreFile
		if app.fips.PreFile == "" {
			app.fips.PreFile = filepath.Join(home, "config", "fips_preadmissions.json")
		}
		// THE INTENT STORE IS THE OTHER DURABLE HALF (owner ruling, 2026-12-07).
		// The reaper reads it from disk on every tick, so a pre-admission bound
		// to a LIVE pairing intent is RENEWED instead of revoked: a validator
		// that is waiting for a peer keeps its ceremony port open across
		// minutes, hours and days, and a restart does not lose the wait.
		app.fips.IntentFile = *fipsPairIntents
		if app.fips.IntentFile == "" {
			app.fips.IntentFile = pairIntentPath(home)
		}
	}
	// ADR 0003 §2: start from the newest verified snapshot, if any.
	app.snap = &snapshotter{dir: snapshotDir(home), every: *every}
	snap, err := loadSnapshot(app.snap.dir, cometRecord(c))
	if err != nil {
		log.Fatalf("%s: %v (delete that file to start from the previous snapshot, or from genesis)", validatorLabel(i), err)
	}
	if snap != nil {
		app.restore(snap)
		app.snap.last = snap.height
		log.Printf("%s: restored state snapshot at height %d", validatorLabel(i), snap.height)
	}
	app.ledger, err = openLedger(ledgerPath(home))
	check(err)
	defer app.ledger.close()
	app.retain = *retain
	// Start from the COMMITTED roster too: a node that restarts after the fact
	// committed must not wait for the next block to admit it. Before any block
	// the genesis app_state is the only committed statement there is.
	if app.fips != nil {
		p := committedParams(app)
		if p.GroupKey == "" {
			p = gp
		}
		go reconcileFIPS(app.fips, p, "startup", app.fips.nextReconcileGen())
		// THE TIME BOX'S LONG-LIVED HALF (§10.2 item 2). Any temporary entry
		// whose window has closed is revoked here, whatever process created it
		// and whether or not that process is still alive.
		go app.fips.StartPreAdmissionReaper(15 * time.Second)
	}
	// The node's OWN share is selected by the chain's CURRENT cohort, read from
	// COMMITTED state -- not from the genesis file, whose key goes stale the
	// moment a cohort is repointed to, and not once-and-for-all: the /frost/*
	// handlers re-load it per request, so a share written by `arena dkg` after
	// this process started is picked up with no restart. Before the chain has
	// committed anything (a fresh root with no snapshot) the genesis app_state
	// is the only key there is, so it is the fallback.
	cp := committedParams(app)
	if cp.GroupKey == "" {
		cp = gp
	}
	// MINT CAPABILITY GATE (handover §6.4), MOVED HERE -- after the snapshot
	// restore and after the committed params are read. A node must not run
	// against a mint the chain does not trust, and it must not run against one
	// an OLD COHORT's escrow still settles at: settling that escrow dials the
	// old mint URL, so an unreachable or downgraded one has to be a loud
	// startup failure rather than a silently unsettleable escrow. The probe
	// covers the current bundle AND every cohort's, deduped by normalizeMint
	// so the current mint is not dialled twice. Fatal, and deliberately not a
	// warning: an untrusted or downgraded mint silently weakens every escrow
	// this node signs for.
	if err := probeCommittedMintCapabilities(context.Background(), cp); err != nil {
		log.Fatalf("%s: %v", validatorLabel(i), err)
	}
	// The relay-ingest target is the node's OWN CometBFT RPC endpoint, derived
	// from the address CometBFT already binds (rpcAddr, resolved above). It
	// replaces the per-validator fan-out (validatorRPCEndpoints), which on
	// separate machines named peers at addresses no node serves; see
	// localRPCEndpoint for why one local endpoint is sufficient.
	rpcURLs := []string{localRPCEndpoint(rpcAddr)}
	curCohort, cerr := cp.currentCohort()
	if cerr != nil {
		log.Fatalf("%s: cannot resolve the chain's current cohort: %v", validatorLabel(i), cerr)
	}
	fk, keyPath, required, err := startupShare(home, curCohort, myPub, i)
	if err != nil {
		log.Fatalf("%s: %v", validatorLabel(i), err)
	}
	if required {
		// Say WHERE the key came from and which cohort it belongs to, so "which
		// key is this node actually signing with" is answerable from the startup
		// log alone rather than by reading the filesystem and guessing.
		log.Printf("%s: FROST share %s (cohort %s, participant %d, group %s)", validatorLabel(i), keyPath, curCohort.ID, fk.Participant, shortHex(fk.GroupKey))
	} else {
		// STAGE F: a validator admitted to a LATER cohort has no share in the
		// cohort the chain is on at its first start -- and must not have one:
		// the shares of cohort-1 belong to its members. Refusing to start until
		// the fact commits would make a live addition impossible, because the
		// node that must receive blocks (and replay the fact) could not run.
		// Every /frost/* handler re-loads the share for the cohort it is asked
		// about (loadShareForCohort), so this node signs the moment its own
		// cohort exists in committed state -- no restart.
		log.Printf("%s: not a member of cohort %s (group %s): starting as a full node; it will sign for the cohort that names it, which the /frost handlers load per request",
			validatorLabel(i), curCohort.ID, shortHex(curCohort.GroupKey))
	}
	logger := cmtlog.NewFilter(cmtlog.NewTMLogger(cmtlog.NewSyncWriter(os.Stdout)), cmtlog.AllowError())
	// THE ANCHOR SEAM IS WIRED HERE -- BEFORE node.NewNode, and UNCONDITIONALLY.
	// Both halves of that sentence are load-bearing:
	//
	//   - Replay runs INSIDE NewNode (doHandshake -> ReplayBlocks), not in Start.
	//     A block already carrying a membership fact, re-applied after a snapshot
	//     restore, would be validated with the default seam and refused, giving an
	//     app-hash mismatch on restart.
	//   - The publisher block below is gated on len(relays) > 0, so a validator
	//     started without -relay would never install the seam and would diverge on
	//     any membership fact.
	//
	// The block store it reads is therefore opened HERE too. THE REASON IS THE DB
	// LOCK, not a missing API: n.BlockStore() exists (node/node.go:943) but
	// cannot be CALLED before the node is constructed, and the store's database
	// is file-locked by the PROCESS -- CometBFT opens that same directory inside
	// NewNode (node/setup.go:163), and a second open in this process fails with
	// "lock held by current process" (the default backend is Pebble). So the
	// handle is opened once, here, and given back to the node through the
	// provider below: one handle, one block store state, and the seam is live
	// before the handshake instead of merely before Start.
	blockStoreDB, err := cfg.DefaultDBProvider(&cfg.DBContext{ID: "blockstore", Config: c})
	check(err)
	blockStore := store.NewBlockStore(blockStoreDB,
		store.WithMetrics(store.NopMetrics()),
		store.WithCompaction(c.Storage.Compact, c.Storage.CompactionInterval),
		store.WithDBKeyLayout(c.Storage.ExperimentalKeyLayout))
	wireBlockHashLookup(blockHashFromStore(blockStore))
	n, err := node.NewNode(context.Background(), c, pv, nk, proxy.NewLocalClientCreator(app),
		node.DefaultGenesisDocProviderFunc(c), nodeDBProvider(blockStoreDB), node.DefaultMetricsProvider(c.Instrumentation), logger)
	check(err)
	check(n.Start())
	log.Printf("%s up: p2p %s rpc %s http %s", validatorLabel(i), p2pAddr, rpcAddr, meshAddr)
	stopCloser := make(chan struct{})
	go runCloser(app, "http://"+rpcAddr, stopCloser)

	// Verdict publish path (the write half of the Nostr transport).  Dormant
	// unless at least one -relay is configured: with no relay a validator
	// behaves exactly as before.  THE RELAY NOTIFIES, THE CHAIN DECIDES, THE
	// ANCHOR PROVES: every verdict is published only after its block is
	// committed, anchored to that committed block's hash, read here from the
	// node's own block store.
	var verdictPub *Publisher
	var coordinator *releaseCoordinator
	var verdictPubkey string
	if len(relays) > 0 {
		vk, err := loadVerdictKey(filepath.Join(home, "config", "verdict_key.json"))
		if err != nil {
			log.Printf("%s: verdict publish off: %v", validatorLabel(i), err)
		} else {
			verdictPubkey = NostrPubkeyHex(vk)
			verdictPub = startVerdictPublish(app, n, vk, i, relays, *commitMax, *mintOrigin)
			if verdictPub != nil {
				coordinator, err = loadCoordinator(*root, func() Params { return committedParams(app) })
				if err != nil {
					log.Printf("%s: settlement coordinator off: %v", validatorLabel(i), err)
				} else {
					// The coordinator signs its round messages under this node's
					// OWN verdict key, and names its own participant index, so a
					// peer can prove which validator called (meshenvelope.go, A1).
					coordinator.sk = vk
					coordinator.id = i + 1
					coordinator.peers = meshPeerList
					// The cohort a release is for is the BID's, resolved from
					// live committed state (review FIX D). Without this the
					// coordinator refuses every release by name rather than
					// signing for a cohort the request merely names.
					coordinator.bidCohort = func(bidID string) (Cohort, error) { return cohortForBid(app, bidID) }
					coordinator.client = &http.Client{Timeout: 30 * time.Second}
				}
			}
		}
	}

	// The settlement executor exists before the mesh listener so /status can
	// show its counters (ADR 0013).
	var settleExec *execState
	if verdictPub != nil && coordinator != nil {
		settleExec = newExecState(newMintExecutor(), openSettlementJournal(filepath.Join(home, "data", "settlement-journal.jsonl")))
	}
	mux := http.NewServeMux()
	cache := &committedCache{}
	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("view") != "client" {
			w.Header().Set("Content-Type", "application/json")
			w.Write(app.Snapshot())
			return
		}
		cv := clientView(cache.get(app), parseBidders(q.Get("bidders")), parseClosed(q.Get("closed")))
		cv.Now = time.Now().UnixMilli()
		body, tag := encodeView(cv)
		w.Header().Set("ETag", tag)
		w.Header().Set("Cache-Control", "no-cache")
		if etagMatch(r.Header.Get("If-None-Match"), tag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
	// one committed bid with its proofs (the browser needs them to release it)
	mux.HandleFunc("/bid", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if !lowerHex(id, 64) {
			writeJSON(w, 400, map[string]string{"error": "id must be 64 lowercase hex"})
			return
		}
		b := cache.get(app).Bids[id]
		if b == nil {
			writeJSON(w, 404, map[string]string{"error": "no such bid"})
			return
		}
		writeJSON(w, 200, b)
	})
	// /height?after=N waits (up to 20 s) until a block above N is committed:
	// the gateway long-polls it instead of asking ten times a second (v0.5.0).
	mux.HandleFunc("/height", func(w http.ResponseWriter, r *http.Request) {
		h, _, _, _ := app.committedSnapshot()
		if a := r.URL.Query().Get("after"); a != "" {
			after, err := strconv.ParseInt(a, 10, 64)
			if err == nil && after >= h {
				h = app.waitCommit(r.Context(), after, 20*time.Second)
			}
		}
		writeJSON(w, 200, map[string]int64{"height": h})
	})
	// escrows due to move now, with their proofs (push settlement, ADR 0009)
	mux.HandleFunc("/due", func(w http.ResponseWriter, r *http.Request) {
		st := cache.get(app)
		w.Header().Set("X-Height", strconv.FormatInt(st.Height, 10))
		writeJSON(w, 200, st.dueMoves(time.Now().Unix()))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		bs := n.BlockStore()
		h := bs.Height()
		// THE CURRENT COHORT, resolved per request exactly as /frost/* resolves
		// it. The share loaded at startup is only a log line: after a repoint it
		// names a key this node no longer signs with, and /status is what the
		// runbook tells operators to read.
		cp := committedParams(app)
		if cp.GroupKey == "" {
			cp = gp
		}
		out := statusBody(cp, home, myPub, i, map[string]any{
			"name": validatorLabel(i), "index": i + 1, "height": h, "peers": n.Switch().Peers().Size(),
		})
		// The publisher's transport state, so a dead relay is visible HERE
		// instead of only as missing events on the relay.
		if verdictPub != nil {
			out["publish"] = verdictPub.RelayHealth()
		}
		if settleExec != nil {
			out["settlement"] = settleExec.snapshot()
		}
		// FIPS admission is node-local (an ACL is a host fact), so it is
		// reported here as this node's last reconciliation: per member,
		// admitted and JOINED -- Joined is only true after a positive probe.
		if app.fips != nil {
			out["fipsAdmission"] = app.fips.Snapshot()
		}
		if meta := bs.LoadBlockMeta(h); meta != nil {
			out["time"] = meta.Header.Time.Unix()
			out["appHash"] = hex.EncodeToString(meta.Header.AppHash)
			out["blockHash"] = meta.BlockID.Hash.String()
			out["txs"] = meta.NumTxs
		}
		if cm := bs.LoadSeenCommit(h); cm != nil {
			signed := []bool{}
			for _, s := range cm.Signatures {
				signed = append(signed, s.BlockIDFlag == types.BlockIDFlagCommit)
			}
			out["signers"] = signed
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("/frost/commit", func(w http.ResponseWriter, r *http.Request) { handleCommit(w, r, app, sessions, i, home, myPub, i) })
	mux.HandleFunc("/frost/sign", func(w http.ResponseWriter, r *http.Request) { handleShare(w, r, app, sessions, i, home, myPub, i) })
	// The pending list for the join layer (spec §1 ITEM 5): the join requests
	// and approvals this validator's relay observer retained (kinds 1455/1456),
	// resolved against COMMITTED Params.  It is an operator view over node-local
	// state: nothing here is committed, nothing here is submitted, and nothing
	// here admits anybody -- only a membership fact carrying a complete approval
	// set does, and that is submitted by a validator over the loopback RPC.
	// It is GATED to loopback and the -mesh-peers hosts (joinsHandler): the
	// runbook opens the joiner's FIPS ACL before the ceremony, so an ungated
	// route would let a not-yet-admitted stranger enumerate every pending
	// request and every validator's votes.
	joinView := &relayObserverView{}
	mux.HandleFunc("/joins", joinsHandler(joinView, func() Params { return cache.get(app).Params }, meshPeerList.addresses()))
	// The pending-pairs view (STAGE A): the pairing announces, requests and
	// accepts this validator's relay observers retained (kinds 1457-1459).
	// Same shape and same gate as /joins: it names FIPS keys and consensus keys
	// that Stage B will write into a joint genesis, and until the pairing is
	// accepted the counterparty is a stranger. Read-only: nothing here submits
	// anything and nothing here admits anybody.
	mux.HandleFunc("/pairs", pairsHandler(joinView, meshPeerList.addresses()))
	// The joint genesis (STAGE B).  A genesis too large to carry inline in the
	// accept is served from this validator's home; the relay keeps only the
	// digest, and the joiner verifies the bytes against it.  Same gate as
	// /pairs, because an unpaired stranger has no business reading the chain
	// being formed.
	mux.HandleFunc("/pair/genesis", pairGenesisHandler(home, meshPeerList.addresses()))
	// The mesh listener: bound to ONE interface (the FIPS address on a deployed
	// node, loopback on a single host).  The FIPS ACL is the peer firewall
	// (handover §3.2) -- only whitelisted validator addresses reach this port --
	// and since 2026-12-03 it is NOT the only boundary: every /frost/* request
	// must also carry a signed envelope naming the sender's own roster identity
	// (meshenvelope.go, issue A1).  A firewall proves which HOST called; the
	// envelope proves which VALIDATOR called, and that is what the round needs.
	//
	// The READ routes carry the same peer gate as /joins and /pairs since
	// 2026-12-07 (readRoutesGated).  They were previously ungated on the
	// reasoning that the ACL is the boundary -- but the ACL rule matches a
	// SOURCE ADDRESS, and on the flat mesh segment a direct peer forwards
	// transit traffic from non-peer nodes, so an admitted peer can present a
	// roster member's address and inherit its ports.  The transport gate is
	// therefore applied to the reads as well, by the repo's one mechanism
	// (meshPeerSet), rather than left implicit in the firewall.
	srv := &http.Server{Addr: meshAddr, Handler: readRoutesGated(mux, meshPeerList.addresses()),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { log.Println(srv.ListenAndServe()) }()

	// Every validator runs the settlement pass beside runCloser on the same
	// stop channel (ADR 0013): by rank it signs each due outcome, publishes the
	// kind-1451 fact and carries the move out at the mint; the others take over
	// if it is down. Nothing is written to the chain; completion goes to a local
	// journal (ADR 0012). The publisher is nil when no relay is configured, and
	// then the pass is skipped entirely.
	if settleExec != nil {
		// No roster is captured here: the election is resolved per move from
		// the move's own cohort, and a chain-level roster captured at startup
		// would be stale from the first repoint (review FIX C).
		go runSettlementSigner(stopCloser, app, verdictPub, coordinator, verdictPubkey, settleExec)
	}

	// Relay ingest: subscribe to the configured relay(s) and submit every
	// verified auction/bid event into THIS node's mempool.  One observer per
	// relay, per validator; a client thus never has to know which node leads.
	// The tx reaches the current proposer's own mempool by CometBFT's p2p
	// mempool gossip (see RPCSubmitter and localRPCEndpoint for the bound).
	// The cursor file lets a restart resume from the last event it processed
	// instead of re-reading the relay.
	// rpcURLs is derived above from this node's own RPC bind (localRPCEndpoint)
	// -- the node's own endpoint, not the old per-validator fan-out that named
	// peers at addresses no node serves. The store cursor is separate from the
	// auction cursor: the pairing and join store kinds must not share the
	// auction cursor's position.
	stopIngest, ingestObservers, err := startRelayIngest(context.Background(), relays, rpcURLs,
		filepath.Join(home, "data", "relay-cursor.json"),
		filepath.Join(home, "data", "relay-store-cursor.json"), log.Default())
	check(err)
	joinView.set(ingestObservers)
	defer stopIngest()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	stopIngest()
	srv.Close()
	close(stopCloser)
	n.Stop()
	n.Wait()
	// clean shutdown: snapshot the last committed state so the next start
	// replays nothing
	if h, t, hash, raw := app.committedSnapshot(); h > 0 {
		if err := app.snap.write(h, t, hash, raw); err != nil {
			log.Printf("%s: shutdown snapshot %d: %v", validatorLabel(i), h, err)
		} else {
			log.Printf("%s: wrote state snapshot at height %d", validatorLabel(i), h)
		}
	}
}

// sigAllMessage is the NUT-11 SIG_ALL message as Nutshell 0.21 builds it:
// each input's secret and C, then each output's amount and B_. Covering the
// amounts stops a relay from re-denominating the outputs (internal audit A6).
func sigAllMessage(proofs []Proof, outs []SignOutput) string {
	var sb strings.Builder
	for _, p := range proofs {
		sb.WriteString(p.Secret)
		sb.WriteString(p.C)
	}
	for _, o := range outs {
		sb.WriteString(strconv.FormatInt(o.Amount, 10))
		sb.WriteString(o.B)
	}
	return sb.String()
}

type SignOutput struct {
	Amount int64  `json:"amount"`
	ID     string `json:"id"`
	B      string `json:"B_"`
}

// Reveal is one pushed output's secret and blinding factor, so a validator
// can see what it is signing for: B_ = hash_to_curve(secret) + r*G.
type Reveal struct {
	Secret string `json:"secret"`
	R      string `json:"r"`
}

type SignReq struct {
	Bid     string `json:"bid"`
	Outcome string `json:"outcome"` // settle | refund: which committed template to sign
	// Height the asker read the state at: a validator a block behind waits
	// for it (at most 2 s) before judging, instead of refusing (v0.5.0)
	Height int64 `json:"height,omitempty"`
	// Cohort is the id of the cohort this release is FOR, resolved by the
	// caller from committed state (a committed bid's stamp, or the legacy id).
	// The coordinator resolves the cohort from LIVE Params by this id, so it
	// never signs under a key the chain has left (spec Item 3). A peer that
	// receives this body ignores it and resolves the cohort itself from the
	// bid's committed state.
	Cohort string `json:"cohort,omitempty"`
}

// releasePolicy: this validator agrees to sign a release of escrowed proofs
// only when its own copy of the agreed state says the outcome is due, and it
// signs over the bid's COMMITTED template's outputs -- never a caller's. It
// returns the SIG_ALL hash the committee signature must cover.
//
// There is no caller-supplied output and no Auth field any more (spec §4/§5):
// the bidder's half is already pre-signed inside the committed template, so
// the only thing a caller names is the bid and the outcome. The old
// caller-chosen-outputs "pull" path was a liability once the destination is
// pinned by the bidder's signature, and is deleted.
func releasePolicy(app *App, req SignReq) (h [32]byte, code int, err error) {
	var msg string
	app.Read(func(s *State) {
		bid, ok := s.Bids[req.Bid]
		if !ok {
			err = errors.New("unknown bid")
			return
		}
		if _, err = s.outcomeDue(bid, req.Outcome); err != nil {
			return
		}
		_, outs, e := s.settlementOutputs(bid, req.Outcome)
		if e != nil {
			err = e
			return
		}
		// The message is the committed escrow and the committed template's
		// outputs, so the committee signs exactly what the bidder pre-signed.
		msg = sigAllMessage(bid.Proofs, outs)
	})
	if err != nil {
		return h, 409, err
	}
	h = sha256.Sum256([]byte(msg))
	return h, 200, nil
}

// handleCommit: FROST round 1. If policy allows the release, make fresh
// one-time nonces bound to this exact release and publish their commitments.
//
// The request must carry a SIGNED ENVELOPE naming the sender's own validator
// identity (meshenvelope.go, issue A1).  Before that, the only boundary on this
// route was the FIPS ACL, so an admitted peer could speak in a round claiming
// to be a validator it is not.  The envelope is verified BEFORE the policy runs,
// so an unauthenticated caller never reaches releasePolicy or mints nonces.
func handleCommit(w http.ResponseWriter, r *http.Request, app *App, ss *frostSessions, i int, home, myPub string, posIdx int) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	body, err := readMeshBody(r)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	env, err := decodeMeshEnvelope(r)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	// The roster a round is authorised against is the COHORT's, so the body is
	// parsed BEFORE the envelope check. Parsing has no side effects, and a
	// joiner must not be 401 on the cohort it actually belongs to.
	var req SignReq
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	cohort, err := cohortForBid(app, req.Bid)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	// AUTHENTICATE BEFORE ANYTHING IS SIGNED OR STORED: the sender is bound to
	// a roster identity -- the COHORT's roster -- so a peer cannot drive a
	// round under an identity it does not hold.
	if err := verifyMeshEnvelopeFor(env, "/frost/commit", body, time.Now(), cohort.Members); err != nil {
		log.Printf("refuse /frost/commit: %v", err)
		writeJSON(w, 401, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	// This node's OWN share for THIS cohort, re-loaded per request: a share
	// written by `arena dkg` after startup is picked up with no restart.
	fk, _, err := loadShareForCohort(home, cohort, myPub, posIdx)
	if err != nil {
		// The PEER has no need for this host's filesystem layout, and FIX A's
		// composed refusal names the cohort directory and everything under it
		// (review FIX 4). The path detail goes to the LOCAL log, where the
		// operator reads it; the peer gets a generic reason.
		log.Printf("refuse /frost/commit: cannot load this validator's share for cohort %q: %v", cohort.ID, err)
		writeJSON(w, 500, map[string]string{"error": "the validator cannot use its share for this cohort", "validator": validatorLabel(i)})
		return
	}
	if req.Height > 0 {
		app.waitCommit(r.Context(), req.Height-1, 2*time.Second)
	}
	h, code, err := releasePolicy(app, req)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	var out struct {
		Nonces      json.RawMessage `json:"nonces"`
		Commitments json.RawMessage `json:"commitments"`
	}
	if err := frostCall("commit", map[string]any{"key_package": fk.KeyPackage}, &out); err != nil {
		writeJSON(w, 500, map[string]string{"error": "commit failed", "validator": validatorLabel(i)})
		return
	}
	id, err := ss.put(out.Nonces, hex.EncodeToString(h[:]), req.Bid)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	writeJSON(w, 200, map[string]any{"validator": validatorLabel(i), "pubkey": myPub, "participant": fk.Participant, "session": id, "message": hex.EncodeToString(h[:]), "commitments": out.Commitments})
}

// handleShare: FROST round 2. Sign only the release agreed in round 1; the
// nonces are deleted before use so they can never sign twice.
func handleShare(w http.ResponseWriter, r *http.Request, app *App, ss *frostSessions, i int, home, myPub string, posIdx int) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	body, err := readMeshBody(r)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	env, err := decodeMeshEnvelope(r)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	var req struct {
		Session        string          `json:"session"`
		SigningPackage json.RawMessage `json:"signing_package"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	// The COHORT the session belongs to decides the roster the envelope is
	// checked against. peek, never take: the session (and its one-time nonces)
	// must survive an unauthenticated caller -- otherwise any admitted peer
	// could burn another validator's session and force a fresh round.
	sess, ok := ss.peek(req.Session)
	if !ok {
		writeJSON(w, 409, map[string]string{"error": "unknown or expired signing session", "validator": validatorLabel(i)})
		return
	}
	cohort, err := cohortForBid(app, sess.bid)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	if err := verifyMeshEnvelopeFor(env, "/frost/sign", body, time.Now(), cohort.Members); err != nil {
		log.Printf("refuse /frost/sign: %v", err)
		writeJSON(w, 401, map[string]string{"error": err.Error(), "validator": validatorLabel(i)})
		return
	}
	// The envelope's session must be the one the body names, or a peer could
	// authorise one session and spend another.
	if req.Session == "" || env.Session != req.Session {
		writeJSON(w, 401, map[string]string{"error": "mesh envelope: session does not match the body", "validator": validatorLabel(i)})
		return
	}
	sess, ok = ss.take(req.Session)
	if !ok {
		writeJSON(w, 409, map[string]string{"error": "unknown or expired signing session", "validator": validatorLabel(i)})
		return
	}
	m, err := signingPackageMessage(req.SigningPackage)
	if err != nil || m != sess.hash {
		writeJSON(w, 409, map[string]string{"error": "signing package is not the release this validator agreed to", "validator": validatorLabel(i)})
		return
	}
	// This node's OWN share for THIS cohort, re-loaded per request.
	fk, _, err := loadShareForCohort(home, cohort, myPub, posIdx)
	if err != nil {
		// Same rule as /frost/commit: the path detail stays LOCAL, the peer
		// gets a generic reason (review FIX 4).
		log.Printf("refuse /frost/sign: cannot load this validator's share for cohort %q: %v", cohort.ID, err)
		writeJSON(w, 500, map[string]string{"error": "the validator cannot use its share for this cohort", "validator": validatorLabel(i)})
		return
	}
	var out struct {
		Share json.RawMessage `json:"share"`
	}
	if err := frostCall("sign", map[string]any{"key_package": fk.KeyPackage, "nonces": sess.nonces, "signing_package": req.SigningPackage}, &out); err != nil {
		writeJSON(w, 409, map[string]string{"error": "sign failed: " + err.Error(), "validator": validatorLabel(i)})
		return
	}
	writeJSON(w, 200, map[string]any{"validator": validatorLabel(i), "pubkey": myPub, "participant": fk.Participant, "share": out.Share})
}

// cohortForBid resolves, from LIVE committed state, the cohort a committed bid
// is escrowed on. It is the resolution the /frost/* handlers use to pick the
// roster and the node's own share, so a cohort that arrived after startup is
// honoured with no restart.
func cohortForBid(app *App, bidID string) (Cohort, error) {
	var c Cohort
	var err error
	app.Read(func(s *State) {
		b, ok := s.Bids[bidID]
		if !ok {
			err = fmt.Errorf("no committed bid %s", shortHex(bidID))
			return
		}
		c, err = s.Params.ResolveBidCohort(b.Cohort, b.Proofs)
	})
	return c, err
}

// committedParams returns the chain's CURRENT committed Params from live app
// state. It is the accessor the coordinator and the startup share selection are
// built on: the genesis app_state is never rewritten by a committed fact, so it
// goes stale at the first repoint and must not be what a release signs from.
func committedParams(app *App) Params {
	var p Params
	app.Read(func(s *State) { p = s.Params })
	return p
}

// statusIdentity resolves the identity /status reports: the cohort the chain is
// CURRENTLY on, and this node's share for it. It is the same resolution the
// /frost/* handlers use (Params.currentCohort -> loadShareForCohort), so a
// repoint the signing path honours cannot leave /status reporting the key the
// process loaded at startup. On failure it returns the refusal; the caller must
// name it rather than fall back to a possibly stale value.
func statusIdentity(params Params, home, myPub string, posIdx int) (Cohort, frostKeyFile, error) {
	c, err := params.currentCohort()
	if err != nil {
		return Cohort{}, frostKeyFile{}, err
	}
	fk, _, err := loadShareForCohort(home, c, myPub, posIdx)
	if err != nil {
		return Cohort{}, frostKeyFile{}, err
	}
	return c, fk, nil
}

// statusBody is the /status payload: the node's transport fields plus the
// identity it is actually signing with. A resolution failure is NAMED rather
// than papered over with a startup value.
func statusBody(params Params, home, myPub string, posIdx int, base map[string]any) map[string]any {
	out := make(map[string]any, len(base)+4)
	for k, v := range base {
		out[k] = v
	}
	c, fk, err := statusIdentity(params, home, myPub, posIdx)
	if err != nil {
		out["identityError"] = err.Error()
		return out
	}
	out["frostCohort"] = c.ID
	out["frostParticipant"] = fk.Participant
	out["groupKey"] = fk.GroupKey
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func mustGetJSON(url string, v any) {
	resp, err := http.Get(url)
	check(err)
	defer resp.Body.Close()
	check(json.NewDecoder(resp.Body).Decode(v))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// runCloser sends this validator's close tx for every open auction that is
// due by its own clock, at most once a second per auction, until the chain
// closes it (ADR 0003 §1). With blocks on demand nothing else would make the
// block that closes an idle lot.
func runCloser(app *App, rpc string, stop <-chan struct{}) {
	cl := &http.Client{Timeout: 2 * time.Second}
	sent := map[string]int64{}
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := time.Now().Unix()
		var due [][2]any
		app.Read(func(s *State) {
			for _, au := range s.Auctions {
				// expiring()/no-sale is deleted (spec §11): a lot now closes
				// on its end alone, and a lock that lapses degrades to a
				// refund rather than to a closed-with-no-sale lot.
				if au.Status == "open" && au.EndAt <= now {
					// name the auction by its stable ROOT id: checkClose
					// resolves it with byRoot, so a later edit cannot orphan
					// an in-flight close (spec §8).
					due = append(due, [2]any{au.RootID, au.EndAt})
				}
			}
		})
		for _, d := range due {
			id, end := d[0].(string), d[1].(int64)
			if sent[id] == now {
				continue
			}
			sent[id] = now
			tx := makeClose(id, end, now)
			resp, err := cl.Get(rpc + "/broadcast_tx_async?tx=0x" + hex.EncodeToString(tx)) // #nosec G107 -- own loopback RPC, hex payload
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
		if len(sent) > 1024 {
			sent = map[string]int64{}
		}
	}
}

// readRoutesGated applies the SAME mesh-peer gate as /joins and /pairs to the
// READ routes on the mesh listener.
//
// WHY THE READS NEED A GATE. /state, /bid, /height, /due and /status were plain
// handlers, safe only because the listener is bound to -mesh-host and the FIPS
// ACL admits peers. Two measurements make that insufficient: the ACL rule
// matches a SOURCE ADDRESS on a flat L3 segment where a direct peer forwards
// transit traffic from non-peer nodes (so an admitted peer can present a roster
// member's address and inherit that member's ports), and the deployment's own
// firewall opens this port to the roster BY DESIGN -- docs/FIPS.md says the
// intended drop-in "opens the listener's port to the other three validators,
// which admits the read routes on that port to those peers as well". /state
// carries the whole committed snapshot and /bid carries a bid's escrow proofs,
// so both are worth more than "the port is closed" assumes.
//
// ONE MECHANISM, NOT TWO. This is deliberately the gate /joins and /pairs
// already use (meshPeerSet): loopback -- the operator, and a single-host run --
// plus the hosts named in -mesh-peers. A transport gate cannot survive address
// spoofing, and the stronger check for the reads is a signed envelope
// (meshenvelope.go); that remains the follow-up. Until then this closes the
// hole for every caller that is not loopback and not a named mesh peer, using
// the repo's existing mechanism rather than inventing a third.
func readRoutesGated(next http.Handler, peers []string) http.Handler {
	allowed := meshPeerSet(peers)
	gated := map[string]bool{
		"/state":  true,
		"/bid":    true,
		"/height": true,
		"/due":    true,
		"/status": true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !gated[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		if !allowed[peerHostKey(remoteHost(r))] {
			log.Printf("refuse %s from %s: not a mesh peer", r.URL.Path, r.RemoteAddr)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "not_a_mesh_peer: the read routes are served to loopback and the mesh peers only",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// joinsHandler serves the pending-join view, and ONLY to the mesh peers.
//
// WHAT THIS SURFACE IS. A read-only operator view over node-local relay state,
// resolved against committed Params. It is not an admission surface: nothing
// here submits anything and nothing here changes state.
//
// WHY IT IS GATED. The FIPS ACL is opened for the joiner BEFORE the ceremony --
// the approval authorises the ceremony and every participant must reach every
// other one -- so between the ACL step and the committed fact the joiner is a
// stranger who can reach this listener. Ungated, that stranger could enumerate
// every OTHER pending request (roster pubkeys and FIPS npubs) and each
// validator's per-approver vote. The gate is the mesh peer list: loopback (a
// single-host node) plus the addresses named in -mesh-peers, which is exactly
// the set that is already a validator. The joiner is refused until it has been
// admitted; after that, this is a validator's own view of its own set.
//
// WHY NOT AN ENVELOPE. meshenvelope.go is the stronger check -- it names a
// validator, not a host -- but no client can produce one until Item 6's CLI
// exists, and the runbook's operator step is a plain curl. On a read-only route
// whose payload is not secret from the validator set, the transport check is
// the right cost; the fact's own validation remains the only admission.
func joinsHandler(view *relayObserverView, params func() Params, peers []string) http.HandlerFunc {
	allowed := meshPeerSet(peers)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
			return
		}
		if !allowed[peerHostKey(remoteHost(r))] {
			log.Printf("refuse /joins from %s: not a mesh peer", r.RemoteAddr)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "joins_not_a_peer: the pending list is served to loopback and the mesh peers only",
			})
			return
		}
		writeJSON(w, http.StatusOK, view.pending(params()))
	}
}

// pairsHandler serves the pending-pairs view (kinds 1457-1459), and ONLY to the
// mesh peers. It mirrors joinsHandler exactly, including the gate and the
// read-only method check: the payload names a counterparty's FIPS and consensus
// public keys, and until the accept the counterparty is not a validator yet.
// Nothing here submits anything and nothing here changes state.
func pairsHandler(view *relayObserverView, peers []string) http.HandlerFunc {
	allowed := meshPeerSet(peers)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
			return
		}
		if !allowed[peerHostKey(remoteHost(r))] {
			log.Printf("refuse /pairs from %s: not a mesh peer", r.RemoteAddr)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "pairs_not_a_peer: the pending pairs are served to loopback and the mesh peers only",
			})
			return
		}
		writeJSON(w, http.StatusOK, view.pendingPairs())
	}
}

// meshPeerSet is the ONE construction of the peer gate: loopback plus every host
// named in -mesh-peers. Both read-only operator views use it, so their gates
// cannot drift apart.
func meshPeerSet(peers []string) map[string]bool {
	allowed := map[string]bool{"loopback": true}
	for _, peer := range peers {
		if host, _, err := net.SplitHostPort(peer); err == nil {
			allowed[peerHostKey(host)] = true
		}
	}
	return allowed
}

// remoteHost is the client's address without its ephemeral port.
func remoteHost(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// peerHostKey normalises a host for the peer comparison: every loopback
// spelling collapses to one key, and the rest is lower-cased and unbracketed.
func peerHostKey(host string) string {
	h := strings.ToLower(strings.Trim(host, "[]"))
	switch h {
	case "127.0.0.1", "::1", "localhost":
		return "loopback"
	}
	return h
}

// committeeSigner is the one method the signing pass needs from the FROST
// coordinator.  Keeping it an interface lets the pass be tested without a live
// four-validator mesh.
type committeeSigner interface {
	Release(req SignReq) (int, releaseResult)
}

// electionRankFor returns this node's 0-based settlement rank within the cohort
// the MOVE belongs to, plus that cohort. The rank is -1 when the node is not a
// member of the cohort, and then the move is not this node's to sign.
//
// The cohort is resolved from committed state PER MOVE, so a cohort that
// arrived after startup changes the election with no restart -- and a node can
// be rank 0 in one cohort and absent from another, which a single chain-level
// roster cannot express.
func electionRankFor(st *State, move dueMove, myPubkey string) (int, Cohort, error) {
	c, err := st.Params.ResolveBidCohort(move.Bid.Cohort, move.Bid.Proofs)
	if err != nil {
		return -1, Cohort{}, err
	}
	// A cohort with NO member list is a BROKEN STATE, not a legacy chain
	// (review FIX C). It is unreachable from any committed fact -- checkMembers
	// refuses an empty roster, Max != len(Members) is refused, and
	// MaterialiseLegacyCohort refuses an empty roster -- but it IS reachable
	// from an unvalidated genesis app_state or a hand-edited snapshot. There
	// the old code silently substituted the chain-level roster captured once at
	// startup, which is stale after a repoint: the move was then signed at a
	// rank belonging to a roster the chain no longer elects on. Refuse by name.
	if len(c.Members) == 0 {
		return -1, Cohort{}, fmt.Errorf("cohort %q carries no member list, so no validator can be elected for it (a cohort with no members is a broken state, not a legacy chain)", c.ID)
	}
	return settlementRank(c.Members, myPubkey), c, nil
}

// signerState is the settlement pass's memory: the (bid, outcome) pairs whose
// kind-1451 is published, a per-move backoff for those the round keeps
// refusing, the verified committee signatures held for execution, and when this
// node first saw each move due (the failover clock). The backoff is what keeps
// a permanently unsettleable legacy escrow from logging once per second.
type signerState struct {
	signed   map[string]bool
	fails    map[string]int
	next     map[string]int64
	sigs     map[string]string
	firstDue map[string]int64
	auction  map[string]string // key -> lot, to tell a window expiry from a prune

	// x is nil when this node only signs (tests, or a node with no mint
	// executor). Then only the first-ranked validator signs, as before.
	x   *execState
	now func() int64
}

func newSignerState() *signerState {
	return &signerState{signed: map[string]bool{}, fails: map[string]int{}, next: map[string]int64{},
		sigs: map[string]string{}, firstDue: map[string]int64{}, auction: map[string]string{}, now: func() int64 { return time.Now().Unix() }}
}

// forget drops every per-move entry once a move is no longer due, so a
// validator running for months does not accumulate one entry per settlement.
func (state *signerState) forget(key string) {
	delete(state.signed, key)
	delete(state.fails, key)
	delete(state.next, key)
	delete(state.sigs, key)
	delete(state.firstDue, key)
	delete(state.auction, key)
	if state.x != nil {
		state.x.forget(key)
	}
}

// signerRetryInSec grows 5s -> 5min with each consecutive refusal of a move, so a
// deterministic refusal costs one log line every five minutes instead of one per second.
func signerRetryInSec(fails int) int64 {
	sec := int64(5)
	for n := 1; n < fails && sec < 300; n++ {
		sec *= 2
	}
	if sec > 300 {
		sec = 300
	}
	return sec
}

// runSettlementSigner is the 1 s settlement pass beside runCloser. It reads the
// committed snapshot and takes the due outcomes. With an executor (ADR 0013)
// every validator runs it: by rank it signs, publishes kind 1451 and carries
// the move out at the mint; nothing is written to the chain. Without one, only
// the first-ranked validator signs and publishes.
//
// It takes NO roster. The election is resolved PER MOVE from the move's own
// cohort (electionRankFor), so a chain-level roster would be a parameter that
// nothing may read: it goes stale at the first repoint and substituting it is
// the exact fault review FIX C removed.
func runSettlementSigner(stop <-chan struct{}, app *App, pub *Publisher, signer committeeSigner, myPubkey string, x *execState) {
	state := newSignerState()
	state.x = x
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		func() {
			// A panic in one pass must not take the validator down.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("settlement pass: recovered from panic: %v", r)
				}
			}()
			settlementTick(app, pub, signer, myPubkey, state)
		}()
	}
}

// settlementTick performs one settlement pass. It makes no mint call itself:
// mint work runs on the executor's workers (settlement_execute.go).
//
// It takes NO roster: the election roster is the MOVE's cohort's, resolved per
// move by electionRankFor. There is deliberately no chain-level fallback for
// that -- a cohort with no member list is a broken state and electionRankFor
// refuses it by name (review FIX C) -- so a roster parameter here would imply a
// fallback that does not exist.
func settlementTick(app *App, pub *Publisher, signer committeeSigner, myPubkey string, state *signerState) {
	if pub == nil {
		return
	}
	height, blockTime, appHash, raw := app.committedSnapshot()
	if height <= 0 || len(raw) == 0 {
		return
	}
	st := newState()
	if json.Unmarshal(raw, st) != nil {
		return
	}
	st.Height, st.Time = height, blockTime
	now := state.now()
	due := map[string]bool{}
	for _, move := range st.dueMoves(now) {
		key := move.Bid.ID + "|" + move.Outcome
		due[key] = true
		// The election roster is the MOVE's cohort's, resolved PER MOVE: a node
		// can be rank 0 in one cohort and absent from another, and a cohort
		// that arrived after startup changes the election with no restart.
		// There is NO chain-level fallback: a cohort with no member list is a
		// broken state and electionRankFor refuses it by name (review FIX C).
		rank, cohort, rerr := electionRankFor(st, move, myPubkey)
		if rerr != nil {
			log.Printf("settlement: %s %s: %v", move.Bid.ID, move.Outcome, rerr)
			continue
		}
		if rank < 0 || (state.x == nil && rank != 0) {
			continue
		}
		if state.firstDue[key] == 0 {
			state.firstDue[key] = now
			state.auction[key] = move.Bid.Auction
		}
		x := state.x
		if x == nil {
			// Sign-only node: publish the 1451 once and stop.
			if !state.signed[key] && state.next[key] <= now {
				settlementSign(st, move, cohort, height, appHash, pub, signer, state, key, now)
			}
			continue
		}
		if x.isDone(key) {
			continue
		}
		// Failover by rank: rank 0 acts at once, rank k once the move has
		// been due for k*settlementFailoverSec.
		if now-state.firstDue[key] < int64(rank)*settlementFailoverSec {
			continue
		}
		// Never start a swap that cannot finish before the locktime: from
		// there on the escrow belongs to the bidder's own refund.
		if !executionDeadlineOK(move.Bid, now) {
			log.Printf("settlement: %s: too close to locktime %d, left to the bidder's own refund", key, move.Bid.Locktime)
			x.count("pastLocktime")
			x.markDone(key, move.Bid.ID, move.Outcome, "past-locktime")
			continue
		}
		// A backup rank first asks the mint whether the move already happened,
		// so a healthy first rank costs the others one check, not a FROST round
		// each. SPENT alone is not "done": the committed outputs must restore
		// with a valid DLEQ, or the move is unresolved and reported.
		if rank > 0 && state.sigs[key] == "" && !x.isCleared(key) {
			if x.ready(key, now) {
				bid, outcome := move.Bid, move.Outcome
				x.run(key, now, func(ctx context.Context) error {
					status, err := x.exec.Check(ctx, st, bid, outcome)
					if err != nil {
						return err
					}
					switch status {
					case escrowCompleted:
						x.count("completedElsewhere")
						x.markDone(key, bid.ID, outcome, "completed-elsewhere")
						return nil
					case escrowElsewhere:
						x.markUnresolved(key, bid.ID, outcome, errors.New("escrow spent but the committed outputs do not restore"))
						return nil
					}
					x.mu.Lock()
					x.cleared[key] = true
					x.mu.Unlock()
					return nil
				})
			}
			continue
		}
		sig := state.sigs[key]
		if sig == "" {
			if state.next[key] > now {
				continue
			}
			var ok bool
			if sig, ok = settlementSign(st, move, cohort, height, appHash, pub, signer, state, key, now); !ok {
				continue
			}
		} else if !state.signed[key] {
			// The signature is held; retry only the relay publish.
			publishCommitteeSignature(st, move, height, appHash, pub, state, key, sig)
		}
		if !x.ready(key, now) {
			continue
		}
		bid, outcome := move.Bid, move.Outcome
		x.run(key, now, func(ctx context.Context) error {
			if err := x.exec.Execute(ctx, st, bid, outcome, sig); err != nil {
				if errors.Is(err, errUnresolved) {
					x.markUnresolved(key, bid.ID, outcome, err)
					return nil
				}
				return err
			}
			x.count("executed")
			log.Printf("settlement: %s %s carried out at the mint (%d sats to %s)", bid.ID, outcome, bid.Amount, move.To)
			x.markDone(key, bid.ID, outcome, "executed")
			return nil
		})
	}
	// A move that is no longer due (past the window, or pruned) is dropped.
	// One that leaves the 7-day window without finishing is counted and
	// logged, not dropped silently: it is now the bidder's own refund.
	for key := range state.firstDue {
		if due[key] {
			continue
		}
		if x := state.x; x != nil && !x.isDone(key) {
			if au := st.Auctions[state.auction[key]]; au != nil && au.Status == "closed" && now-au.ClosedAt > settleWindowSec {
				x.count("expired")
				log.Printf("settlement: EXPIRED %s: not carried out within %d days of close; left to the bidder's own refund", key, settleWindowSec/86400)
			}
		}
		state.forget(key)
	}
}

// settlementSign runs one FROST round for a due move, verifies the aggregate
// covers this node's committed digest AND is a signature under the MOVE'S
// COHORT's key, and publishes the kind-1451 fact. It returns the signature once
// verified; a failed relay publish does not stop the move (the signature is kept
// and the publish is retried next tick).
func settlementSign(st *State, move dueMove, cohort Cohort, height int64, appHash []byte, pub *Publisher, signer committeeSigner, state *signerState, key string, now int64) (string, bool) {
	backoff := func() {
		state.fails[key]++
		state.next[key] = now + signerRetryInSec(state.fails[key])
	}
	// The cohort is named on the request so the coordinator resolves it from
	// LIVE Params rather than signing from a Params captured at startup.
	code, res := signer.Release(SignReq{Bid: move.Bid.ID, Outcome: move.Outcome, Height: height, Cohort: cohort.ID})
	if code != 200 || res.Signature == "" {
		backoff()
		log.Printf("settlement signer: %s %s: %d %s", move.Bid.ID, move.Outcome, code, res.Error)
		return "", false
	}
	_, outs, err := st.settlementOutputs(move.Bid, move.Outcome)
	if err != nil {
		backoff()
		log.Printf("settlement signer: %s %s: %v", move.Bid.ID, move.Outcome, err)
		return "", false
	}
	// The round's message is the one at least three validators computed; it
	// must be THIS node's committed digest, or the published fact would carry
	// a digest its own signature does not cover. Refuse rather than publish an
	// inconsistent fact (a peer with different committed state is a bug, not a
	// reason to sign someone else's message).
	h := sha256Sum(sigAllMessage(move.Bid.Proofs, outs))
	// ...and the aggregate must be a signature under the COHORT's key, not the
	// chain-level one: the genesis file is never rewritten by a committed fact,
	// so after a repoint the chain-level key names a DIFFERENT cohort, and a
	// release signed under it is a release for someone else's escrow.
	if res.GroupKey != "" && groupKeyX(res.GroupKey) != groupKeyX(cohort.GroupKey) {
		backoff()
		log.Printf("settlement signer: %s %s: the round signed under %s, not the cohort's key %s",
			move.Bid.ID, move.Outcome, shortHex(res.GroupKey), shortHex(cohort.GroupKey))
		return "", false
	}
	if !schnorrVerifyHash(h[:], cohort.GroupKey, res.Signature) {
		backoff()
		log.Printf("settlement signer: %s %s: aggregate does not verify under the cohort's key", move.Bid.ID, move.Outcome)
		return "", false
	}
	if !publishCommitteeSignature(st, move, height, appHash, pub, state, key, res.Signature) && state.x == nil {
		// A sign-only node has nothing else to do with the signature: retry
		// the whole round later, as before.
		backoff()
		return "", false
	}
	delete(state.fails, key)
	delete(state.next, key)
	state.sigs[key] = res.Signature
	if state.x != nil {
		state.x.count("signed")
	}
	return res.Signature, true
}

// publishCommitteeSignature publishes kind 1451 for a verified signature and
// records it as published.
func publishCommitteeSignature(st *State, move dueMove, height int64, appHash []byte, pub *Publisher, state *signerState, key, sig string) bool {
	_, outs, err := st.settlementOutputs(move.Bid, move.Outcome)
	if err != nil {
		return false
	}
	inputs := make([]CommitteeSignatureInput, len(move.Bid.Proofs))
	for i, proof := range move.Bid.Proofs {
		inputs[i] = CommitteeSignatureInput{Secret: proof.Secret, C: proof.C}
	}
	outputs := make([]CommitteeSignatureOutput, len(outs))
	for i, out := range outs {
		outputs[i] = CommitteeSignatureOutput{Amount: out.Amount, B: out.B}
	}
	content := CommitteeSignatureContent{
		Schema: CommitteeSignatureSchema, Bid: move.Bid.ID, Auction: move.Bid.Auction,
		Outcome: move.Outcome, Height: height, AppHash: hex.EncodeToString(appHash),
		Digest: committeeSignatureDigest(inputs, outputs), Signature: sig,
		Inputs: inputs, Outputs: outputs,
	}
	if err := pub.PublishCommitteeSignature(context.Background(), content); err != nil {
		log.Printf("settlement signer: publish %s %s: %v", move.Bid.ID, move.Outcome, err)
		return false
	}
	state.signed[key] = true
	return true
}

// startVerdictPublish wires the publish path onto a live validator (spec §9).
// It takes the validator's own verdict key (read from its home), dials the
// relays, and runs the publisher.  The block-hash source is the node's block store: the
// anchor on every verdict is the CometBFT block hash of a COMMITTED block, which
// the ABCI app itself cannot see.  A misconfiguration is logged and disables
// publishing -- it never takes the validator down, because publishing is a
// notification path, not the chain.
//
// It returns the publisher (nil when publishing is off) so the validator's
// /status can serve its transport health: a relay that went away must be
// visible from outside, not inferred from events that stopped appearing.
func startVerdictPublish(app *App, n *node.Node, vk *btcec.PrivateKey, i int, relays []string, commitMax time.Duration, mintOrigin string) *Publisher {
	ctx, cancel := context.WithCancel(context.Background())
	writer, closeRelays, err := DialRelays(ctx, relays)
	if err != nil {
		cancel()
		log.Printf("%s: verdict publish off: %v", validatorLabel(i), err)
		return nil
	}
	pub, err := NewPublisher(PublisherConfig{
		Key: vk, Relay: writer, App: app, MaxInterval: commitMax, MintOrigin: mintOrigin,
		BlockHash: func(height int64) (string, bool) {
			meta := n.BlockStore().LoadBlockMeta(height)
			if meta == nil {
				return "", false
			}
			return meta.BlockID.Hash.String(), true
		},
	})
	if err != nil {
		cancel()
		closeRelays()
		log.Printf("%s: verdict publish off: %v", validatorLabel(i), err)
		return nil
	}
	go pub.Run(ctx, time.Second)
	// Tie the publisher's life to the node: it stops when the process exits.
	go func() {
		n.Wait()
		cancel()
		closeRelays()
	}()
	log.Printf("%s: publishing verdicts and state commitments to %v", validatorLabel(i), relays)
	return pub
}
