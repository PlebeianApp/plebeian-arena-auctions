package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: arena init|node|gateway|keygen|dkg|bootstrap|joinrequest|joinlist|joinpropose|joinapprove|joindigest|joinsign|joinfact|pair-announce|pair-request|pair-accept|pair-resume [flags]")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "init":
		cmdInit(os.Args[2:])
	case "node":
		cmdNode(os.Args[2:])
	case "gateway":
		cmdGateway(os.Args[2:])
	case "dkg":
		cmdDKG(os.Args[2:])
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "bootstrap":
		cmdBootstrap(os.Args[2:])
	case "joinrequest":
		cmdJoinRequest(os.Args[2:])
	case "joinlist":
		cmdJoinList(os.Args[2:])
	case "joinpropose":
		cmdJoinPropose(os.Args[2:])
	case "joinapprove":
		cmdJoinApprove(os.Args[2:])
	case "joindigest":
		cmdJoinDigest(os.Args[2:])
	case "joinsign":
		cmdJoinSign(os.Args[2:])
	case "joinfact":
		cmdJoinFact(os.Args[2:])
	case "pair-announce":
		cmdPairAnnounce(os.Args[2:])
	case "pair-request":
		cmdPairRequest(os.Args[2:])
	case "pair-accept":
		cmdPairAccept(os.Args[2:])
	case "pair-resume":
		cmdPairResume(os.Args[2:])
	default:
		log.Fatal("unknown command")
	}
}

type supervisor struct {
	mu   sync.Mutex
	root string
	bin  string
	logs string
	// n is the width of the chain's COMMITTED validator set. 0 means the
	// caller supplied none (a test, or an older caller), and the supervisor
	// falls back to the legacy four-validator default so a four-validator
	// single-host run is byte-for-byte unchanged.
	n     int
	procs []*exec.Cmd
	want  []bool
	// ids is the stable identity (verdict pubkey) of each slot's roster member,
	// so a live poll can tell an appended member (start slot N) from a re-index
	// (a slot's member changed and must be restarted under the new identity).
	// It is guarded by mu.
	ids []string
	// held marks a slot the OPERATOR stopped through the -demo-controls route. The
	// live widening loop must not undo a deliberate stop, so it leaves a held
	// slot alone until an explicit start clears the mark; a slot that merely
	// crashed (never stopped) is not held and is restarted. Guarded by mu.
	held []bool
	// relays and commitMax are the gateway's per-node flags, kept so a validator
	// restarted through the demo control comes back with the SAME command line
	// (see nodeArgs).
	relays    []string
	commitMax time.Duration
	// meshHost is the address every validator's mesh listener binds to and is
	// reached at, so a restart rebuilds the same -mesh-host the initial start
	// used (see nodeArgs).
	meshHost string
	// meshPeers are the peers' mesh listeners — `<roster pubkey>@<host:port>` or a
	// positional `<host:port>` — that a validator's elected coordinator posts
	// FROST rounds to. Kept for the same reason as meshHost: on a deployed
	// (non-loopback) mesh every node must be told the FIPS addresses, or the
	// coordinator dials a loopback nobody listens on and never publishes a
	// kind-1451.
	meshPeers string
}

// defaultValidatorCount is the width of the legacy single-host layout: the
// four-validator chain every pre-roster genesis and every existing dev run
// uses. It is a DEFAULT, never a cap: a `-validators N` genesis commits N into
// Params.Validators and the supervisor and gateway are sized from that.
const defaultValidatorCount = 4

// count is how many validators this supervisor runs: the committed set's
// width when one was supplied, the legacy four otherwise.
func (s *supervisor) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.countLocked()
}

// countLocked is count for callers that already hold s.mu (startWith/ensure).
func (s *supervisor) countLocked() int {
	if s.n > 0 {
		return s.n
	}
	return defaultValidatorCount
}

// ensure sizes the process table to the set. It is called under s.mu by
// startWith and reconcile; a supervisor built by a test (which never starts a
// process) may leave procs nil, and running/stop treat a nil table as "no such
// slot" rather than indexing it.
func (s *supervisor) ensure() {
	if s.procs == nil {
		n := s.countLocked()
		s.procs = make([]*exec.Cmd, n)
		s.want = make([]bool, n)
		s.held = make([]bool, n)
	}
	// A supervisor built with a table but no intent/held vectors (a test) must
	// not index past them when it starts a slot.
	if len(s.want) != len(s.procs) {
		s.want = make([]bool, len(s.procs))
	}
	if len(s.held) != len(s.procs) {
		s.held = make([]bool, len(s.procs))
	}
}

// nodeArgs builds the argv for validator i (0-based).  It is the ONE place the
// node command line is built, so the gateway's initial start and a demo-control
// restart cannot drift: a restarted validator that lost its -relay flag comes
// back with no relay observer (so no ingest), no verdict publisher, no state
// commitments and no params event -- a second-class node that only p2p-syncs.
func nodeArgs(root string, i int, relays []string, commitMax time.Duration, meshHost, meshPeers string) []string {
	args := []string{"node", "-root", root, "-i", fmt.Sprint(i + 1)}
	for _, relay := range relays {
		args = append(args, "-relay", relay)
	}
	if commitMax > 0 {
		args = append(args, "-commit-max-interval="+commitMax.String())
	}
	// The mesh host is what the node binds its internal HTTP listener to, so a
	// restart must carry it too: a validator that came back on loopback while
	// its peers reach it on the FIPS address would be unreachable.
	if meshHost != "" {
		args = append(args, "-mesh-host", meshHost)
	}
	// The peers' mesh addresses are what the ELECTED coordinator dials for a
	// FROST round.  They must be forwarded for the same reason as mesh-host: a
	// node left on the loopback default cannot reach any peer on a deployed
	// mesh, so no committee signature would ever be published.
	if meshPeers != "" {
		args = append(args, "-mesh-peers", meshPeers)
	}
	return args
}

// argsFor is the argv a start of validator i uses.  Both the initial start and
// the demo-control restart go through here.
func (s *supervisor) argsFor(i int) []string {
	return nodeArgs(s.root, i, s.relays, s.commitMax, s.meshHost, s.meshPeers)
}

func (s *supervisor) start(i int) error {
	return s.startWith(i, s.argsFor(i))
}

// startWith starts validator i with explicit arguments; start(i) builds them via
// argsFor.  It stays a separate entry point for tests.
func (s *supervisor) startWith(i int, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensure()
	if i < 0 || i >= len(s.procs) {
		return fmt.Errorf("validator %d is outside a %d-validator set", i+1, len(s.procs))
	}
	if s.procs[i] != nil {
		return nil
	}
	lf, err := os.OpenFile(filepath.Join(s.logs, fmt.Sprintf("v%d.log", i+1)), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(s.bin, args...)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.procs[i], s.want[i] = cmd, true
	s.held[i] = false
	go func() {
		cmd.Wait()
		lf.Close()
		s.mu.Lock()
		// The slot may have been truncated by a live widening while this
		// process was exiting; indexing past the table would panic.
		if i < len(s.procs) && s.procs[i] == cmd {
			s.procs[i] = nil
		}
		s.mu.Unlock()
	}()
	return nil
}

func (s *supervisor) stop(i int) { s.stopWith(i, false) }

// stopHeld is stop for the -demo-controls route: it remembers that the
// OPERATOR stopped this slot, so the live widening loop does not undo it. The
// plain stop is used by reconcile (a re-indexed slot must come back) and by
// shutdown, neither of which is operator intent.
func (s *supervisor) stopHeld(i int) { s.stopWith(i, true) }

func (s *supervisor) stopWith(i int, byOperator bool) {
	s.mu.Lock()
	if i < 0 || i >= len(s.procs) {
		s.mu.Unlock()
		return
	}
	cmd := s.procs[i]
	s.want[i] = false
	if byOperator {
		s.held[i] = true
	}
	s.mu.Unlock()
	if cmd == nil {
		return
	}
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			s.mu.Lock()
			gone := s.procs[i] != cmd
			s.mu.Unlock()
			if gone {
				close(done)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		cmd.Process.Kill()
		// Wait for the reaper goroutine to clear the slot: a following live
		// widening may truncate the table, and dropping a slot whose process
		// is still exiting would orphan it.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *supervisor) running(i int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i < 0 || i >= len(s.procs) {
		return false
	}
	return s.procs[i] != nil
}

const (
	// livePollInterval is how often a RUNNING gateway re-reads the committed
	// validator set. One second is far below the block time, so a member
	// admitted by a committed fact is running shortly afterwards.
	livePollInterval = time.Second
	// livePollTimeout bounds one committed-state read: a hung node must not
	// stall the poll that keeps every other validator healthy.
	livePollTimeout = 2 * time.Second
)

// validatorIdentity is the stable identity of a roster seat: its verdict
// pubkey. Two polls that name the same member at the same index compare equal,
// so a live widening can tell an append from a re-index.
func validatorIdentity(v ValidatorKey) string {
	if v.Pubkey != "" {
		return strings.ToLower(strings.TrimSpace(v.Pubkey))
	}
	return strings.ToLower(strings.TrimSpace(v.ConsensusPubkey))
}

// committedParams reads the committed Params from the first reachable RUNNING
// validator's /state. It is the live counterpart of gatewayValidatorCount,
// which reads genesis.json once before any process starts.
func (s *supervisor) committedParams() (Params, error) {
	n := s.count()
	urls := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if s.running(i) {
			urls = append(urls, validatorURL(s.meshHost, i)+"/state")
		}
	}
	if len(urls) == 0 {
		return Params{}, fmt.Errorf("no validator running")
	}
	return committedParamsFromLive(urls, livePollTimeout)
}

// widenOnce applies one poll: read the committed Params and reconcile the
// process table. A read failure is returned untouched, so the caller can keep
// every healthy validator running.
func (s *supervisor) widenOnce(read func() (Params, error)) (started, stopped []int, err error) {
	p, err := read()
	if err != nil {
		return nil, nil, err
	}
	if len(p.Validators) == 0 {
		// A legacy chain has no committed roster to derive a width from: keep
		// the startup table rather than shrink to zero.
		return nil, nil, nil
	}
	ids := make([]string, len(p.Validators))
	for i, v := range p.Validators {
		ids[i] = validatorIdentity(v)
	}
	started, stopped = s.reconcile(ids)
	return started, stopped, nil
}

// watchCommitted polls the committed Params until done is closed and applies
// each poll's delta. It is what makes a RUNNING gateway pick up a validator
// admitted after it started: the startup table is the baseline, and every poll
// only ADDS or REMOVES the members the committed roster changed.
func (s *supervisor) watchCommitted(interval time.Duration, done <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			started, stopped, err := s.widenOnce(s.committedParams)
			if err != nil {
				// A failed poll is not evidence the set shrank: keep every
				// healthy validator running and retry on the next tick.
				log.Printf("gateway: cannot read the committed validator set (keeping %d validators running): %v", s.count(), err)
				continue
			}
			for _, i := range stopped {
				log.Printf("gateway: validator %d stopped: the committed roster no longer names it", i+1)
			}
			for _, i := range started {
				log.Printf("gateway: validator %d started: the committed roster now has %d validators", i+1, s.count())
			}
		}
	}
}

// reconcile applies one poll's roster to the process table: it starts slots the
// roster names that are not running, stops slots the roster no longer names (or
// names with a different identity), and leaves every other process untouched.
//
// The set is positional (-i is a roster index), so a slot whose identity moved
// is restarted under the new identity: an addition appends, but a removal in
// the middle re-indexes the seats after it.
func (s *supervisor) reconcile(ids []string) (started, stopped []int) {
	s.mu.Lock()
	s.ensure()
	oldN := len(s.procs)
	oldIDs := append([]string(nil), s.ids...)

	var toStop []int
	for i := 0; i < oldN; i++ {
		if i >= len(ids) {
			if s.procs[i] != nil {
				toStop = append(toStop, i)
			}
			continue
		}
		// An empty identity is a legacy roster member that never bound a
		// consensus key; it cannot be compared, so leave it alone.
		if i < len(oldIDs) && oldIDs[i] != "" && ids[i] != "" && oldIDs[i] != ids[i] && s.procs[i] != nil {
			toStop = append(toStop, i)
		}
	}
	s.mu.Unlock()

	for _, i := range toStop {
		s.stop(i)
		if s.running(i) {
			// A process that will not die stays in the table; do not drop its
			// slot and orphan it. The next poll retries.
			log.Printf("gateway: validator %d did not stop; keeping the %d-validator table", i+1, oldN)
			return started, stopped
		}
		stopped = append(stopped, i)
	}

	s.mu.Lock()
	// Truncate only slots that are dead. count and len(procs) stay equal, so
	// stopSupervisor cannot miss a slot at shutdown.
	for len(s.procs) > len(ids) && s.procs[len(s.procs)-1] == nil {
		s.procs = s.procs[:len(s.procs)-1]
		s.want = s.want[:len(s.want)-1]
		s.held = s.held[:len(s.held)-1]
	}
	if len(s.procs) > len(ids) {
		// A slot that refused to die is still in the table; keep the old width
		// and retry on the next poll rather than orphan it.
		s.mu.Unlock()
		return started, stopped
	}
	if len(s.procs) < len(ids) {
		s.procs = append(s.procs, make([]*exec.Cmd, len(ids)-len(s.procs))...)
		s.want = append(s.want, make([]bool, len(ids)-len(s.want))...)
		s.held = append(s.held, make([]bool, len(ids)-len(s.held))...)
	}
	s.n = len(ids)
	s.ids = append([]string(nil), ids...)
	held := append([]bool(nil), s.held...)
	s.mu.Unlock()

	for i := 0; i < len(ids); i++ {
		if held[i] {
			// The operator stopped this validator from the demo route; the
			// committed roster does not overrule a deliberate stop.
			continue
		}
		if s.running(i) {
			continue
		}
		if err := s.start(i); err != nil {
			log.Printf("gateway: validator %d failed to start: %v", i+1, err)
			continue
		}
		started = append(started, i)
	}
	return started, stopped
}

var client = &http.Client{Timeout: 4 * time.Second}

type chatMsg struct {
	Event
	Received int64 `json:"received"`
}

func cmdGateway(args []string) {
	fs := flag.NewFlagSet("gateway", flag.ExitOnError)
	root := fs.String("root", "run/chain", "chain root")
	static := fs.String("static", "web/dist", "front end dir (dev mode only: a deployed role serves no static UI)")
	addr := fs.String("addr", "127.0.0.1:8080", "listen addr")
	mint := fs.String("mint", "http://127.0.0.1:3338", "mint")
	dev := fs.Bool("dev", false, "DEV ONLY: serve the repository's public UI/probe routes (/api/*, /mint/) and the static UI. A deployed gateway serves none of them and no static files; dev mode is never a deployed role.")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the internal validator mesh listeners are reached at (the node's FIPS address on a deployed node, loopback on a single host)")
	meshPeers := fs.String("mesh-peers", defaultMeshPeers(), "comma-separated mesh listeners of the validator SET: <roster pubkey>@<host:port> (addressed BY IDENTITY) or a bare <host:port> (POSITIONAL: slot i is participant i+1); the FIPS addresses on a deployed node, loopback on a single host, any number of entries")
	demo := fs.Bool("demo-controls", false, "expose the unauthenticated validator stop/start route (dev/demo only, never on a real-sats deployment)")
	commitMaxInterval := fs.Duration("commit-max-interval", StateCommitMaxInterval, "maximum wall-clock gap between state commitments")
	var relays relayURLs
	fs.Var(&relays, "relay", "relay websocket URL clients publish to (repeatable); the relay is the primary transport")
	fs.Parse(args)

	// A malformed peer list must not reach the nodes: they would fall back to
	// per-index loopback defaults silently.
	if _, err := parseMeshPeers(*meshPeers); err != nil {
		log.Fatalf("gateway: %v", err)
	}

	// A deployed gateway is the validator supervisor only: it starts no HTTP
	// listener and registers no route.  Dev mode keeps the public UI/probe
	// surface and therefore needs a loopback bind and mesh host.
	if *dev {
		if err := validateBindAddr(*addr); err != nil {
			log.Fatalf("gateway: %v", err)
		}
		if !isLoopbackAddr(*addr) {
			log.Fatalf("gateway: -dev requires a loopback -addr (got %s): dev mode serves the public UI and is never a deployed role", *addr)
		}
		if !isLoopbackHost(*meshHost) {
			// Dev is a single-host run: the validators' mesh listeners and their
			// CometBFT RPC listeners (which nodeConfig binds to 127.0.0.1) must be
			// reachable from the same host, so a non-loopback -mesh-host would make
			// the dev UI talk to nothing.
			log.Fatalf("gateway: -dev requires a loopback -mesh-host (got %s): dev mode is a single-host run", *meshHost)
		}
		// Same rule for the peers' addresses: dev is one host, so a FIPS peer
		// list here would have the coordinator dial addresses nothing listens on.
		if !meshPeersAreLoopback(*meshPeers) {
			log.Fatalf("gateway: -dev requires a loopback -mesh-peers (got %s): dev mode is a single-host run", *meshPeers)
		}
		log.Printf("gateway: DEV MODE on %s: serving the public /api/* and /mint/ routes and the static UI; this is NOT a deployed role", *addr)
	}

	bin, _ := os.Executable()
	// The supervisor's width is the chain's COMMITTED validator set, read from
	// genesis app_state. It is not a flag: a flag could disagree with the chain
	// being supervised, and every other fan-out on the node is derived from
	// committed state. A legacy genesis with no roster keeps four.
	nVals, ids, err := gatewayValidatorSet(*root)
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}
	sup := &supervisor{root: *root, bin: bin, logs: filepath.Dir(*root), n: nVals, ids: ids, relays: relays, commitMax: *commitMaxInterval, meshHost: *meshHost, meshPeers: *meshPeers}
	for i := 0; i < sup.count(); i++ {
		check(sup.start(i))
	}

	// LIVE WIDENING: the table above is the STARTUP baseline. From here on a
	// poll of the validators' committed Params starts a validator admitted by a
	// membership fact (and stops one the roster drops) with no restart of the
	// gateway. A failed poll only logs: it never stops a healthy validator.
	pollDone := make(chan struct{})
	defer close(pollDone)
	go sup.watchCommitted(livePollInterval, pollDone)

	// A deployed role: supervise the validators and stop them on SIGTERM/SIGINT.
	// There is no HTTP server and no route to register.
	if !*dev {
		log.Printf("gateway: deployed role: supervising validators only (no HTTP listener)")
		stop := make(chan os.Signal, 1)
		signalNotify(stop)
		<-stop
		stopSupervisor(sup)
		return
	}

	publisher := newRelayPublisher(relays)

	// push: "a block was committed" as Server-Sent Events (events.go)
	// the validator long-polls (/height?after=N waits up to 20 s for a block).
	evCl := &http.Client{Timeout: 25 * time.Second}
	hub := newEventHub(func(after int64) (int64, bool) {
		for i := 0; i < sup.count(); i++ {
			if sup.running(i) {
				if h, ok := heightFrom(evCl, validatorURL(*meshHost, i)+fmt.Sprintf("/height?after=%d", after)); ok {
					return h, true
				}
			}
		}
		return 0, false
	})

	// The route table is a pure function of these dependencies (see gateway.go).
	// Dev keeps the retired public surface for the dev UI.
	deps := gatewayDeps{sup: sup, pub: publisher, hub: hub, chat: &chatLog{}, meshHost: *meshHost, static: *static, mint: *mint, demoControls: *demo}
	handler := gatewayMux(deps, true)

	srv := gatewayServer(true, *addr, handler)
	log.Printf("gateway on %s (dev=true)", *addr)
	go func() {
		sigc := make(chan os.Signal, 1)
		signalNotify(sigc)
		<-sigc
		stopSupervisor(sup)
		os.Exit(0)
	}()
	log.Fatal(srv.ListenAndServe())
}

// stopSupervisor stops every validator in the set at once: each may take a few
// seconds to write its shutdown snapshot, and systemd's TimeoutStopSec is 20 s.
func stopSupervisor(sup *supervisor) {
	var wg sync.WaitGroup
	for i := 0; i < sup.count(); i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); sup.stop(i) }(i)
	}
	wg.Wait()
}

// validatorRPC names one validator's CometBFT RPC endpoint for the /api/tx
// fan-out.
type validatorRPC struct {
	Name string
	URL  string
}

// txHash is the CometBFT transaction hash of tx: sha256 over the raw tx bytes,
// uppercase hex.  That is exactly what types.Tx(tx).Hash() reports and what a
// client polls a tx by, so /api/tx can always return a hash even when no
// validator's response carried one.
func txHash(tx []byte) string {
	sum := sha256.Sum256(tx)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// broadcastOutcome is one validator's answer to broadcast_tx_sync.
type broadcastOutcome struct {
	kind    broadcastOutcomeKind
	hash    string
	late    string
	message string
}

type broadcastOutcomeKind int

const (
	// broadcastAccepted: this node INSERTED the tx into its mempool (CheckTx
	// code 0).  A hash may be present.
	broadcastAccepted broadcastOutcomeKind = iota
	// broadcastTerminal: the application rejected the tx; no validator will
	// accept it later.
	broadcastTerminal
	// broadcastTransient: a transport error, an RPC-layer error object (the
	// node may be catching up), or an unreadable answer; the same submit may
	// succeed later.
	broadcastTransient
	// broadcastInFlight: the node answered "tx already exists in cache", which
	// CometBFT returns BEFORE CheckTx runs.  Another submitter has the tx, but
	// this call inserted nothing, so it is NOT success -- and if the holder's
	// CheckTx rejects, the cache entry is removed and the tx is gone.
	broadcastInFlight
)

// broadcastTx submits tx to one validator's CometBFT RPC and classifies the
// answer, mirroring RPCSubmitter's classification so the two transports agree.
func broadcastTx(ctx context.Context, client *http.Client, rpcURL string, tx []byte) broadcastOutcome {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/broadcast_tx_sync?tx=0x%s", rpcURL, hex.EncodeToString(tx)), nil)
	if err != nil {
		return broadcastOutcome{kind: broadcastTransient, message: err.Error()}
	}
	response, err := client.Do(request)
	if err != nil {
		return broadcastOutcome{kind: broadcastTransient, message: err.Error()}
	}
	defer response.Body.Close()

	var rr struct {
		Result *struct {
			Code uint32 `json:"code"`
			Log  string `json:"log"`
			Hash string `json:"hash"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&rr); err != nil {
		return broadcastOutcome{kind: broadcastTransient, message: err.Error()}
	}
	if rr.Error != nil {
		msg := rr.Error.Data
		if msg == "" {
			msg = rr.Error.Message
		}
		// A cache hit is NOT success: CometBFT answers ErrTxInCache from
		// checkTxAsync's cache probe BEFORE CheckTx runs, so this call inserted
		// nothing and the tx is not committed.  Report it as in-flight so a
		// client never reads "already submitted" as "accepted and pollable".
		if strings.Contains(msg, "already exists in cache") {
			return broadcastOutcome{kind: broadcastInFlight, message: msg}
		}
		// Same split as RPCSubmitter: a CheckTx code in the message is the
		// application's answer (terminal), anything else is a readiness or
		// transport refusal the caller may retry.
		if appRejectionCode(msg) != 0 {
			return broadcastOutcome{kind: broadcastTerminal, message: msg}
		}
		return broadcastOutcome{kind: broadcastTransient, message: msg}
	}
	if rr.Result == nil {
		return broadcastOutcome{kind: broadcastTransient, message: "broadcast returned no result"}
	}
	if rr.Result.Code != 0 {
		return broadcastOutcome{kind: broadcastTerminal, message: rr.Result.Log}
	}
	out := broadcastOutcome{kind: broadcastAccepted, hash: rr.Result.Hash}
	if strings.HasPrefix(rr.Result.Log, "late: ") {
		// A late bid: on chain as void, refundable as soon as it lands (ADR
		// 0007).  Since R3 the chain REFUSES an economically late bid in
		// CheckTx instead (code 2, handled as terminal above), so no current
		// validator answers this way -- it is kept because a mixed-version set
		// during the swap still can, and a client must not be told "rejected"
		// about a bid an OLD validator really did commit as void.
		out.late = strings.TrimPrefix(rr.Result.Log, "late: ")
	}
	return out
}

// txPublisher is the relay side of /api/tx: *relayPublisher in production, a
// fake in a test.  Keeping it an interface is what lets submitTx be exercised
// with no relay and no network.
type txPublisher interface {
	Publish(ctx context.Context, event Event) error
}

// submitTx is the /api/tx body, extracted so it is unit-testable.  It publishes
// the event to the relay when one is configured (best effort) and submits the tx
// to EVERY validator's RPC, then reports the HTTP status and the JSON body.
//
// ok:true means "accepted and pollable": at least one validator INSERTED the tx
// into its mempool (CheckTx code 0), and the tx hash is always returned so the
// caller can poll it.  A relay publish on its own is never ok, and a cache hit
// ("tx already exists in cache") is not ok either -- CometBFT answers it before
// CheckTx runs, so nothing was inserted.  With no acceptor, a terminal rejection
// is a 400, a cache hit is a 409 Conflict (distinct and closed, with the hash so
// the client can still poll), and anything else (all transports down, nodes
// catching up) is a 503.
func submitTx(ctx context.Context, client *http.Client, validators []validatorRPC, event Event, tx []byte, publisher txPublisher) (int, map[string]any) {
	hash := txHash(tx)

	// The relay is transport and discovery: every validator's observer picks the
	// event up from there.  A relay failure is logged and ignored -- the direct
	// fan-out below is what decides the answer.
	if publisher != nil {
		if err := publisher.Publish(ctx, event); err != nil {
			log.Printf("relay publish failed: %v", err)
		}
	}

	var (
		accepted    []string
		acceptedRPC string
		late        string
		terminal    string
		terminalVia string
		transient   string
		inFlight    string
	)
	for _, validator := range validators {
		outcome := broadcastTx(ctx, client, validator.URL, tx)
		switch outcome.kind {
		case broadcastAccepted:
			accepted = append(accepted, validator.Name)
			if acceptedRPC == "" {
				acceptedRPC = outcome.hash
			}
			if late == "" {
				late = outcome.late
			}
		case broadcastTerminal:
			if terminal == "" {
				terminal, terminalVia = outcome.message, validator.Name
			}
		case broadcastTransient:
			if transient == "" {
				transient = outcome.message
			}
		case broadcastInFlight:
			if inFlight == "" {
				inFlight = outcome.message
			}
		}
	}

	if len(accepted) > 0 {
		if acceptedRPC != "" {
			hash = acceptedRPC
		}
		out := map[string]any{"ok": true, "hash": hash, "via": strings.Join(accepted, ", ")}
		if late != "" {
			out["late"] = late
		}
		return http.StatusOK, out
	}
	if terminal != "" {
		return http.StatusBadRequest, map[string]any{"ok": false, "error": terminal, "via": terminalVia}
	}
	if inFlight != "" {
		// A cache hit is not success and not a plain retry: another submitter
		// already has the tx.  409 Conflict is a distinct, closed answer, and the
		// hash is returned so the client can poll for the real outcome.
		return http.StatusConflict, map[string]any{"ok": false, "inFlight": true, "error": inFlight, "hash": hash}
	}
	if transient == "" {
		transient = "no validator reachable"
	}
	return http.StatusServiceUnavailable, map[string]any{"ok": false, "error": transient}
}
