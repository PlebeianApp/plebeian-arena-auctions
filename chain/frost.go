package main

// FROST 3-of-4 escrow key. The four validators hold one share each of a key
// made by distributed key generation (no complete private key ever exists).
// Bids are locked to the group key; a release needs a signature that only
// three cooperating validators can produce. The maths is done by the
// arena-frost tool (Zcash Foundation frost-secp256k1-tr), called over stdin.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// A set's size and quorum are COMMITTED DATA on the chain (Params.Validators and
// Params.Threshold), not properties of this binary. These two remain only as the
// legacy fallback for a genesis that predates the roster, and as the default a
// single-host `arena init` uses.
const (
	frostLegacyMax = 4
	frostLegacyMin = 3
)

func frostBin() string {
	if b := os.Getenv("ARENA_FROST"); b != "" {
		return b
	}
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), "arena-frost")
}

// frostCall runs one arena-frost command: JSON in, JSON out. Signing
// commands go to a long-lived "arena-frost serve" process (v0.5.0: no exec
// per call); key generation and any serve failure use a one-shot exec.
func frostCall(cmd string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(cmd, "dkg") && os.Getenv("ARENA_FROST_SERVE") != "0" {
		if raw, err, served := frostServed(cmd, b); served {
			if err != nil {
				return err
			}
			return json.Unmarshal(raw, out)
		}
	}
	return frostExec(cmd, b, out)
}

func frostExec(cmd string, b []byte, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, frostBin(), cmd)
	c.Stdin = bytes.NewReader(b)
	var so, se bytes.Buffer
	c.Stdout, c.Stderr = &so, &se
	runErr := c.Run()
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(so.Bytes(), &e) == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	if runErr != nil {
		return fmt.Errorf("arena-frost %s: %v %s", cmd, runErr, strings.TrimSpace(se.String()))
	}
	return json.Unmarshal(so.Bytes(), out)
}

// frostServer is one "arena-frost serve" process. It is stateless: every
// request carries its own key package and nonces, and nonces live only in the
// validator's memory (frostSessions), never on disk.
type frostServer struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

const frostServers = 4

var (
	frostIdle  = make(chan *frostServer, frostServers)
	frostSlots = make(chan struct{}, frostServers)
)

func startFrostServer() (*frostServer, error) {
	c := exec.Command(frostBin(), "serve")
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	o, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &frostServer{cmd: c, in: in, out: bufio.NewReaderSize(o, 64<<10)}, nil
}

func (f *frostServer) kill() {
	f.in.Close()
	f.cmd.Process.Kill()
	go f.cmd.Wait()
}

// frostServed sends one request to a pooled server. served=false means the
// pool could not be used and the caller should exec instead.
func frostServed(cmd string, in []byte) (raw json.RawMessage, err error, served bool) {
	var f *frostServer
	select {
	case f = <-frostIdle:
	default:
		select {
		case f = <-frostIdle:
		case frostSlots <- struct{}{}:
			if f, err = startFrostServer(); err != nil {
				<-frostSlots
				return nil, nil, false
			}
		}
	}
	line, _ := json.Marshal(map[string]any{"cmd": cmd, "input": json.RawMessage(in)})
	type reply struct {
		b   []byte
		err error
	}
	ch := make(chan reply, 1)
	go func() {
		if _, err := f.in.Write(append(line, '\n')); err != nil {
			ch <- reply{nil, err}
			return
		}
		b, err := f.out.ReadBytes('\n')
		ch <- reply{b, err}
	}()
	var r reply
	select {
	case r = <-ch:
	case <-time.After(10 * time.Second):
		r.err = errors.New("timeout")
	}
	if r.err != nil {
		f.kill()
		<-frostSlots
		return nil, nil, false
	}
	frostIdle <- f
	var res struct {
		OK    json.RawMessage `json:"ok"`
		Error string          `json:"error"`
	}
	if json.Unmarshal(r.b, &res) != nil {
		return nil, errors.New("arena-frost serve: bad reply"), true
	}
	if res.Error != "" {
		return nil, errors.New(res.Error), true
	}
	return res.OK, nil, true
}

type frostKeyFile struct {
	Participant int             `json:"participant"`
	KeyPackage  json.RawMessage `json:"key_package"`
	GroupKey    string          `json:"group_key"`
}

// groupKeyX returns the x-only form of a group key, so two encodings of the same
// point compare equal. The parity byte is not part of the identity the chain
// binds an escrow to, so a 03-prefixed and a 02-prefixed encoding of one point
// are the SAME group and comparing them as strings would invent a mismatch.
func groupKeyX(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	if len(k) == 66 { // compressed: 33 bytes, one of which is the parity byte
		return k[2:]
	}
	return k
}

// cohortKeyDir is where `arena dkg` writes one directory per cohort.
func cohortKeyDir(home string) string {
	return filepath.Join(home, "config", "cohorts")
}

// shareIsForChain refuses a share that is not for THIS chain.
//
// Without this a node can start holding a perfectly valid share for the WRONG
// group, and it only finds out when its signature is rejected — long after the
// ceremony it was supposed to complete. The failure then looks like a signing
// fault rather than a key-selection one.
func shareIsForChain(fk frostKeyFile, params Params, src string) error {
	if params.GroupKey == "" || fk.GroupKey == "" {
		return nil // nothing committed to compare against
	}
	if groupKeyX(fk.GroupKey) != groupKeyX(params.GroupKey) {
		return fmt.Errorf("%s is for group %s but the chain is on %s",
			src, shortHex(fk.GroupKey), shortHex(params.GroupKey))
	}
	return nil
}

// loadValidatorShare loads this node's FROST share for the chain it is about to
// serve, choosing the cohort that THIS chain is on.
//
// TWO layouts exist and both must work:
//
//  1. config/frost_key.json — the single-cohort layout `arena init` writes on one
//     host. The index is positional (participant == i+1).
//  2. config/cohorts/<cohort>/frost_key.json — the distributed layout `arena dkg`
//     writes, one directory per cohort. There is no `participant` field there,
//     because the index is not a property of the file: it is a property of the
//     ROSTER, so it is derived from the node's own identity and the committed
//     Params.
//
// The cohort is selected by GROUP KEY, not by directory name. The directory name
// is an operator's label; the group key is the thing the chain actually binds an
// escrow to, so it is the only safe basis for the choice. Selecting by name would
// let a rename silently change which key a node signs with.
//
// It returns the share and the path it came from, so startup can say WHERE the
// key it is about to sign with was found.
func loadValidatorShare(home string, params Params, myPub string, posIdx int) (frostKeyFile, string, error) {
	legacy := filepath.Join(home, "config", "frost_key.json")
	if kb, err := os.ReadFile(legacy); err == nil {
		var fk frostKeyFile
		if err := json.Unmarshal(kb, &fk); err != nil {
			return frostKeyFile{}, "", fmt.Errorf("%s is not valid JSON: %w", legacy, err)
		}
		if fk.Participant != posIdx+1 {
			return frostKeyFile{}, "", fmt.Errorf("%s belongs to another validator (it is participant %d, this node is %d)", legacy, fk.Participant, posIdx+1)
		}
		if err := shareIsForChain(fk, params, legacy); err != nil {
			return frostKeyFile{}, "", err
		}
		return fk, legacy, nil
	}

	dir := cohortKeyDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return frostKeyFile{}, "", fmt.Errorf("no FROST share found: neither %s nor any %s/<cohort>/frost_key.json exists (run `arena init` on one host, or `arena dkg` to pair machines)", legacy, dir)
	}

	// Index from the ROSTER, not from the file or the directory name. The roster
	// is committed Params, which is the identity root the mesh cannot forge.
	idx, inRoster := validatorIndexFor(params, myPub)

	var seen []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), "frost_key.json")
		kb, err := os.ReadFile(path)
		if err != nil {
			continue // a cohort directory with no key yet is not an error
		}
		var fk frostKeyFile
		if err := json.Unmarshal(kb, &fk); err != nil {
			return frostKeyFile{}, "", fmt.Errorf("%s is not valid JSON: %w", path, err)
		}
		if groupKeyX(fk.GroupKey) != groupKeyX(params.GroupKey) {
			seen = append(seen, fmt.Sprintf("%s (group %s)", e.Name(), shortHex(fk.GroupKey)))
			continue
		}
		if !inRoster {
			return frostKeyFile{}, "", fmt.Errorf("cohort %q is the chain's cohort, but this node's identity %s is not in the committed roster — it cannot sign for a set it is not a member of", e.Name(), shortHex(myPub))
		}
		fk.Participant = idx
		return fk, path, nil
	}

	if len(seen) == 0 {
		return frostKeyFile{}, "", fmt.Errorf("no cohort under %s holds a FROST key", dir)
	}
	return frostKeyFile{}, "", fmt.Errorf("no cohort key matches the chain's group key %s; the cohorts present are: %s",
		shortHex(params.GroupKey), strings.Join(seen, ", "))
}

// frostDKG runs the three-round key ceremony for four participants. Each
// participant's secret packages stay with that participant's step; round-2
// packages go only to their recipient.
func frostDKG(n, min int) (keys []json.RawMessage, pkp json.RawMessage, groupKey string, err error) {
	type r1out struct {
		Secret  json.RawMessage `json:"secret"`
		Package json.RawMessage `json:"package"`
	}
	secrets1 := make([]json.RawMessage, n)
	round1 := map[string]json.RawMessage{}
	for i := 1; i <= n; i++ {
		var o r1out
		if err = frostCall("dkg1", map[string]int{"id": i, "max": n, "min": min}, &o); err != nil {
			return
		}
		secrets1[i-1], round1[strconv.Itoa(i)] = o.Secret, o.Package
	}
	others := func(i int, m map[string]json.RawMessage) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		for k, v := range m {
			if k != strconv.Itoa(i) {
				out[k] = v
			}
		}
		return out
	}
	secrets2 := make([]json.RawMessage, n)
	inbox := make([]map[string]json.RawMessage, n)
	for i := range inbox {
		inbox[i] = map[string]json.RawMessage{}
	}
	for i := 1; i <= n; i++ {
		var o struct {
			Secret json.RawMessage            `json:"secret"`
			Round2 map[string]json.RawMessage `json:"round2"`
		}
		if err = frostCall("dkg2", map[string]any{"secret": secrets1[i-1], "round1": others(i, round1)}, &o); err != nil {
			return
		}
		secrets2[i-1] = o.Secret
		for to, p := range o.Round2 {
			// `recip`, NOT `n`: the outer n is this ceremony's set size, and
			// shadowing it here would compare a recipient against itself.
			recip, _ := strconv.Atoi(to)
			if recip < 1 || recip > n || recip == i {
				return nil, nil, "", errors.New("dkg: bad recipient")
			}
			inbox[recip-1][strconv.Itoa(i)] = p
		}
	}
	keys = make([]json.RawMessage, n)
	for i := 1; i <= n; i++ {
		var o struct {
			KeyPackage json.RawMessage `json:"key_package"`
			PKP        json.RawMessage `json:"public_key_package"`
			GroupKey   string          `json:"group_key"`
		}
		if err = frostCall("dkg3", map[string]any{"secret": secrets2[i-1], "round1": others(i, round1), "round2": inbox[i-1]}, &o); err != nil {
			return
		}
		if groupKey != "" && o.GroupKey != groupKey {
			return nil, nil, "", errors.New("dkg: participants disagree on the group key")
		}
		keys[i-1], pkp, groupKey = o.KeyPackage, o.PKP, o.GroupKey
	}
	return
}

// frostSessions holds this validator's one-time signing nonces between the
// two rounds. A nonce is used at most once and expires after a minute.
type frostSession struct {
	nonces json.RawMessage
	hash   string
	bid    string
	exp    time.Time
}

// maxSessionsPerRelease stops one escrow's owner filling the session table
// and locking everyone else out (threat model F8).
const maxSessionsPerRelease = 4

type frostSessions struct {
	mu sync.Mutex
	m  map[string]frostSession
}

func (s *frostSessions) put(nonces json.RawMessage, hash, bid string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.m {
		if now.After(v.exp) {
			delete(s.m, k)
		}
	}
	if len(s.m) >= 256 {
		return "", errors.New("too many open signing sessions")
	}
	per := 0
	for _, v := range s.m {
		if v.bid == bid {
			per++
		}
	}
	if per >= maxSessionsPerRelease {
		return "", errors.New("too many open signing sessions for this escrow")
	}
	s.m[id] = frostSession{nonces: nonces, hash: hash, bid: bid, exp: now.Add(time.Minute)}
	return id, nil
}

// take removes and returns a session: its nonces can never be used again.
func (s *frostSessions) take(id string) (frostSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	delete(s.m, id)
	if ok && time.Now().After(v.exp) {
		return v, false
	}
	return v, ok
}

// signingPackageMessage reads the message a signing package commits to.
func signingPackageMessage(sp json.RawMessage) (string, error) {
	var p struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(sp, &p); err != nil || p.Message == "" {
		return "", errors.New("bad signing package")
	}
	return strings.ToLower(p.Message), nil
}

// releaseCoordinator runs a FROST signing round for the elected validator
// node. It holds no key material: it only relays commitments and shares, then
// aggregates them into one BIP-340 signature with the public key package from
// genesis.
type releaseCoordinator struct {
	pkp      json.RawMessage
	groupKey string
	post     func(i int, path string, body any, out any) (int, error)
	params   Params // genesis app state: the roster the election reads, and the keyset
	// id is this node's OWN participant index (1-based) and sk signs its round
	// messages.  Both are set by the caller after loadCoordinator: without them
	// the coordinator cannot produce a signed envelope, and a peer would refuse
	// its requests (meshenvelope.go, issue A1).
	id     int
	sk     *btcec.PrivateKey
	peers  []string
	client *http.Client
}

func loadCoordinator(root string, post func(int, string, any, any) (int, error)) (*releaseCoordinator, error) {
	b, err := os.ReadFile(filepath.Join(homeOf(root, 0), "config", "genesis.json"))
	if err != nil {
		return nil, err
	}
	var g struct {
		AppState Params `json:"app_state"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, err
	}
	if g.AppState.GroupKey == "" || len(g.AppState.FrostPublic) == 0 {
		return nil, errors.New("genesis has no FROST group key: re-run arena init")
	}
	return &releaseCoordinator{pkp: g.AppState.FrostPublic, groupKey: g.AppState.GroupKey, post: post, params: g.AppState}, nil
}

type releaseResult struct {
	Signature string              `json:"signature,omitempty"`
	GroupKey  string              `json:"groupKey"`
	Cosigners []string            `json:"cosigners"`
	Refusals  []map[string]string `json:"refusals"`
	Error     string              `json:"error,omitempty"`
}

// release runs FROST signing for one escrow release. All four validators
// are asked to commit; the three that agree on the same message (the one at
// least three of them computed) sign. If a chosen signer fails in round 2,
// a whole new round runs without it: nonces are never reused (each session
// is deleted when taken), so a retry always means fresh commitments.
// Release marshals a SignReq and runs one FROST signing round.  It is the
// node-side entry point: the coordinator lives inside the elected validator.
func (rc *releaseCoordinator) Release(req SignReq) (int, releaseResult) {
	b, _ := json.Marshal(req)
	return rc.release(b)
}

func (rc *releaseCoordinator) release(req json.RawMessage) (int, releaseResult) {
	res := releaseResult{GroupKey: rc.groupKey, Cosigners: []string{}, Refusals: []map[string]string{}}
	exclude := map[int]bool{}
	// How many validators may be dropped and still reach the quorum. Derived, so
	// a larger set tolerates proportionally more refusals instead of being capped
	// by a number the binary was built with.
	maxRetries := rc.groupMax()
	if m, err := rc.groupMin(); err == nil {
		maxRetries = rc.groupMax() - m
	}
	var code int
	for attempt := 0; attempt < 2; attempt++ {
		var failed []int
		code, failed = rc.round(req, exclude, &res)
		if code == 200 || len(failed) == 0 {
			return code, res
		}
		for _, f := range failed {
			exclude[f] = true
		}
		if len(exclude) > maxRetries {
			break
		}
		res.Cosigners, res.Error = []string{}, ""
	}
	return code, res
}

type frostCommit struct {
	Validator   string          `json:"validator"`
	Participant int             `json:"participant"`
	Session     string          `json:"session"`
	Message     string          `json:"message"`
	Commitments json.RawMessage `json:"commitments"`
	Error       string          `json:"error"`
}

// pickSigners returns the first `min` commitments that all carry the same release
// message, where at least `min` validators produced that message. `min` is the
// chain's declared quorum, passed in rather than read from a constant, so the same
// code serves a 2-of-2 and a 7-of-9.
func pickSigners(commits []frostCommit, min int) ([]frostCommit, string) {
	count := map[string]int{}
	for _, c := range commits {
		if c.Error == "" {
			count[c.Message]++
		}
	}
	var msg string
	for m, n := range count {
		if n >= min {
			msg = m
		}
	}
	if msg == "" {
		return nil, ""
	}
	var chosen []frostCommit
	for _, c := range commits {
		if c.Error == "" && c.Message == msg && len(chosen) < min {
			chosen = append(chosen, c)
		}
	}
	return chosen, msg
}

// postSigned sends one signed round request. It wraps the injected poster so
// every outgoing /frost/* message carries an envelope naming THIS validator
// (meshenvelope.go, issue A1). If the coordinator has no signing identity this
// fails closed: an unsigned round message would be refused by the peer anyway,
// and silently falling back would hide a misconfiguration.
func (rc *releaseCoordinator) postSigned(i int, path string, body any, out any, session string) (int, error) {
	if rc.sk == nil || rc.id <= 0 {
		return 0, errors.New("mesh envelope: this coordinator has no signing identity")
	}
	if rc.peers == nil || i < 0 || i >= len(rc.peers) {
		return 0, fmt.Errorf("mesh envelope: no mesh address for peer %d", i+1)
	}
	cl := rc.client
	if cl == nil {
		cl = &http.Client{Timeout: 4 * time.Second}
	}
	return sendMeshRequest(cl, "http://"+rc.peers[i]+path, path, rc.sk, rc.id, session, body, out, time.Now())
}

// validatorNames produces the roster's display names for a set of ANY size. The
// committed Params carries these, so a chain's roster is self-describing rather
// than relying on a four-element table compiled into the binary.
func validatorNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("Validator %d", i+1)
	}
	return out
}

// validatorLabel names a participant for a human reading a refusal. The roster
// carries names for chains that have them; the fallback is by index, so a set of
// any size still produces a readable message instead of indexing off the end of a
// four-element table.
func validatorLabel(i int) string {
	if i >= 0 && i < len(names) {
		return names[i]
	}
	return fmt.Sprintf("Validator %d", i+1)
}

// groupMax is how many validators THIS chain declares. It is read from the
// committed roster, never compiled in: a set has to be extensible past four, and
// any count baked into the binary would cap it at whatever the binary was built
// for.
func (rc *releaseCoordinator) groupMax() int {
	if n := len(rc.params.Validators); n > 0 {
		return n
	}
	return frostLegacyMax
}

// groupMin is the quorum the chain declares.
//
// It REFUSES rather than guessing when the chain declares none. A quorum is the
// one number that decides how many validators have to collude, so inventing a
// default here would silently weaken every escrow the node signs for — the exact
// failure this constant existed to prevent, arriving by a different door.
func (rc *releaseCoordinator) groupMin() (int, error) {
	m := rc.params.Threshold
	if m <= 0 {
		return 0, fmt.Errorf("the chain declares no threshold, so this node cannot know how many shares a release needs (roster of %d)", rc.groupMax())
	}
	if m > rc.groupMax() {
		return 0, fmt.Errorf("the chain declares threshold %d for a roster of only %d", m, rc.groupMax())
	}
	return m, nil
}

// round is one commit + sign round. failed lists validators (0-based) whose
// round-2 share failed, so the caller can retry without them.
func (rc *releaseCoordinator) round(req json.RawMessage, exclude map[int]bool, res *releaseResult) (int, []int) {
	n := rc.groupMax()
	thresh, err := rc.groupMin()
	if err != nil {
		res.Error = err.Error()
		return 409, nil
	}
	commits := make([]frostCommit, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		if exclude[i] {
			commits[i] = frostCommit{Validator: validatorLabel(i), Error: "left out after a failed share"}
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := frostCommit{Validator: validatorLabel(i)}
			code, err := rc.postSigned(i, "/frost/commit", req, &c, "")
			if err != nil {
				c.Error = "offline"
			} else if code != 200 && c.Error == "" {
				c.Error = fmt.Sprintf("http %d", code)
			}
			if c.Error == "" && c.Participant != i+1 {
				c.Error = "wrong participant"
			}
			commits[i] = c
		}(i)
	}
	wg.Wait()
	var reasons []string
	res.Refusals = res.Refusals[:0]
	for _, c := range commits {
		if c.Error != "" {
			res.Refusals = append(res.Refusals, map[string]string{"validator": c.Validator, "error": c.Error})
			reasons = append(reasons, c.Validator+": "+c.Error)
		}
	}
	chosen, msg := pickSigners(commits, thresh)
	if len(chosen) < thresh {
		nok := 0
		for _, c := range commits {
			if c.Error == "" {
				nok++
			}
		}
		if nok >= thresh {
			reasons = append(reasons, "validators computed different release messages")
		}
		res.Error = fmt.Sprintf("only %d of %d validators agreed: %s", len(chosen), n, strings.Join(reasons, "; "))
		return 409, nil
	}
	cm := map[string]json.RawMessage{}
	for _, c := range chosen {
		cm[strconv.Itoa(c.Participant)] = c.Commitments
	}
	var sp struct {
		SigningPackage json.RawMessage `json:"signing_package"`
	}
	if err := frostCall("package", map[string]any{"commitments": cm, "message": msg}, &sp); err != nil {
		res.Error = "could not build signing package: " + err.Error()
		return 500, nil
	}
	shares := map[string]json.RawMessage{}
	var smu sync.Mutex
	var failed []string
	var failedIdx []int
	for _, c := range chosen {
		wg.Add(1)
		go func(c frostCommit) {
			defer wg.Done()
			var o struct {
				Share json.RawMessage `json:"share"`
				Error string          `json:"error"`
			}
			code, err := rc.postSigned(c.Participant-1, "/frost/sign", map[string]any{"session": c.Session, "signing_package": sp.SigningPackage}, &o, c.Session)
			smu.Lock()
			defer smu.Unlock()
			if err != nil || code != 200 || len(o.Share) == 0 {
				failed = append(failed, fmt.Sprintf("%s: %s", c.Validator, firstNonEmpty(o.Error, "no share")))
				failedIdx = append(failedIdx, c.Participant-1)
				return
			}
			shares[strconv.Itoa(c.Participant)] = o.Share
		}(c)
	}
	wg.Wait()
	if len(failed) > 0 {
		res.Error = "signing round failed: " + strings.Join(failed, "; ")
		return 502, failedIdx
	}
	var agg struct {
		Signature string `json:"signature"`
		GroupKey  string `json:"group_key"`
	}
	if err := frostCall("aggregate", map[string]any{"signing_package": sp.SigningPackage, "shares": shares, "public_key_package": rc.pkp}, &agg); err != nil {
		res.Error = "aggregate failed: " + err.Error()
		return 502, nil
	}
	// Independent check in Go before anything reaches the mint.
	h, _ := hex.DecodeString(msg)
	if agg.GroupKey != rc.groupKey || !schnorrVerifyHash(h, rc.groupKey, agg.Signature) {
		res.Error = "aggregated signature does not verify"
		return 502, nil
	}
	for _, c := range chosen {
		res.Cosigners = append(res.Cosigners, c.Validator)
	}
	res.Signature = agg.Signature
	return 200, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
