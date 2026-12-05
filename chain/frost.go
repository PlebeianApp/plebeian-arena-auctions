package main

// FROST M-of-N escrow key (3-of-4 by default). The validators hold one share
// each of a key made by distributed key generation (no complete private key
// ever exists). Bids are locked to the group key; a release needs a signature
// that only M cooperating validators can produce. The maths is done by the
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
// legacy fallback for a genesis that PREDATES the roster (app.go:278-289, the
// only consumer): such a genesis has no members and no other source for a size
// or a quorum, and the legacy layout was four. They are not a cap on a chain
// with a roster -- `arena init -validators N` writes N members and a cohort
// whose Max is len(Members), and every runtime path reads that.
const (
	frostLegacyMax = 4
	frostLegacyMin = 3
)

// frostMax is the FROST tool's ceiling: frost/src/main.rs:67-68 refuses a DKG
// ceremony with `max > 16` ("bad threshold"). 16 share holders is a property of
// the signing tool, not of this chain; passing it requires changing that tool.
const frostMax = 16

// validValidatorCount refuses a set the FROST tool cannot form, before any
// caller wipes a chain root: at least 2 (a set of one holds no threshold) and at
// most frostMax share holders.
func validValidatorCount(n int) error {
	if n < 2 {
		return fmt.Errorf("-validators must be at least 2 (a set of one holds no threshold), got %d", n)
	}
	if n > frostMax {
		return fmt.Errorf("-validators %d exceeds the FROST ceiling of %d share holders (frost/src/main.rs:67-68)", n, frostMax)
	}
	return nil
}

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

// frostServers is the size of this node's pool of long-lived "arena-frost
// serve" processes, and frostSlots bounds how many of them may run at once. It
// is a CONCURRENCY limit, not a validator count: a 16-validator set issues the
// same one local signing call per release round per node, and calls above the
// pool size queue on frostSlots rather than mis-sign. It is left at the
// four-process single-host default; deriving it from the set would spawn up to
// 16 service processes per node for throughput, not correctness.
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

// shareIsForGroup refuses a share that is not for the given group.
//
// Without this a node can start holding a perfectly valid share for the WRONG
// group, and it only finds out when its signature is rejected — long after the
// ceremony it was supposed to complete. The failure then looks like a signing
// fault rather than a key-selection one.
func shareIsForGroup(fk frostKeyFile, groupKey, src string) error {
	if groupKey == "" || fk.GroupKey == "" {
		return nil // nothing committed to compare against
	}
	if groupKeyX(fk.GroupKey) != groupKeyX(groupKey) {
		return fmt.Errorf("%s is for group %s but the chain is on %s",
			src, shortHex(fk.GroupKey), shortHex(groupKey))
	}
	return nil
}

// shareIsForChain refuses a share that is not for THIS chain's committed key.
func shareIsForChain(fk frostKeyFile, params Params, src string) error {
	return shareIsForGroup(fk, params.GroupKey, src)
}

// loadValidatorShare loads this node's FROST share for the chain's committed
// key. It is the STARTUP convenience wrapper around loadShareForGroup; the
// handlers load a share per COHORT (loadShareForCohort) so a share written by
// `arena dkg` after the process started is picked up with no restart.
func loadValidatorShare(home string, params Params, myPub string, posIdx int) (frostKeyFile, string, error) {
	return loadShareForGroup(home, params.GroupKey, params.Validators, myPub, posIdx)
}

// loadShareForCohort loads this node's FROST share for ONE cohort: a share
// whose group key is the cohort's, with the participant index derived from the
// cohort's roster. It is called per release, not once at startup.
func loadShareForCohort(home string, c Cohort, myPub string, posIdx int) (frostKeyFile, string, error) {
	return loadShareForGroup(home, c.GroupKey, c.Members, myPub, posIdx)
}

// startupShare decides what a node needs BEFORE it has committed anything.
//
// A node that IS a member of the cohort the chain is on must hold its share, or
// it cannot sign and the failure belongs at startup where an operator sees it.
//
// A node that is NOT a member must not be refused: a validator admitted to a
// LATER cohort holds shares for that cohort only (its share of the new group,
// written by `arena dkg` under config/cohorts/<cohort>/), and the shares of the
// cohort it is joining never belonged to it. Fatalling here made a live
// addition impossible -- the joining node could not start, so it could not
// block-sync and could not replay the very fact that admits it. required=false
// says "start as a full node"; the /frost/* handlers resolve a share per cohort
// per request, so the node signs as soon as its cohort is committed, with no
// restart.
func startupShare(home string, c Cohort, myPub string, posIdx int) (fk frostKeyFile, src string, required bool, err error) {
	member := false
	for _, m := range c.Members {
		if strings.EqualFold(m.Pubkey, myPub) {
			member = true
			break
		}
	}
	if !member {
		return frostKeyFile{}, "", false, nil
	}
	fk, src, err = loadShareForCohort(home, c, myPub, posIdx)
	return fk, src, true, err
}

// loadShareForGroup selects this node's FROST share for a given group key and
// roster.
//
// TWO layouts exist and both must work:
//
//  1. config/frost_key.json — the single-cohort layout `arena init` writes on one
//     host. The index is positional (participant == i+1).
//  2. config/cohorts/<cohort>/frost_key.json — the distributed layout `arena dkg`
//     writes, one directory per cohort. There is no `participant` field there,
//     because the index is not a property of the file: it is a property of the
//     ROSTER, so it is derived from the node's own identity and the roster.
//
// The group is selected by GROUP KEY, not by directory name. The directory name
// is an operator's label; the group key is the thing the chain actually binds an
// escrow to, so it is the only safe basis for the choice. Selecting by name would
// let a rename silently change which key a node signs with.
//
// THE COHORT DIRECTORY IS TRIED FIRST AND THE LEGACY FILE IS THE FALLBACK, never
// a shadow. This ordering is load-bearing. Every validator `arena init` created
// has a config/frost_key.json for the GENESIS key; once a membership fact
// repoints the chain to a new cohort, that file matches nothing this node is
// asked for. The old code returned on the legacy mismatch BEFORE reading
// config/cohorts/, so the node could not start and every /frost/commit and
// /frost/sign for the new cohort answered 500 -- the new cohort could never
// sign, for anyone. A file that does not match is a reason to KEEP LOOKING, and
// to say what was found if nothing matches.
//
// It returns the share and the path it came from, so a caller can say WHERE the
// key it is about to sign with was found.
func loadShareForGroup(home, groupKey string, roster []ValidatorKey, myPub string, posIdx int) (frostKeyFile, string, error) {
	legacy := filepath.Join(home, "config", "frost_key.json")
	dir := cohortKeyDir(home)

	fk, src, cohortsPresent, cerr := scanCohortShares(dir, groupKey, roster, myPub)
	if cerr == nil {
		return fk, src, nil
	}
	lfk, lsrc, legacyPresent, lerr := loadLegacyShare(legacy, groupKey, posIdx)
	if lerr == nil {
		return lfk, lsrc, nil
	}

	// Nothing matched. Say WHERE we looked and WHAT was found: the operator has
	// to know which of the two commands they were meant to run, and which file
	// was found but did not match.
	switch {
	case !legacyPresent && !cohortsPresent:
		return frostKeyFile{}, "", fmt.Errorf("no FROST share found: neither %s nor any %s/<cohort>/frost_key.json exists (run `arena init` on one host, or `arena dkg` to pair machines)", legacy, dir)
	case !legacyPresent:
		return frostKeyFile{}, "", cerr
	default:
		return frostKeyFile{}, "", fmt.Errorf("%v; %v", lerr, cerr)
	}
}

// loadLegacyShare reads the single-cohort layout. present reports whether the
// file exists at all, so a caller can tell "no legacy file" from "a legacy file
// that does not match the requested group" -- the second is a reason to fall
// through, the first is not.
func loadLegacyShare(legacy, groupKey string, posIdx int) (fk frostKeyFile, src string, present bool, err error) {
	kb, rerr := os.ReadFile(legacy)
	if rerr != nil {
		return frostKeyFile{}, "", false, rerr
	}
	if err := json.Unmarshal(kb, &fk); err != nil {
		return frostKeyFile{}, "", true, fmt.Errorf("%s is not valid JSON: %w", legacy, err)
	}
	if fk.Participant != posIdx+1 {
		return frostKeyFile{}, "", true, fmt.Errorf("%s belongs to another validator (it is participant %d, this node is %d)", legacy, fk.Participant, posIdx+1)
	}
	if err := shareIsForGroup(fk, groupKey, legacy); err != nil {
		return frostKeyFile{}, "", true, err
	}
	return fk, legacy, true, nil
}

// scanCohortShares reads the distributed layout, one directory per cohort, and
// returns this node's share of the requested group. cohortsPresent reports
// whether the directory held any cohort directory at all, so the caller's
// "nothing anywhere" message can name both layouts.
func scanCohortShares(dir, groupKey string, roster []ValidatorKey, myPub string) (fk frostKeyFile, src string, cohortsPresent bool, err error) {
	entries, rerr := os.ReadDir(dir)
	if rerr == nil {
		for _, e := range entries {
			if e.IsDir() {
				cohortsPresent = true
				break
			}
		}
	}
	if rerr != nil || !cohortsPresent {
		return frostKeyFile{}, "", false, fmt.Errorf("no cohort under %s holds a FROST key", dir)
	}

	// Index from the ROSTER, not from the file or the directory name. The roster
	// is committed Params, which is the identity root the mesh cannot forge.
	idx, inRoster := validatorIndexIn(roster, myPub)

	// reasons collects every candidate this scan REJECTED, and why. A file that
	// does not match is a reason to KEEP LOOKING, never a reason to stop: one
	// unreadable sibling must not hide a good share in a later directory.
	var reasons []string
	// misaddressed remembers a share that belongs to ANOTHER node. It is NOT
	// returned immediately: a later cohort directory may still hold OUR share,
	// and stopping at the first misplaced file would hide it — the same defect
	// the reasons list exists to fix. Reported only if nothing matched.
	var misaddressed error
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), "frost_key.json")
		// Lstat, never ReadFile-and-hope: os.ReadFile FOLLOWS a file symlink, so
		// a symlinked frost_key.json would read a key record from OUTSIDE the
		// tree. A symlinked DIRECTORY is already skipped above (a symlink is not
		// e.IsDir(), and `..` cannot come out of os.ReadDir). A regular file is
		// the only thing this loader accepts.
		fi, lerr := os.Lstat(path)
		if lerr != nil {
			continue // a cohort directory with no key yet is not an error
		}
		if !fi.Mode().IsRegular() {
			reasons = append(reasons, fmt.Sprintf("%s is not a regular file (mode %s), so it was not read", path, fi.Mode()))
			continue
		}
		kb, err := os.ReadFile(path)
		if err != nil {
			continue // unreadable is not a match either; keep looking
		}
		var fk frostKeyFile
		if err := json.Unmarshal(kb, &fk); err != nil {
			// COLLECT AND CONTINUE. os.ReadDir returns entries SORTED, so
			// returning here made a corrupt EARLIER-sorting cohort directory
			// abort the whole scan and hide a good share in a later one -- and
			// with no matching legacy file the node then log.Fatalf'd at startup
			// and answered 500 on /frost/*, the exact symptom the
			// cohort-primary ordering exists to remove. A half-written
			// frost_key.json from an interrupted `arena dkg` is the field case.
			reasons = append(reasons, fmt.Sprintf("%s is not valid JSON: %v", path, err))
			continue
		}
		if groupKeyX(fk.GroupKey) != groupKeyX(groupKey) {
			reasons = append(reasons, fmt.Sprintf("%s (group %s)", e.Name(), shortHex(fk.GroupKey)))
			continue
		}
		if !inRoster {
			return frostKeyFile{}, "", true, fmt.Errorf("cohort %q is the chain's cohort, but this node's identity %s is not in the committed roster — it cannot sign for a set it is not a member of", e.Name(), shortHex(myPub))
		}
		// The file's OWN participant, when it declares one, must agree with the
		// roster. `arena dkg` writes no participant field -- the index is a
		// property of the roster -- so 0 means "not declared". A file that names
		// a DIFFERENT participant is a share for another node: this refuses it
		// by name rather than stamping the roster index over it, exactly as the
		// legacy path does. The roster stays the authority for where the share
		// is EXPECTED; the file is checked against it, never rewritten.
		//
		// It is remembered and the scan CONTINUES, not returned: keeping looking
		// is the whole point of the reasons list above.
		if fk.Participant != 0 && fk.Participant != idx {
			misaddressed = fmt.Errorf("%s belongs to another validator (it declares participant %d, this node is %d in the cohort roster)", path, fk.Participant, idx)
			continue
		}
		fk.Participant = idx
		return fk, path, true, nil
	}
	if misaddressed != nil {
		return frostKeyFile{}, "", true, misaddressed
	}

	if len(reasons) == 0 {
		return frostKeyFile{}, "", true, fmt.Errorf("no cohort under %s holds a FROST key", dir)
	}
	return frostKeyFile{}, "", true, fmt.Errorf("no cohort key matches the chain's group key %s; the cohorts under %s were rejected: %s",
		shortHex(groupKey), dir, strings.Join(reasons, "; "))
}

// frostDKG runs the three-round key ceremony for n participants. Each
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
// and locking everyone else out (threat model F8). It counts sessions with the
// SAME bid on THIS node -- one owner retrying one release -- not participants:
// it is unchanged by a 2- or 16-validator set and deriving it from the set
// would weaken the abuse bound for no correctness gain.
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

// peek returns a session WITHOUT consuming it. handleShare needs the bid a
// session belongs to in order to resolve the COHORT whose roster the signed
// envelope must be checked against -- and that check runs BEFORE the session is
// taken, so an unauthenticated caller can never burn another validator's
// nonces (meshenvelope.go, issue A1).
func (s *frostSessions) peek(id string) (frostSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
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
// aggregates them into one BIP-340 signature with the PUBLIC KEY PACKAGE OF
// THE COHORT THE RELEASE IS FOR.
type releaseCoordinator struct {
	// params returns the LIVE committed Params. It is a FUNCTION, not a value:
	// the genesis file is never rewritten by a committed fact, so a Params
	// captured at startup goes stale at the first repoint and the coordinator
	// would sign under a key the chain has left (spec Item 3).
	params func() Params
	// bidCohort resolves the cohort a COMMITTED bid is escrowed on, from live
	// committed state. A release's cohort is the BID's, never a caller's field
	// (FIX D): the request's cohort id is only a cross-check.
	bidCohort func(bidID string) (Cohort, error)
	// id is this node's OWN participant index (1-based) in the chain-level
	// roster. It is a FALLBACK only: a release recomputes the index within the
	// release's COHORT, because a node's position can differ per cohort. sk
	// signs its round messages.  Without both a peer refuses its requests
	// (meshenvelope.go, issue A1).
	id int
	sk *btcec.PrivateKey
	// peers is the mesh ADDRESS TABLE, keyed by IDENTITY (meshpeers.go). It is
	// not a positional list: a round resolves each COHORT MEMBER to its address
	// by the member's roster pubkey, so a cohort larger than four is
	// addressable and a cohort whose member order differs from the flag order
	// still reaches the right machine.
	peers  *meshPeerTable
	client *http.Client
}

// peerTable is the addressing table, never nil: a coordinator with no table
// resolves no address and refuses every member by name.
func (rc *releaseCoordinator) peerTable() *meshPeerTable {
	if rc.peers == nil {
		return &meshPeerTable{}
	}
	return rc.peers
}

// loadCoordinator builds the settlement coordinator. It takes NO poster: the
// round resolves every address itself, by identity, from the cohort
// (meshpeers.go). The old injected poster was addressed by POSITION
// (`post(i, …)`), which is the very shape this item removes, and nothing in the
// production path used it.
func loadCoordinator(root string, params func() Params) (*releaseCoordinator, error) {
	// The genesis file is read ONLY to fail early on a root that carries no
	// FROST key at all. Its Params are deliberately NOT held: the genesis file
	// is never rewritten by a committed fact, so the key it names is stale the
	// moment a cohort is repointed to. Every release resolves its cohort from
	// params() -- live committed state -- instead.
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
	if params == nil {
		return nil, errors.New("loadCoordinator: no committed-params accessor: the coordinator must never sign from genesis state")
	}
	return &releaseCoordinator{params: params}, nil
}

type releaseResult struct {
	Signature string              `json:"signature,omitempty"`
	GroupKey  string              `json:"groupKey"`
	Cosigners []string            `json:"cosigners"`
	Refusals  []map[string]string `json:"refusals"`
	Error     string              `json:"error,omitempty"`
}

// release runs FROST signing for one escrow release. Every member of the
// release's cohort is asked to commit; those that agree on the same message
// (the one at least the cohort's threshold of them computed) sign. If a chosen
// signer fails in round 2, a whole new round runs without it: nonces are never
// reused (each session is deleted when taken), so a retry always means fresh
// commitments.
// Release marshals a SignReq and runs one FROST signing round.  It is the
// node-side entry point: the coordinator lives inside the elected validator.
func (rc *releaseCoordinator) Release(req SignReq) (int, releaseResult) {
	b, _ := json.Marshal(req)
	return rc.release(b)
}

func (rc *releaseCoordinator) release(req json.RawMessage) (int, releaseResult) {
	var head struct {
		Bid    string `json:"bid"`
		Cohort string `json:"cohort"`
	}
	_ = json.Unmarshal(req, &head)
	empty := func(err error) (int, releaseResult) {
		return 409, releaseResult{GroupKey: "", Cosigners: []string{}, Refusals: []map[string]string{}, Error: err.Error()}
	}
	if rc.params == nil {
		return empty(errors.New("coordinator has no committed-params accessor"))
	}
	// Resolve the cohort PER RELEASE, from LIVE committed Params. This is what
	// makes a cohort that arrived after the process started visible to the
	// next release with no restart, and it is the only place the signing key,
	// the quorum, the roster and the public key package come from.
	//
	// THE COHORT IS THE BID'S (review FIX D). The request's cohort field is
	// resolved only so an unknown id is still refused by name, and is then
	// CROSS-CHECKED against the cohort the committed bid is escrowed on: a
	// coordinator handed a cohort that does not match the bid it is signing for
	// refuses by name instead of signing for a set the bid does not bind. No
	// peer trusts the field (every reader resolves the bid itself), so this is
	// self-checking rather than a trust boundary.
	// The committed Params are read ONCE per release and used for cohort
	// resolution AND for checking the mesh address table against the chain's
	// identities, so the two cannot disagree about which chain this is.
	p := rc.params()
	named, err := p.releaseCohort(head.Cohort)
	if err != nil {
		return empty(err)
	}
	c, err := rc.releaseBidCohort(head.Bid)
	if err != nil {
		return empty(err)
	}
	if named.ID != c.ID {
		return empty(fmt.Errorf("release names cohort %q but committed bid %s is escrowed on cohort %q: refusing to sign under a cohort the bid does not bind",
			named.ID, shortHex(head.Bid), c.ID))
	}
	// The MESH ADDRESS TABLE is checked against committed Params BEFORE any peer
	// is contacted: an entry naming an identity the chain does not hold is a
	// typo or a stale row, and ignoring it would leave the member it was meant
	// for unaddressed — a liveness fault with no name on it (meshpeers.go).
	if err := rc.peerTable().validateIdentities(p); err != nil {
		return empty(err)
	}
	res := releaseResult{GroupKey: c.GroupKey, Cosigners: []string{}, Refusals: []map[string]string{}}
	exclude := map[int]bool{}
	// How many validators may be dropped and still reach the quorum. Derived, so
	// a larger set tolerates proportionally more refusals instead of being capped
	// by a number the binary was built with.
	maxRetries := cohortMax(c)
	if m, err := cohortMin(c); err == nil {
		maxRetries = cohortMax(c) - m
	}
	var code int
	for attempt := 0; attempt < 2; attempt++ {
		var failed []int
		code, failed = rc.round(req, exclude, &res, c)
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

// releaseBidCohort resolves the cohort a release is FOR from the committed bid
// the request names (review FIX D). It FAILS CLOSED: a coordinator with no
// accessor to committed bids cannot check the cohort against the bid, so it
// refuses rather than signing for whatever it was handed.
func (rc *releaseCoordinator) releaseBidCohort(bidID string) (Cohort, error) {
	if bidID == "" {
		return Cohort{}, errors.New("release request names no bid: the cohort a release is for is resolved from the bid's committed state, never from the request")
	}
	if rc.bidCohort == nil {
		return Cohort{}, errors.New("coordinator has no committed-bid accessor: it cannot check the cohort a release is for against the bid it names")
	}
	return rc.bidCohort(bidID)
}

type frostCommit struct {
	Validator   string          `json:"validator"`
	Participant int             `json:"participant"`
	Session     string          `json:"session"`
	Message     string          `json:"message"`
	Commitments json.RawMessage `json:"commitments"`
	Error       string          `json:"error"`
	// Pubkey is the responder's OWN identity, echoed by /frost/commit so the
	// coordinator can refuse a mis-addressed round BY NAME (FIX E).
	Pubkey string `json:"pubkey"`
	// addr is the mesh address this commit came from, resolved by IDENTITY from
	// the cohort member's roster pubkey (meshpeers.go). Round 2 posts to the
	// SAME machine, so it is carried rather than re-resolved. Unexported: it is
	// transport state, never part of a request or a response body.
	addr string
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

// postSigned sends one signed round request TO A RESOLVED ADDRESS. It wraps the
// injected poster so every outgoing /frost/* message carries an envelope naming
// THIS validator (meshenvelope.go, issue A1). The address is resolved by the
// caller from the COHORT MEMBER's identity (meshpeers.go, addrFor), never from
// a position in a list. If the coordinator has no signing identity this fails
// closed: an unsigned round message would be refused by the peer anyway, and
// silently falling back would hide a misconfiguration.
func (rc *releaseCoordinator) postSigned(addr, path string, body any, out any, session string, sendID int) (int, error) {
	if rc.sk == nil || sendID <= 0 {
		return 0, errors.New("mesh envelope: this coordinator has no signing identity")
	}
	cl := rc.client
	if cl == nil {
		cl = &http.Client{Timeout: 4 * time.Second}
	}
	return sendMeshRequest(cl, "http://"+addr+path, path, rc.sk, sendID, session, body, out, time.Now())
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

// cohortMax is how many validators a COHORT declares. It is the cohort
// record's own size -- never the chain-level roster, and never the compiled
// frostLegacyMax: a cohort that silently fell back to a legacy quorum is
// exactly the failure Item 3 exists to prevent.
//
// A cohort's Max is authoritative (Item 2 requires Max == len(Members) for
// every cohort it admits). Only the chain-level LEGACY set has a declared size
// and no members -- a genesis that predates the roster -- and it carries Max
// for exactly that reason; a cohort with neither has no size, and cohortMin
// then refuses every release.
func cohortMax(c Cohort) int {
	if c.Max > 0 {
		return c.Max
	}
	return len(c.Members)
}

// cohortMin is the quorum a cohort declares.
//
// It REFUSES rather than guessing when the cohort declares none. A quorum is
// the one number that decides how many validators have to collude, so
// inventing a default here would silently weaken every escrow the node signs
// for -- the exact failure the compiled constant existed to prevent, arriving
// by a different door.
func cohortMin(c Cohort) (int, error) {
	m := c.Threshold
	if m <= 0 {
		return 0, fmt.Errorf("cohort %q declares no threshold, so this node cannot know how many shares a release needs (roster of %d)", c.ID, cohortMax(c))
	}
	if m > cohortMax(c) {
		return 0, fmt.Errorf("cohort %q declares threshold %d for a roster of only %d", c.ID, m, cohortMax(c))
	}
	return m, nil
}

// round is one commit + sign round for a COHORT. failed lists validators
// (0-based) whose round-2 share failed, so the caller can retry without them.
// The size, the quorum, the ROSTER THE PEERS ARE ADDRESSED BY (by identity, not
// by list position — meshpeers.go), the sender's participant index and the
// public key package all come from c.
func (rc *releaseCoordinator) round(req json.RawMessage, exclude map[int]bool, res *releaseResult, c Cohort) (int, []int) {
	n := cohortMax(c)
	thresh, err := cohortMin(c)
	if err != nil {
		res.Error = err.Error()
		return 409, nil
	}
	// The sender's participant index is the COHORT's, not the chain-level
	// position: the signed envelope binds it and the receiver checks it against
	// the cohort's roster, so a node whose position changed across a repoint
	// must speak with the index it holds in THIS cohort.
	sendID := rc.id
	if rc.sk != nil {
		if id, ok := validatorIndexIn(c.Members, NostrPubkeyHex(rc.sk)); ok {
			sendID = id
		}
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
			cmt := frostCommit{Validator: validatorLabel(i)}
			// WHERE THIS MEMBER IS, resolved BY IDENTITY (meshpeers.go): the
			// cohort member's roster pubkey is the key, so this works for a
			// cohort larger than four and for a cohort whose member order
			// differs from the flag order. A member with no address is refused
			// BY NAME here, before anything is dialled.
			addr, aerr := rc.peerTable().addrFor(c, i)
			if aerr != nil {
				cmt.Error = aerr.Error()
				commits[i] = cmt
				return
			}
			cmt.addr = addr
			code, err := rc.postSigned(addr, "/frost/commit", req, &cmt, "", sendID)
			if err != nil {
				// Carry the CAUSE (review FIX B). "offline" collapsed a missing
				// mesh address, an absent signing identity and an unreachable
				// peer into one word, so the addressing faults FIX E names were
				// undiagnosable from the operator's log.
				cmt.Error = err.Error()
			} else if code != 200 && cmt.Error == "" {
				cmt.Error = fmt.Sprintf("http %d", code)
			}
			// The responder must BE the identity the cohort holds at this
			// position (review FIX E). With the address resolved by identity the
			// table no longer sends this member's round to another machine, but
			// a positional entry (or a host that moved) still can: name it, with
			// the identity expected and the one that answered.
			if cmt.Error == "" {
				expected := c.Members[i].Pubkey
				switch {
				case cmt.Pubkey == "":
					cmt.Error = fmt.Sprintf("mis-addressed: the peer at %s did not identify itself; cohort %q participant %d is %s", addr, c.ID, i+1, shortHex(expected))
				case !strings.EqualFold(cmt.Pubkey, expected):
					cmt.Error = fmt.Sprintf("mis-addressed: the peer at %s answered as %s but cohort %q participant %d is %s", addr, shortHex(cmt.Pubkey), c.ID, i+1, shortHex(expected))
				case cmt.Participant != i+1:
					cmt.Error = fmt.Sprintf("wrong participant: the peer at %s answered as participant %d but cohort %q position %d is %d", addr, cmt.Participant, c.ID, i+1, i+1)
				}
			}
			commits[i] = cmt
		}(i)
	}
	wg.Wait()
	var reasons []string
	res.Refusals = res.Refusals[:0]
	for _, cmt := range commits {
		if cmt.Error != "" {
			res.Refusals = append(res.Refusals, map[string]string{"validator": cmt.Validator, "error": cmt.Error})
			reasons = append(reasons, cmt.Validator+": "+cmt.Error)
		}
	}
	chosen, msg := pickSigners(commits, thresh)
	if len(chosen) < thresh {
		nok := 0
		for _, cmt := range commits {
			if cmt.Error == "" {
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
	for _, cmt := range chosen {
		cm[strconv.Itoa(cmt.Participant)] = cmt.Commitments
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
	for _, cmt := range chosen {
		wg.Add(1)
		go func(cmt frostCommit) {
			defer wg.Done()
			var o struct {
				Share  json.RawMessage `json:"share"`
				Pubkey string          `json:"pubkey"`
				Error  string          `json:"error"`
			}
			code, err := rc.postSigned(cmt.addr, "/frost/sign", map[string]any{"session": cmt.Session, "signing_package": sp.SigningPackage}, &o, cmt.Session, sendID)
			smu.Lock()
			defer smu.Unlock()
			if err != nil || code != 200 || len(o.Share) == 0 {
				why := firstNonEmpty(o.Error, "no share")
				if err != nil {
					// Keep the cause, as in round 1 (review FIX B).
					why = err.Error()
				}
				failed = append(failed, fmt.Sprintf("%s: %s", cmt.Validator, why))
				failedIdx = append(failedIdx, cmt.Participant-1)
				return
			}
			// The share must come from the member it is attributed to, not
			// merely from an address the table happens to hold (review FIX E).
			want := ""
			if p := cmt.Participant - 1; p >= 0 && p < len(c.Members) {
				want = c.Members[p].Pubkey
			}
			if want == "" || !strings.EqualFold(o.Pubkey, want) {
				failed = append(failed, fmt.Sprintf("%s: mis-addressed: the share came from %s, not from cohort member %s", cmt.Validator, firstNonEmpty(shortHex(o.Pubkey), "<unidentified>"), shortHex(want)))
				failedIdx = append(failedIdx, cmt.Participant-1)
				return
			}
			shares[strconv.Itoa(cmt.Participant)] = o.Share
		}(cmt)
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
	// The COHORT's public key package, resolved per release: the aggregate is
	// only a valid signature for this escrow under this cohort's key.
	if err := frostCall("aggregate", map[string]any{"signing_package": sp.SigningPackage, "shares": shares, "public_key_package": c.FrostPublic}, &agg); err != nil {
		res.Error = "aggregate failed: " + err.Error()
		return 502, nil
	}
	// Independent check in Go before anything reaches the mint.
	h, _ := hex.DecodeString(msg)
	if groupKeyX(agg.GroupKey) != groupKeyX(c.GroupKey) || !schnorrVerifyHash(h, c.GroupKey, agg.Signature) {
		res.Error = "aggregated signature does not verify under the cohort's key"
		return 502, nil
	}
	for _, cmt := range chosen {
		res.Cosigners = append(res.Cosigners, cmt.Validator)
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
