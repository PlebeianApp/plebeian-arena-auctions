package main

// Validator-run settlement, record-free (ADR 0013; builds on ADR 0012).
//
// Every validator runs the settlement pass. Ranked by pubkey, the first-ranked
// validator signs a due move and carries it out at the mint at once; validator
// k takes over only once the move has been due for k*settlementFailoverSec and
// the escrow is still unspent at the mint. An outbid bidder's sats are back in
// their wallet within seconds, while the lot is still open, with no browser
// open and no separate service to keep alive.
//
// The validator is an EXECUTOR, not an author. It builds no outputs and picks
// no destination: the outputs are the bidder's own pre-signed outcome template,
// committed on chain, and the swap is the unchanged 2-of-2 SIG_ALL spend (the
// bidder's pre-signature plus the committee's FROST signature over the same
// committed digest). The mint accepts only that exact transaction. The worst a
// broken or hostile executor can do is fail to deliver.
//
// Nothing is written to the chain (ADR 0012 stands: no settle tx, no Bid
// fields, no 1452 ingest, no receipts, no wipe). Completion is recorded in a
// local journal; the public, checkable fact is the escrow showing SPENT at the
// mint. The kind-1451 signature is still published, so a bidder's app or any
// other executor can also carry the move.
//
// Safety rails (ADR 0013 §3):
//   - a panic in a mint call is recovered and backed off, never kills the node;
//   - no swap starts unless it can finish before the escrow's locktime, so a
//     validator never races the bidder's own last-resort refund;
//   - the mint client refuses HTTP redirects (the mint URL is committed state);
//   - each move has its own deadline and runs off the signing loop, at most
//     settlementExecWorkers at a time, so a slow mint cannot stall signing.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// settlementMintCallTimeoutSec bounds one HTTP call to the mint. The measured
// signature-to-money time on the live relay is median 0 s, p90 1 s, so 5 s is
// five times p90. A call that times out is safe to repeat: if the mint did the
// swap, the retry sees SPENT and restores the committed outputs.
const settlementMintCallTimeoutSec = 5

// settlementSignBudgetSec is the time a FROST round plus the 1451 publish is
// given before a backup assumes the rank above it is stuck.
const settlementSignBudgetSec = 3

// settlementFailoverSec is how long each lower-ranked validator waits, per
// rank, before acting on a due move. It is derived, not chosen: one signing
// round plus one full mint call, so a backup does not start while the rank
// above it is still waiting on a slow mint. A duplicate swap is still safe
// (the loser sees SPENT and restores the committed outputs), but with this
// offset it means a stuck validator, not a slow mint. Re-derive it when the
// mint timeout or the measured signing time changes.
const settlementFailoverSec = settlementMintCallTimeoutSec + settlementSignBudgetSec

// settlementExecDeadline bounds one move at the mint: swap, and on refusal the
// spent check and restore. Each call also has the client's own timeout.
const settlementExecDeadline = 30 * time.Second

// settlementLocktimeMarginSec is the extra room, beyond the execution
// deadline, a swap must have before the escrow's locktime. Inside that window
// the move is left to the bidder's own refund.
const settlementLocktimeMarginSec = 60

// settlementExecWorkers caps concurrent mint moves per validator.
const settlementExecWorkers = 4

// settlementExecutor carries out one due move. Kept an interface so the pass
// is testable without a mint.
type settlementExecutor interface {
	// Execute swaps the escrow into the committed outputs. "Already spent and
	// the committed outputs restore" is success.
	Execute(ctx context.Context, st *State, bid *Bid, outcome, committeeSig string) error
	// Check asks the mint where the escrow stands for this outcome. SPENT
	// alone is not proof the move happened: it is complete only when the
	// mint restores the committed outputs (NUT-09) and their DLEQ verifies.
	Check(ctx context.Context, st *State, bid *Bid, outcome string) (escrowStatus, error)
}

// escrowStatus is what the mint says about one escrow and one outcome.
type escrowStatus int

const (
	escrowUnspent   escrowStatus = iota // still in escrow: the move is ours to make
	escrowCompleted                     // spent into the committed outputs, DLEQ verified
	escrowElsewhere                     // spent, but NOT into the committed outputs
)

// errUnresolved marks a move the mint answered definitively but that did not
// end in the committed outputs: the escrow is spent and the outputs do not
// restore, or the mint's signatures fail their DLEQ. Retrying cannot help, so
// the move is recorded "unresolved" and reported, never counted as paid.
var errUnresolved = errors.New("unresolved")

// errNotRestored: the mint answered restore but has not signed every
// committed output.
var errNotRestored = errors.New("committed outputs not restored")

// errMintPending: NUT-07 reports the escrow PENDING, a swap already in
// flight at the mint (another validator, the courier or the bidder's app).
// The move is waited on, not counted as a failure.
var errMintPending = errors.New("escrow pending at the mint")

// settlementDeadlineNow is the clock the locktime guard uses: the latest of
// this host's clock, the committed block time and the mint's own clock as
// last seen in its Date header. The mint enforces the locktime with its own
// clock, so the guard takes the most pessimistic reading: a skewed local
// clock can only make the validator stop early, never start a swap late.
func settlementDeadlineNow(local, blockTime, mintSkew int64) int64 {
	now := local
	if blockTime > now {
		now = blockTime
	}
	if mintSkew > 0 && local+mintSkew > now {
		now = local + mintSkew
	}
	return now
}

// settlementRank is this validator's 0-based position among validators
// sorted by lowercase pubkey, or -1 when it is not a validator.
func settlementRank(validators []ValidatorKey, myPubkey string) int {
	keys := make([]string, 0, len(validators))
	for _, v := range validators {
		keys = append(keys, strings.ToLower(v.Pubkey))
	}
	sort.Strings(keys)
	me := strings.ToLower(myPubkey)
	for i, k := range keys {
		if k == me {
			return i
		}
	}
	return -1
}

// executionDeadlineOK says whether a swap started at now can finish before the
// escrow's locktime with margin to spare. A zero locktime has no deadline.
func executionDeadlineOK(bid *Bid, now int64) bool {
	if bid.Locktime == 0 {
		return true
	}
	return now+int64(settlementExecDeadline/time.Second)+settlementLocktimeMarginSec < bid.Locktime
}

// ---------------------------------------------------------------------------
// The mint executor

// mintExecutor is the production executor: it swaps at the committed mint.
type mintExecutor struct {
	// skew is the mint's clock minus ours, in seconds, from the last Date
	// header it sent; skewSeen says whether any arrived.
	skew     atomic.Int64
	skewSeen atomic.Bool

	hc *http.Client
}

func newMintExecutor() *mintExecutor {
	return &mintExecutor{hc: &http.Client{
		Timeout: settlementMintCallTimeoutSec * time.Second,
		// The mint URL comes from committed state; a redirect would let a mint
		// point a validator at any address. Treat it as a refusal.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// mintBlindSig is one output of the mint's swap or restore answer.
type mintBlindSig struct {
	ID     string `json:"id"`
	Amount int64  `json:"amount"`
	C_     string `json:"C_"`
	DLEQ   *struct {
		E string `json:"e"`
		S string `json:"s"`
	} `json:"dleq"`
}

// mintSwapError is a swap the mint answered but refused.
type mintSwapError struct {
	Mint   string
	Status int
	Body   string
}

func (e *mintSwapError) Error() string {
	body := strings.TrimSpace(e.Body)
	if body == "" {
		body = "(empty body)"
	}
	if len(body) > 300 {
		body = body[:300]
	}
	return fmt.Sprintf("mint swap at %s refused: HTTP %d: %s", e.Mint, e.Status, body)
}

func committedMint(st *State) (string, error) {
	mint := strings.TrimRight(st.Params.MintURL, "/")
	if mint == "" {
		return "", errors.New("no committed mint")
	}
	return mint, nil
}

func (x *mintExecutor) Execute(ctx context.Context, st *State, bid *Bid, outcome, committeeSig string) error {
	template, outs, err := st.settlementOutputs(bid, outcome)
	if err != nil {
		return err
	}
	mint, err := committedMint(st)
	if err != nil {
		return err
	}
	sigs, swapErr := x.swap(ctx, mint, bid.Proofs, outs, template.BidderSignature, committeeSig)
	if swapErr != nil {
		// Someone (this validator before a restart, another validator, the
		// bidder's app) may already have swapped the escrow. The committed
		// outputs are deterministic, so the mint's restore gives back the same
		// blind signatures and the move is complete.
		spent, err := x.spent(ctx, mint, bid.Proofs)
		if errors.Is(err, errMintPending) {
			return err
		}
		if err != nil || !spent {
			return swapErr
		}
		sigs, err = x.restore(ctx, mint, outs)
		if errors.Is(err, errNotRestored) {
			return fmt.Errorf("%w: escrow spent at %s but not into the committed %s outputs", errUnresolved, mint, outcome)
		}
		if err != nil {
			return fmt.Errorf("escrow already spent; restore of the committed outputs failed: %w", err)
		}
	}
	// The move is done once every output unblinds and its DLEQ checks out.
	// The mint has already answered, so a failure here is not retried.
	if _, err = unblindCommittedOutputs(st.Params, template, outs, sigs); err != nil {
		return fmt.Errorf("%w: %v", errUnresolved, err)
	}
	return nil
}

func (x *mintExecutor) Check(ctx context.Context, st *State, bid *Bid, outcome string) (escrowStatus, error) {
	template, outs, err := st.settlementOutputs(bid, outcome)
	if err != nil {
		return escrowUnspent, err
	}
	mint, err := committedMint(st)
	if err != nil {
		return escrowUnspent, err
	}
	spent, err := x.spent(ctx, mint, bid.Proofs)
	if err != nil {
		return escrowUnspent, err
	}
	if !spent {
		return escrowUnspent, nil
	}
	sigs, err := x.restore(ctx, mint, outs)
	if errors.Is(err, errNotRestored) {
		return escrowElsewhere, nil
	}
	if err != nil {
		return escrowUnspent, err
	}
	if _, err := unblindCommittedOutputs(st.Params, template, outs, sigs); err != nil {
		return escrowElsewhere, nil
	}
	return escrowCompleted, nil
}

func (x *mintExecutor) post(ctx context.Context, url string, body any, out any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := x.hc.Do(req) // #nosec G107 -- the committed mint URL; redirects refused
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		x.skew.Store(d.Unix() - time.Now().Unix())
		x.skewSeen.Store(true)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, raw, err
		}
	}
	return resp.StatusCode, raw, nil
}

// swap spends the escrow's committed proofs into the committed template's
// outputs. The witness sits on inputs[0] only and carries BOTH signatures,
// bidder then committee (contract §4).
func (x *mintExecutor) swap(ctx context.Context, mint string, inputs []Proof, outs []SignOutput, bidderSig, committeeSig string) ([]mintBlindSig, error) {
	type in struct {
		ID      string `json:"id"`
		Amount  int64  `json:"amount"`
		Secret  string `json:"secret"`
		C       string `json:"C"`
		Witness string `json:"witness,omitempty"`
	}
	w, _ := json.Marshal(map[string][]string{"signatures": {bidderSig, committeeSig}})
	ins := make([]in, len(inputs))
	for i, p := range inputs {
		ins[i] = in{ID: p.ID, Amount: p.Amount, Secret: p.Secret, C: p.C}
		if i == 0 {
			ins[i].Witness = string(w)
		}
	}
	var r struct {
		Signatures []mintBlindSig `json:"signatures"`
	}
	code, raw, err := x.post(ctx, mint+"/v1/swap", map[string]any{"inputs": ins, "outputs": outs}, &r)
	if err != nil && code == 0 {
		return nil, fmt.Errorf("mint unreachable at %s: %w", mint, err)
	}
	if code != 200 {
		return nil, &mintSwapError{Mint: mint, Status: code, Body: string(raw)}
	}
	if err != nil {
		return nil, fmt.Errorf("mint swap at %s: unreadable answer: %w", mint, err)
	}
	if len(r.Signatures) != len(outs) {
		return nil, fmt.Errorf("mint swap at %s: %d signatures for %d outputs", mint, len(r.Signatures), len(outs))
	}
	return r.Signatures, nil
}

// spent asks the mint (NUT-07) whether any escrow proof is already spent.
func (x *mintExecutor) spent(ctx context.Context, mint string, proofs []Proof) (bool, error) {
	ys := make([]string, 0, len(proofs))
	for _, p := range proofs {
		y, err := proofY(p.Secret)
		if err != nil {
			return false, err
		}
		ys = append(ys, y)
	}
	var r struct {
		States []struct {
			State string `json:"state"`
		} `json:"states"`
	}
	code, _, err := x.post(ctx, mint+"/v1/checkstate", map[string]any{"Ys": ys}, &r)
	if err != nil || code != 200 {
		return false, fmt.Errorf("checkstate at %s failed (HTTP %d)", mint, code)
	}
	pending := false
	for _, s := range r.States {
		switch s.State {
		case "SPENT":
			return true, nil
		case "PENDING":
			pending = true
		}
	}
	if pending {
		return false, errMintPending
	}
	return false, nil
}

// ClockSkew is the mint's clock minus ours, in seconds, as last seen.
func (x *mintExecutor) ClockSkew() (int64, bool) {
	return x.skew.Load(), x.skewSeen.Load()
}

// restore (NUT-09) returns the mint's blind signatures for outputs it already
// signed: the committed template's outputs, whoever swapped them.
func (x *mintExecutor) restore(ctx context.Context, mint string, outs []SignOutput) ([]mintBlindSig, error) {
	var r struct {
		Outputs    []SignOutput   `json:"outputs"`
		Signatures []mintBlindSig `json:"signatures"`
	}
	code, _, err := x.post(ctx, mint+"/v1/restore", map[string]any{"outputs": outs}, &r)
	if err != nil || code != 200 {
		return nil, fmt.Errorf("restore at %s failed (HTTP %d)", mint, code)
	}
	if len(r.Signatures) != len(r.Outputs) {
		return nil, fmt.Errorf("restore at %s: %d signatures for %d outputs", mint, len(r.Signatures), len(r.Outputs))
	}
	if len(r.Outputs) != len(outs) {
		return nil, fmt.Errorf("%w: restore at %s returned %d of %d", errNotRestored, mint, len(r.Outputs), len(outs))
	}
	byB := make(map[string]mintBlindSig, len(r.Outputs))
	for i, o := range r.Outputs {
		byB[o.B] = r.Signatures[i]
	}
	ordered := make([]mintBlindSig, len(outs))
	for i, o := range outs {
		s, ok := byB[o.B]
		if !ok {
			return nil, fmt.Errorf("%w: restore at %s is missing committed output %d", errNotRestored, mint, i)
		}
		ordered[i] = s
	}
	return ordered, nil
}

// unblindCommittedOutputs turns the mint's answer into proofs: C = C_ - r*A
// with the committed template's own r, each checked by its NUT-12 DLEQ.
func unblindCommittedOutputs(p Params, template sigAllSignedTemplate, outs []SignOutput, sigs []mintBlindSig) ([]Proof, error) {
	if len(sigs) != len(outs) || len(template.Outputs) != len(outs) {
		return nil, errors.New("mint answer does not match the committed outputs")
	}
	proofs := make([]Proof, len(sigs))
	for i, bs := range sigs {
		o := outs[i]
		if bs.Amount != o.Amount || bs.ID != o.ID || bs.DLEQ == nil {
			return nil, errors.New("mint answer does not match the committed outputs")
		}
		A, err := parsePub(p.Keys[strconv.FormatInt(o.Amount, 10)])
		if err != nil {
			return nil, fmt.Errorf("keyset key for %d: %w", o.Amount, err)
		}
		Cb, err := parsePub(bs.C_)
		if err != nil {
			return nil, err
		}
		r, err := parseScalar(template.Outputs[i].R)
		if err != nil {
			return nil, err
		}
		C := add(Cb, neg(mul(r, A)))
		pr := Proof{ID: o.ID, Amount: o.Amount, Secret: template.Outputs[i].Secret, C: hex.EncodeToString(C.SerializeCompressed()),
			DLEQ: &DLEQ{E: bs.DLEQ.E, S: bs.DLEQ.S, R: template.Outputs[i].R}}
		if err := verifyDLEQ(pr, A); err != nil {
			return nil, fmt.Errorf("mint DLEQ: %w", err)
		}
		proofs[i] = pr
	}
	return proofs, nil
}

// ---------------------------------------------------------------------------
// Execution state shared between the signing loop and the mint workers

// execState is the executor half of signerState. The signing loop reads it
// each tick; mint workers write it when a move finishes.
type execState struct {
	exec     settlementExecutor
	journal  *settlementJournal
	dispatch func(func()) // runs a mint job; tests run it inline
	deadline time.Duration

	mu       sync.Mutex
	sem      chan struct{}
	done     map[string]string // key -> how it ended: executed | completed-elsewhere | unresolved | past-locktime
	cleared  map[string]bool   // a backup rank saw the escrow still unspent, so it may sign
	inflight map[string]bool
	fails    map[string]int
	next     map[string]int64

	// Operator counters for /status, since this process started.
	stats      map[string]int64
	unresolved []string // the most recent unresolved moves, newest last
	rank       int      // this validator's settlement rank, -1 if none
	oldestDue  int64    // age in seconds of the oldest due move not yet done
	lastErr    string
	lastErrAt  int64
	lastDoneAt int64 // last move this validator carried out itself
}

// settlementStatKeys are the counters /status always shows.
var settlementStatKeys = []string{"signed", "executed", "completedElsewhere", "failed", "unresolved", "pastLocktime", "expired"}

// maxUnresolvedListed bounds the unresolved list /status shows.
const maxUnresolvedListed = 50

func (x *execState) count(name string) {
	x.mu.Lock()
	x.stats[name]++
	x.mu.Unlock()
}

// snapshot is the settlement section of /status.
func (x *execState) snapshot() map[string]any {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := map[string]any{}
	for _, k := range settlementStatKeys {
		out[k] = x.stats[k]
	}
	out["inflight"] = len(x.inflight)
	out["rank"] = x.rank
	out["oldestDueAgeSec"] = x.oldestDue
	out["lastError"] = x.lastErr
	out["lastErrorAt"] = x.lastErrAt
	out["lastExecutedAt"] = x.lastDoneAt
	out["unresolvedMoves"] = append([]string{}, x.unresolved...)
	return out
}

// markUnresolved records a move the mint answered but that did not end in the
// committed outputs. It is never retried and never counted as paid.
func (x *execState) markUnresolved(key, bid, outcome string, why error) {
	log.Printf("settlement: UNRESOLVED %s: %v (needs an operator)", key, why)
	x.mu.Lock()
	x.stats["unresolved"]++
	x.unresolved = append(x.unresolved, key)
	if len(x.unresolved) > maxUnresolvedListed {
		x.unresolved = x.unresolved[len(x.unresolved)-maxUnresolvedListed:]
	}
	x.mu.Unlock()
	x.markDone(key, bid, outcome, "unresolved")
}

func newExecState(exec settlementExecutor, journal *settlementJournal) *execState {
	x := &execState{
		exec: exec, journal: journal, deadline: settlementExecDeadline,
		sem:  make(chan struct{}, settlementExecWorkers),
		done: map[string]string{}, cleared: map[string]bool{}, inflight: map[string]bool{},
		fails: map[string]int{}, next: map[string]int64{}, stats: map[string]int64{}, rank: -1,
	}
	x.dispatch = func(f func()) { go f() }
	if journal != nil {
		for key, how := range journal.load() {
			x.done[key] = how
		}
	}
	return x
}

func (x *execState) isDone(key string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.done[key] != ""
}

func (x *execState) markDone(key, bid, outcome, how string) {
	x.mu.Lock()
	x.done[key] = how
	delete(x.fails, key)
	delete(x.next, key)
	delete(x.cleared, key)
	x.mu.Unlock()
	if x.journal != nil {
		x.journal.append(bid, outcome, how)
	}
}

// ready says whether a new mint job may start for key now.
func (x *execState) ready(key string, now int64) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return !x.inflight[key] && x.next[key] <= now
}

func (x *execState) isCleared(key string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.cleared[key]
}

// observe records the pass's view for /status.
func (x *execState) observe(rank int, oldestDue int64) {
	x.mu.Lock()
	x.rank, x.oldestDue = rank, oldestDue
	x.mu.Unlock()
}

// executed stamps the last move this validator carried out itself.
func (x *execState) executed(at int64) {
	x.mu.Lock()
	x.stats["executed"]++
	x.lastDoneAt = at
	x.mu.Unlock()
}

// wait holds key until the given time without counting a failure.
func (x *execState) wait(key string, until int64) {
	x.mu.Lock()
	x.next[key] = until
	x.mu.Unlock()
}

func (x *execState) failed(key string, now int64) {
	x.mu.Lock()
	x.fails[key]++
	x.stats["failed"]++
	x.next[key] = now + signerRetryInSec(x.fails[key])
	x.mu.Unlock()
}

func (x *execState) forget(key string) {
	x.mu.Lock()
	delete(x.done, key)
	delete(x.cleared, key)
	delete(x.fails, key)
	delete(x.next, key)
	x.mu.Unlock()
}

// run starts job for key off the signing loop, bounded by the worker cap and
// the per-move deadline, with any panic recovered and backed off.
func (x *execState) run(key string, now int64, job func(ctx context.Context) error) {
	x.mu.Lock()
	if x.inflight[key] {
		x.mu.Unlock()
		return
	}
	x.inflight[key] = true
	x.mu.Unlock()
	x.dispatch(func() {
		x.sem <- struct{}{}
		defer func() { <-x.sem }()
		defer func() {
			x.mu.Lock()
			delete(x.inflight, key)
			x.mu.Unlock()
		}()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("settlement: %s: recovered from panic: %v", key, r)
				x.failed(key, now)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), x.deadline)
		defer cancel()
		if err := job(ctx); err != nil {
			if errors.Is(err, errMintPending) {
				// Someone else's swap is in flight: look again after one
				// failover step, and do not count it as our failure.
				x.wait(key, now+settlementFailoverSec)
				return
			}
			log.Printf("settlement: %s: %v", key, err)
			x.mu.Lock()
			x.lastErr, x.lastErrAt = key+": "+err.Error(), now
			x.mu.Unlock()
			x.failed(key, now)
		}
	})
}

// ---------------------------------------------------------------------------
// The local completion journal (ADR 0012: the executor's record, not a chain fact)

type settlementJournal struct {
	path string
	mu   sync.Mutex
}

type journalEntry struct {
	Time    int64  `json:"time"`
	Bid     string `json:"bid"`
	Outcome string `json:"outcome"`
	How     string `json:"how"`
}

func openSettlementJournal(path string) *settlementJournal { return &settlementJournal{path: path} }

func (j *settlementJournal) append(bid, outcome, how string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("settlement journal: %v", err)
		return
	}
	defer f.Close()
	b, _ := json.Marshal(journalEntry{Time: time.Now().Unix(), Bid: bid, Outcome: outcome, How: how})
	if _, err := f.Write(append(b, '\n')); err != nil {
		log.Printf("settlement journal: %v", err)
		return
	}
	// Best effort. The journal is an optimisation, not the safety net: if an
	// entry is lost in a crash, the restarted validator retries the move and
	// the mint answers SPENT, the committed outputs restore, and the move is
	// recorded as done. Never remove that fallback on the strength of this
	// Sync.
	_ = f.Sync()
}

// load returns the moves completed within the settlement window.
func (j *settlementJournal) load() map[string]string {
	out := map[string]string{}
	f, err := os.Open(j.path)
	if err != nil {
		return out
	}
	defer f.Close()
	cutoff := time.Now().Unix() - settleWindowSec
	var keep [][]byte
	dropped := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e journalEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Time < cutoff {
			dropped++
			continue
		}
		out[e.Bid+"|"+e.Outcome] = e.How
		keep = append(keep, append([]byte{}, sc.Bytes()...))
	}
	f.Close()
	if dropped > 0 {
		j.compact(keep)
	}
	return out
}

// compact rewrites the journal with only the entries still inside the
// settlement window, so it does not grow for the life of the node. The new
// file replaces the old one atomically; on any error the old one stays.
func (j *settlementJournal) compact(lines [][]byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	tmp := j.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("settlement journal: compact: %v", err)
		return
	}
	for _, l := range lines {
		if _, err = f.Write(append(l, '\n')); err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, j.path)
	}
	if err != nil {
		os.Remove(tmp)
		log.Printf("settlement journal: compact: %v", err)
	}
}
